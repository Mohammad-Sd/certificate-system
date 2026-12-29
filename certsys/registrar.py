"""Registrar app: issues and revokes certificates, and publishes the signed lists."""
import io
import json
import re
import secrets
import threading
import time
from datetime import date

import qrcode
from qrcode.image.svg import SvgPathImage
from flask import Response, abort, flash, jsonify, redirect, render_template, request

from . import keys
from .signing import sign
from .web import add_key_gate, db, get_setting, make_app, serve, set_setting

LIST_LIFETIME = 24 * 3600  # a list older than this is refused by the other apps
REFRESH_AFTER = 3600

SCHEMA = """
CREATE TABLE IF NOT EXISTS certificates (
    serial TEXT PRIMARY KEY, signed TEXT NOT NULL, revoked_reason TEXT);
CREATE TABLE IF NOT EXISTS verifiers (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL, approved INTEGER NOT NULL DEFAULT 0);
"""


def parse_certificate(form):
    values = {f: form.get(f, "").strip() for f in ("name", "student_id", "degree", "gpa", "date")}
    if not all(values.values()):
        raise ValueError("Fill in every field.")
    if not re.fullmatch(r"[0-3]\.[0-9]{2}|4\.00", values["gpa"]):
        raise ValueError("Write the GPA with two decimals, from 0.00 to 4.00.")
    date.fromisoformat(values["date"])
    courses = []
    for line in form.get("courses", "").splitlines():
        if line.strip():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) != 3 or not all(parts):
                raise ValueError("Write each course as: code, title, grade")
            courses.append(dict(zip(("code", "title", "grade"), parts)))
    # A random serial can't be guessed and doesn't show how many were issued.
    return {**values, "courses": courses, "serial": secrets.token_hex(8).upper()}


def create_app(data_dir):
    app = make_app("registrar", "Registrar", data_dir, SCHEMA)
    needs_key = add_key_gate(app)
    publish_lock = threading.Lock()

    def entries(kind):
        if kind == "directory":
            rows = db().execute("SELECT * FROM verifiers WHERE approved = 1 ORDER BY id")
            return {r["id"]: {"name": r["name"], "public_key": r["public_key"]} for r in rows}
        rows = db().execute("SELECT * FROM certificates WHERE revoked_reason IS NOT NULL")
        return {r["serial"]: r["revoked_reason"] for r in rows}

    def published(kind):
        """The signed list, signed again if its content changed or it is getting old."""
        with publish_lock:
            stored = json.loads(get_setting(kind, "null"))
            key = app.extensions["private_key"]
            if key is None:
                return stored
            now, current = int(time.time()), entries(kind)
            if (stored is None or stored["body"]["entries"] != current
                    or now - stored["body"]["issued_at"] > REFRESH_AFTER):
                stored = sign(key, kind, {
                    "number": stored["body"]["number"] + 1 if stored else 1,
                    "issued_at": now,
                    "expires_at": now + LIST_LIFETIME,
                    "entries": current,
                })
                set_setting(kind, json.dumps(stored))
            return stored

    @app.get("/")
    @needs_key
    def home():
        set_setting("public_key", keys.public_pem(app.extensions["private_key"]))
        certificates = [
            {**json.loads(r["signed"])["body"], "revoked_reason": r["revoked_reason"]}
            for r in db().execute("SELECT * FROM certificates ORDER BY rowid DESC")
        ]
        return render_template(
            "registrar.html", certificates=certificates, today=date.today().isoformat(),
            verifiers=db().execute("SELECT * FROM verifiers ORDER BY approved, id").fetchall(),
            fingerprint=keys.fingerprint(app.extensions["private_key"].public_key()),
        )

    @app.post("/issue")
    @needs_key
    def issue():
        try:
            certificate = parse_certificate(request.form)
        except ValueError as e:
            flash(str(e))
            return redirect("/")
        signed = sign(app.extensions["private_key"], "certificate", certificate)
        db().execute("INSERT INTO certificates (serial, signed) VALUES (?, ?)",
                     (certificate["serial"], json.dumps(signed)))
        return redirect(f"/certificates/{certificate['serial']}")

    def find(serial):
        row = db().execute("SELECT * FROM certificates WHERE serial = ?", (serial,)).fetchone()
        return row or abort(404)

    @app.get("/certificates/<serial>")
    @needs_key
    def certificate_page(serial):
        row = find(serial)
        signed = json.loads(row["signed"])
        return render_template("certificate.html", c=signed["body"], signature=signed["signature"],
                               revoked_reason=row["revoked_reason"])

    @app.get("/certificates/<serial>/file")
    @needs_key
    def certificate_file(serial):
        text = json.dumps(json.loads(find(serial)["signed"]), indent=2, ensure_ascii=False)
        return Response(text, mimetype="application/json", headers={
            "Content-Disposition": f"attachment; filename=certificate-{serial}.json"})

    @app.get("/certificates/<serial>/qr.svg")
    @needs_key
    def certificate_qr(serial):
        find(serial)
        image = io.BytesIO()
        qrcode.make(serial, image_factory=SvgPathImage).save(image)
        return Response(image.getvalue(), mimetype="image/svg+xml")

    @app.post("/certificates/<serial>/revoke")
    @needs_key
    def revoke(serial):
        find(serial)
        reason = request.form.get("reason", "").strip() or "No reason given"
        db().execute("UPDATE certificates SET revoked_reason = ? WHERE serial = ?", (reason, serial))
        published("revocations")
        return redirect(f"/certificates/{serial}")

    @app.post("/verifiers/<verifier_id>/<action>")
    @needs_key
    def decide_verifier(verifier_id, action):
        if action == "approve":
            # The fingerprint is the one on the page the registrar looked at.
            db().execute("UPDATE verifiers SET approved = 1 WHERE id = ? AND fingerprint = ?",
                         (verifier_id, request.form["fingerprint"]))
        elif action == "remove":
            db().execute("DELETE FROM verifiers WHERE id = ?", (verifier_id,))
        else:
            abort(404)
        published("directory")
        return redirect("/")

    # Public part, used by the graduate and verifier apps.

    @app.get("/api/public-key")
    def api_public_key():
        pem = get_setting("public_key")
        return jsonify(public_key=pem) if pem else abort(503)

    @app.get("/api/<any(directory, revocations):kind>")
    def api_list(kind):
        signed = published(kind)
        return jsonify(signed) if signed else abort(503)

    @app.post("/api/verifiers")
    def api_register():
        data = request.get_json()
        try:
            verifier_id, name, pem = (data[f] for f in ("id", "name", "public_key"))
            if not re.fullmatch(r"[a-z0-9-]{1,40}", verifier_id) or not 0 < len(name) <= 100:
                raise ValueError
            key_fingerprint = keys.fingerprint(keys.load_public_key(pem))
        except (KeyError, TypeError, ValueError, AttributeError):
            return jsonify(error="Invalid registration."), 400
        db().execute(
            "INSERT OR IGNORE INTO verifiers (id, name, public_key, fingerprint) VALUES (?, ?, ?, ?)",
            (verifier_id, name, pem, key_fingerprint))
        row = db().execute("SELECT * FROM verifiers WHERE id = ?", (verifier_id,)).fetchone()
        if row["fingerprint"] != key_fingerprint:
            return jsonify(error="This ID is already registered with another key."), 409
        return jsonify(approved=bool(row["approved"]))

    return app


if __name__ == "__main__":
    serve(lambda data: create_app(data), 5001)
