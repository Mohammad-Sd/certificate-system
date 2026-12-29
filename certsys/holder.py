"""Graduate app: keeps certificates and encrypts them for one chosen verifier."""
import json

from flask import flash, redirect, render_template, request

from . import keys
from .envelope import seal
from .signing import BadSignature, verify
from .trust import RegistrarProblem, fetch_list, pin_registrar, registrar_key
from .web import db, download_link, make_app, serve, uploaded_json

SCHEMA = "CREATE TABLE IF NOT EXISTS certificates (serial TEXT PRIMARY KEY, signed TEXT NOT NULL);"


def create_app(data_dir, registrar):
    app = make_app("holder", "Graduate", data_dir, SCHEMA)

    @app.get("/")
    def home():
        if registrar_key() is None:
            return render_template("pin.html")
        verifiers = {}
        try:
            for verifier_id, entry in fetch_list(registrar, "directory").items():
                key = keys.load_public_key(entry["public_key"])
                verifiers[verifier_id] = {"name": entry["name"], "fingerprint": keys.fingerprint(key)}
        except RegistrarProblem as e:
            flash(str(e))
        rows = db().execute("SELECT signed FROM certificates ORDER BY rowid DESC")
        return render_template("holder.html", verifiers=verifiers,
                               certificates=[json.loads(r["signed"])["body"] for r in rows])

    @app.post("/pin")
    def pin():
        try:
            pin_registrar(registrar, request.form["fingerprint"])
        except RegistrarProblem as e:
            flash(str(e))
        return redirect("/")

    @app.post("/import")
    def import_certificate():
        try:
            signed = uploaded_json("file")
            certificate = verify(registrar_key(), "certificate", signed)
            db().execute("INSERT OR REPLACE INTO certificates VALUES (?, ?)",
                         (certificate["serial"], json.dumps(signed)))
        except (BadSignature, ValueError) as e:
            flash(str(e))
        return redirect("/")

    @app.post("/share/<serial>")
    def share(serial):
        row = db().execute("SELECT signed FROM certificates WHERE serial = ?", (serial,)).fetchone()
        verifier_id = request.form.get("verifier")
        try:
            entry = fetch_list(registrar, "directory").get(verifier_id)
        except RegistrarProblem as e:
            flash(str(e))
            return redirect("/")
        if row is None or entry is None:
            flash("Choose a certificate and an approved verifier.")
            return redirect("/")
        envelope = seal(json.loads(row["signed"]), verifier_id, keys.load_public_key(entry["public_key"]))
        return render_template("envelope.html", envelope=envelope, link=download_link(envelope),
                               recipient=entry["name"], filename=f"envelope-for-{verifier_id}.json")

    return app


if __name__ == "__main__":
    serve(lambda data, registrar: create_app(data, registrar), 5002, registrar="http://127.0.0.1:5001")
