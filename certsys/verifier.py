"""Verifier app: opens envelopes and says whether the certificate can be trusted."""
from flask import flash, redirect, render_template, request

from . import keys
from .trust import RegistrarProblem, call, fetch_list, pin_registrar, registrar_key
from .verification import CHECKS, check
from .web import add_key_gate, make_app, serve, uploaded_json


def create_app(data_dir, registrar, id, name):
    app = make_app(f"verifier-{id}", f"Verifier: {name}", data_dir, "")
    needs_key = add_key_gate(app)

    def page(**values):
        key = app.extensions["private_key"]
        try:
            approved = call(f"{registrar}/api/verifiers", {
                "id": id, "name": name, "public_key": keys.public_pem(key)})["approved"]
        except RegistrarProblem as e:
            flash(str(e))
            approved = None
        return render_template("verifier.html", id=id, approved=approved,
                               fingerprint=keys.fingerprint(key.public_key()), **values)

    @app.get("/")
    @needs_key
    def home():
        return page() if registrar_key() else render_template("pin.html")

    @app.post("/pin")
    @needs_key
    def pin():
        try:
            pin_registrar(registrar, request.form["fingerprint"])
        except RegistrarProblem as e:
            flash(str(e))
        return redirect("/")

    @app.post("/check")
    @needs_key
    def check_envelope():
        try:
            envelope = uploaded_json("file")
            # Without a current revocation list there is no answer at all.
            revoked = fetch_list(registrar, "revocations")
        except (RegistrarProblem, ValueError) as e:
            flash(f"Not checked. {e}")
            return redirect("/")
        answer, reason, certificate, passed = check(
            envelope, id, app.extensions["private_key"], registrar_key(), revoked)
        return page(answer=answer, reason=reason, c=certificate, checks=CHECKS, passed=passed)

    @app.post("/serial")
    @needs_key
    def check_serial():
        serial = request.form.get("serial", "").strip().upper()
        try:
            revoked = fetch_list(registrar, "revocations")
        except RegistrarProblem as e:
            flash(f"Not checked. {e}")
            return redirect("/")
        return page(serial=serial, serial_revoked=revoked.get(serial))

    return app


if __name__ == "__main__":
    serve(lambda data, registrar, id, name: create_app(data, registrar, id, name), 5003,
          registrar="http://127.0.0.1:5001", id="acme", name="Acme Company")
