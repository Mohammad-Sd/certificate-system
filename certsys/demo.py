"""Demo app: a guide to the live demonstration, and an attacker who makes bad envelopes.

The attacker uses only what a real one could have: a graduate's own signed
certificate, an envelope, and the registrar's public directory.
"""
import copy
from base64 import b64decode, b64encode

from flask import flash, redirect, render_template

from . import keys
from .envelope import seal
from .signing import sign
from .trust import RegistrarProblem, call
from .web import download_link, make_app, serve, uploaded_json


def make_attacks(certificate, envelope, directory):
    """Return a list of attacks, each with the envelope to upload and what should stop it."""
    target = envelope["header"]["recipient"]
    target_name = directory[target]["name"]
    target_key = keys.load_public_key(directory[target]["public_key"])

    flipped = copy.deepcopy(envelope)
    data = bytearray(b64decode(flipped["ciphertext"]))
    data[len(data) // 2] ^= 1
    flipped["ciphertext"] = b64encode(data).decode()

    better = copy.deepcopy(certificate)
    better["body"]["gpa"] = "3.99" if better["body"]["gpa"] == "4.00" else "4.00"
    forged = sign(keys.generate_private_key(), "certificate", better["body"])

    attacks = [
        ("Flip one bit", "Changes a single bit of the encrypted certificate.",
         "AES-GCM tag", target, flipped),
        ("Raise the GPA", f"Changes the GPA to {better['body']['gpa']} and encrypts it again correctly.",
         "registrar's signature", target, seal(better, target, target_key)),
        ("Forge the signature", "Changes the GPA and signs it with the attacker's own key.",
         "registrar's signature", target, seal(forged, target, target_key)),
    ]
    for other, entry in directory.items():
        if other != target:
            redirected = copy.deepcopy(envelope)
            redirected["header"]["recipient"] = other
            redirected["header"]["recipient_key"] = keys.fingerprint(
                keys.load_public_key(entry["public_key"]))
            attacks.append(("Readdress the envelope", f"Changes the name on {target_name}'s envelope to {entry['name']}.",
                            "RSA-OAEP", other, redirected))
    return [
        {"name": name, "how": how, "stopped_by": stopped_by, "upload_to": directory[upload_to]["name"],
         "link": download_link(content), "filename": f"attack-{number}-for-{upload_to}.json"}
        for number, (name, how, stopped_by, upload_to, content) in enumerate(attacks, 1)
    ]


def create_app(data_dir, registrar):
    app = make_app("demo", "Demo guide", data_dir, "")

    @app.get("/")
    def guide():
        return render_template("guide.html")

    @app.get("/attacker")
    def attacker():
        return render_template("attacker.html", title="Attacker")

    @app.post("/attacker")
    def attack():
        try:
            directory = call(f"{registrar}/api/directory")["body"]["entries"]
            attacks = make_attacks(uploaded_json("certificate"), uploaded_json("envelope"), directory)
        except RegistrarProblem as e:
            flash(str(e))
        except (KeyError, TypeError, ValueError, IndexError):
            flash("Choose the signed certificate first and the envelope second.")
        else:
            return render_template("attacker.html", title="Attacker", attacks=attacks)
        return redirect("/attacker")

    return app


if __name__ == "__main__":
    serve(lambda data, registrar: create_app(data, registrar), 5005, registrar="http://127.0.0.1:5001")
