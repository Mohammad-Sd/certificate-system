"""The three web apps talking to each other over HTTP."""
import io
import json
import re
import sqlite3
import threading
import time
from base64 import b64decode

import pytest
from werkzeug.serving import make_server

from certsys import demo, holder, keys, registrar, trust, verifier
from certsys.signing import sign

PASSWORD = "correct horse battery"


def linked_files(page):
    """The JSON files behind a page's download links."""
    return [json.loads(b64decode(data)) for data in re.findall(r"data:application/json;base64,([\w+/=]+)", page)]


class Browser:
    def __init__(self, app):
        self.app = app
        self.client = app.test_client()

    def get(self, path="/"):
        return self.client.get(path)

    def post(self, path, **form):
        self.get()
        with self.client.session_transaction() as session:
            form["csrf"] = session["csrf"]
        return self.client.post(path, data=form, follow_redirects=True)

    def upload(self, path, content):
        if not isinstance(content, bytes):
            content = json.dumps(content).encode()
        return self.post(path, file=(io.BytesIO(content), "f.json"))


class World:
    """A registrar, a graduate and two approved verifiers."""

    def __init__(self, folder):
        registrar_app = registrar.create_app(folder / "registrar")
        self.server = make_server("127.0.0.1", 0, registrar_app, threaded=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.registrar = Browser(registrar_app)
        self.registrar.post("/unlock", password=PASSWORD, repeat=PASSWORD)
        self.registrar.get()
        self.fingerprint = keys.fingerprint(registrar_app.extensions["private_key"].public_key())

        self.graduate = Browser(holder.create_app(folder / "graduate", self.url))
        self.graduate.post("/pin", fingerprint=self.fingerprint)
        self.verifiers = {}
        for name in ("acme", "globex"):
            browser = Browser(verifier.create_app(folder / name, self.url, name, name.title()))
            browser.post("/unlock", password=PASSWORD, repeat=PASSWORD)
            browser.post("/pin", fingerprint=self.fingerprint)
            key = browser.app.extensions["private_key"].public_key()
            self.registrar.post(f"/verifiers/{name}/approve", fingerprint=keys.fingerprint(key))
            self.verifiers[name] = browser

    def issue(self, **changes):
        form = {"name": "Rana Khalil", "student_id": "100", "degree": "BE Computer", "gpa": "3.10",
                "date": "2026-06-30", "courses": "CENG625, Cryptography, A", **changes}
        page = self.registrar.post("/issue", **form).text
        serial = re.search(r"/certificates/([0-9A-F]{16})/file", page)[1]
        return serial, self.registrar.get(f"/certificates/{serial}/file").json

    def envelope(self, recipient="acme"):
        serial, signed = self.issue()
        self.graduate.upload("/import", signed)
        return serial, linked_files(self.graduate.post(f"/share/{serial}", verifier=recipient).text)[0]

    def check(self, envelope, by="acme"):
        page = self.verifiers[by].upload("/check", envelope).text
        found = re.search(r'class="answer[^>]*>\s*<h2>([^<]+)', page)
        return found[1] if found else page


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    w = World(tmp_path_factory.mktemp("world"))
    yield w
    w.server.shutdown()


def test_full_flow_then_revocation(world):
    serial, envelope = world.envelope()
    assert world.check(envelope) == "Valid"
    assert "Not revoked" in world.verifiers["acme"].post("/serial", serial=serial).text
    world.registrar.post(f"/certificates/{serial}/revoke", reason="Issued by mistake")
    assert world.check(envelope) == "Revoked"
    assert "Issued by mistake" in world.verifiers["acme"].post("/serial", serial=serial).text


def test_other_verifier_cannot_read_it(world):
    _, envelope = world.envelope("acme")
    page = world.verifiers["globex"].upload("/check", envelope).text
    assert "Not addressed to you" in page and "Rana" not in page


def test_every_attack_is_tampered(world, tmp_path):
    serial, envelope = world.envelope("acme")
    signed = world.registrar.get(f"/certificates/{serial}/file").json
    attacker = Browser(demo.create_app(tmp_path, world.url))
    files = {name: (io.BytesIO(json.dumps(content).encode()), "f.json")
             for name, content in (("certificate", signed), ("envelope", envelope))}
    attacks = linked_files(attacker.post("/attacker", **files).text)
    assert len(attacks) == 4
    for attack in attacks:
        assert world.check(attack, by=attack["header"]["recipient"]) == "Tampered"
    assert "certificate first" in attacker.upload("/attacker", signed).text


def test_result_page_shows_which_check_failed(world):
    _, envelope = world.envelope("acme")
    page = world.verifiers["acme"].upload("/check", envelope).text
    assert page.count("Passed:") == 4 and "Failed:" not in page
    page = world.verifiers["globex"].upload("/check", envelope).text
    assert "Failed: Addressed to you" in page and page.count("Not reached:") == 3


def test_guide_page(tmp_path, monkeypatch):
    names = ("Registrar", "Graduate", "Acme", "Globex", "Attacker")
    monkeypatch.setenv("CERTSYS_APPS", json.dumps([[n, f"http://{n}.test/"] for n in names]))
    page = Browser(demo.create_app(tmp_path, "http://unused.test")).get().text
    assert all(f'href="http://{n}.test/"' in page for n in names)


def test_graduate_app_refuses_an_edited_certificate(world):
    serial, signed = world.issue()
    signed["body"]["gpa"] = "4.00"
    assert "signature does not match" in world.graduate.upload("/import", signed).text
    assert serial not in world.graduate.get().text


@pytest.mark.parametrize("content", [b"", b"not json", b"[]", b"[" * 100000, b"\xff\xfe"])
def test_junk_uploads(world, content):
    assert "not a valid file" in world.check(content)


def test_invalid_certificate_forms(world):
    for bad in ({"gpa": "4.50"}, {"gpa": "3.1"}, {"gpa": "3.\u0664\u0665"}, {"name": " "}, {"date": "yesterday"}, {"courses": "one"}):
        with pytest.raises(TypeError):  # no serial on the page: nothing was issued
            world.issue(**bad)


def test_pages_need_the_password_and_a_csrf_token(world):
    stranger = world.registrar.app.test_client()
    assert "Unlock your private key" in stranger.get("/").text
    with stranger.session_transaction() as session:
        token = session["csrf"]
    assert stranger.post("/issue", data={"csrf": token}).status_code == 403
    assert world.registrar.client.post("/issue", data={}).status_code == 400


def test_new_unlock_ends_older_sessions(tmp_path):
    app = registrar.create_app(tmp_path)
    first, second = Browser(app), Browser(app)
    first.post("/unlock", password=PASSWORD, repeat=PASSWORD)
    second.post("/unlock", password=PASSWORD)
    assert "Issue a certificate" in second.get().text
    assert "Issue a certificate" not in first.get().text
    first.post("/lock")
    assert "Issue a certificate" in second.get().text


def test_qr_code_and_no_caching(world):
    serial, _ = world.issue()
    response = world.registrar.get(f"/certificates/{serial}/qr.svg")
    assert b"<svg" in response.data and response.headers["Cache-Control"] == "no-store"


def test_wrong_password(world):
    stranger = Browser(world.registrar.app)
    assert "Wrong password" in stranger.post("/unlock", password="not the password").text
    assert "Issue a certificate" not in stranger.get().text


def test_verifier_id_cannot_be_taken_over(world, other_private):
    with pytest.raises(trust.RegistrarProblem, match="already registered"):
        trust.call(f"{world.url}/api/verifiers", {
            "id": "acme", "name": "Acme", "public_key": keys.public_pem(other_private)})


def test_unapproved_verifier_is_not_in_the_directory(world, other_private):
    trust.call(f"{world.url}/api/verifiers", {
        "id": "newcomer", "name": "Newcomer", "public_key": keys.public_pem(other_private)})
    assert "newcomer" not in trust.call(f"{world.url}/api/directory")["body"]["entries"]


def test_wrong_registrar_fingerprint_refused(world, tmp_path):
    graduate = Browser(holder.create_app(tmp_path, world.url))
    assert "Do not trust it" in graduate.post("/pin", fingerprint="00" * 32).text


# A registrar server that lies. The verifier must give no answer at all.

@pytest.fixture
def server_sends(world, monkeypatch):
    real = trust.call

    def use(change):
        monkeypatch.setattr(trust, "call", lambda url, data=None: change(real(url, data)))
    return use


def test_forged_revocation_list(world, server_sends, other_private):
    _, envelope = world.envelope()
    server_sends(lambda answer: sign(other_private, "revocations", answer["body"]))
    assert "not signed by the registrar" in world.check(envelope)


def test_old_revocation_list_replayed(world, server_sends):
    serial, envelope = world.envelope()
    world.check(envelope)
    old = trust.call(f"{world.url}/api/revocations")
    world.registrar.post(f"/certificates/{serial}/revoke", reason="Fraud")
    assert world.check(envelope) == "Revoked"
    server_sends(lambda answer: old)
    assert "older revocations list" in world.check(envelope)


def test_expired_revocation_list(world, monkeypatch):
    _, envelope = world.envelope()
    trust.call(f"{world.url}/api/revocations")
    later = time.time() + 25 * 3600

    class Clock:
        time = staticmethod(lambda: later)
    monkeypatch.setattr(trust, "time", Clock)
    assert "out of date" in world.check(envelope)


def test_registrar_unreachable(world, monkeypatch):
    _, envelope = world.envelope()

    def down(url, data=None):
        raise trust.RegistrarProblem("The registrar's server can't be reached.")
    monkeypatch.setattr(trust, "call", down)
    assert "Not checked" in world.check(envelope)


def test_database_has_no_private_key(world):
    folder = world.registrar.app.config["DATA"]
    dump = "\n".join(sqlite3.connect(folder / "app.db").iterdump())
    assert "PRIVATE KEY" not in dump


def test_errors_are_readable_pages(world):
    page = world.registrar.get("/certificates/unknown")
    assert page.status_code == 404 and "Back to the Registrar page" in page.text
    expired = world.registrar.client.post("/issue")
    assert expired.status_code == 400 and "This form has expired" in expired.text
