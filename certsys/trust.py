"""How the graduate and verifier apps decide what to believe from the registrar's server.

The registrar's key is accepted only if it matches a fingerprint the user got some
other way (printed on paper, by phone). After that the key is stored locally, and
everything the server sends must be signed with it. So a hacked or fake server
can refuse to answer, but it can't invent keys, certificates or revocations.
"""
import json
import time
import urllib.error
import urllib.request

from . import keys
from .signing import BadSignature, verify
from .web import get_setting, set_setting


class RegistrarProblem(Exception):
    """The registrar can't be reached, or what it sent can't be trusted."""


def call(url, data=None):
    body = json.dumps(data).encode() if data is not None else None
    request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)
    except urllib.error.HTTPError as e:
        if e.code == 503:
            raise RegistrarProblem("The registrar has not set up its key yet.") from None
        try:
            message = json.load(e)["error"]
        except (ValueError, KeyError, TypeError):
            message = f"The registrar's server answered with error {e.code}."
        raise RegistrarProblem(message) from None
    except (OSError, ValueError):
        raise RegistrarProblem("The registrar's server can't be reached.") from None


def pin_registrar(url, expected_fingerprint):
    expected = "".join(expected_fingerprint.split()).lower()
    try:
        pem = call(f"{url}/api/public-key")["public_key"]
        actual = keys.fingerprint(keys.load_public_key(pem))
    except (KeyError, TypeError, ValueError, AttributeError):
        raise RegistrarProblem("The registrar's server sent an invalid key.") from None
    if actual != expected:
        raise RegistrarProblem("The server's key does not have that fingerprint. Do not trust it.")
    set_setting("registrar_key", pem)


def registrar_key():
    """The pinned key, or None before setup."""
    pem = get_setting("registrar_key")
    return keys.load_public_key(pem) if pem else None


def fetch_list(url, kind):
    """Entries of the signed "directory" or "revocations" list, if it is authentic and current."""
    try:
        body = verify(registrar_key(), kind, call(f"{url}/api/{kind}"))
    except BadSignature:
        raise RegistrarProblem(f"The {kind} list is not signed by the registrar.") from None
    if body["expires_at"] < time.time():
        raise RegistrarProblem(f"The {kind} list is out of date.")
    # Replaying an older list would hide a recent revocation.
    if body["number"] < int(get_setting(f"last_{kind}", 0)):
        raise RegistrarProblem(f"The server sent an older {kind} list than before.")
    set_setting(f"last_{kind}", body["number"])
    return body["entries"]
