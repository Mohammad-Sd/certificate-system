"""RSA-PSS signatures over JSON documents."""
import json
from base64 import b64decode, b64encode

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256.digest_size)


class BadSignature(Exception):
    pass


def canonical(value):
    """One fixed byte encoding per JSON value, so signer and checker hash the same bytes."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def decode(text):
    """Strict base64. Ordinary decoding ignores spare bits in the last character,
    so two different texts could stand for the same bytes."""
    data = b64decode(text, validate=True)
    if b64encode(data).decode() != text:
        raise ValueError("Not canonical base64.")
    return data


def sign(private_key, kind, body):
    """Sign body. kind (e.g. "certificate") is signed too, so that a signature
    made for one kind of document is never accepted for another."""
    message = canonical({"kind": kind, "body": body})
    signature = private_key.sign(message, PSS, hashes.SHA256())
    return {"kind": kind, "body": body, "signature": b64encode(signature).decode()}


def verify(public_key, kind, signed):
    """Return the signed body, or raise BadSignature."""
    try:
        if signed["kind"] != kind:
            raise BadSignature(f"This is not a signed {kind}.")
        message = canonical({"kind": kind, "body": signed["body"]})
        signature = decode(signed["signature"])
        public_key.verify(signature, message, PSS, hashes.SHA256())
    except (InvalidSignature, KeyError, TypeError, ValueError, RecursionError):
        raise BadSignature("The registrar's signature does not match this document.") from None
    return signed["body"]
