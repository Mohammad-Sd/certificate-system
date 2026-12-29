"""Hybrid encryption: AES-256-GCM for the document, RSA-OAEP for the AES key."""
import json
import secrets
from base64 import b64encode

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .keys import fingerprint
from .signing import canonical, decode

VERSION = "RSA-OAEP-SHA256+AES-256-GCM/v1"
TAG_BYTES = 16
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class NotAddressedToYou(Exception):
    pass


class TamperedEnvelope(Exception):
    pass


class MalformedEnvelope(TamperedEnvelope):
    pass


def seal(document, recipient_id, recipient_public_key):
    header = {
        "version": VERSION,
        "recipient": recipient_id,
        "recipient_key": fingerprint(recipient_public_key),
    }
    key = AESGCM.generate_key(bit_length=256)  # new key for every envelope
    nonce = secrets.token_bytes(12)
    # The header stays readable but is authenticated as associated data.
    sealed = AESGCM(key).encrypt(nonce, canonical(document), canonical(header))
    parts = {
        "wrapped_key": recipient_public_key.encrypt(key, OAEP),
        "nonce": nonce,
        "ciphertext": sealed[:-TAG_BYTES],
        "tag": sealed[-TAG_BYTES:],
    }
    return {"header": header, **{name: b64encode(v).decode() for name, v in parts.items()}}


def open_envelope(envelope, my_id, my_private_key):
    try:
        header = envelope["header"]
        version, recipient, key_id = header["version"], header["recipient"], header["recipient_key"]
        wrapped_key, nonce, ciphertext, tag = (
            decode(envelope[name])
            for name in ("wrapped_key", "nonce", "ciphertext", "tag")
        )
    except (KeyError, TypeError, ValueError):
        raise MalformedEnvelope("This file is not a well-formed envelope.") from None
    if version != VERSION:
        raise MalformedEnvelope("Unknown envelope version.")
    if recipient != my_id or key_id != fingerprint(my_private_key.public_key()):
        raise NotAddressedToYou("This envelope was encrypted for a different verifier.")
    if len(nonce) != 12 or len(tag) != TAG_BYTES:
        raise MalformedEnvelope("This file is not a well-formed envelope.")
    # One message for every failure below: telling an attacker which step failed
    # is what makes padding-oracle attacks possible.
    try:
        key = my_private_key.decrypt(wrapped_key, OAEP)
        plaintext = AESGCM(key).decrypt(nonce, ciphertext + tag, canonical(header))
        return json.loads(plaintext)
    except (InvalidTag, ValueError, RecursionError):
        raise TamperedEnvelope("Decryption failed: the envelope was changed.") from None
