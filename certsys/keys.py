"""RSA key generation, password-protected storage and fingerprints."""
import json
import os
import secrets
from base64 import b64decode, b64encode

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

KEY_BITS = 3072
MIN_PASSWORD_LENGTH = 12
SCRYPT = {"n": 2**17, "r": 8, "p": 1}


class WrongPassword(Exception):
    pass


def generate_private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)


def _stretch(password, salt):
    # The library's PKCS#8 encryption runs PBKDF2 with only 2048 rounds, which is
    # cheap to guess offline. Scrypt first makes every guess cost 128 MB of memory.
    key = Scrypt(salt=salt, length=32, **SCRYPT).derive(password.encode())
    return key.hex().encode()


def save_private_key(private_key, path, password):
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"The password needs at least {MIN_PASSWORD_LENGTH} characters.")
    salt = secrets.token_bytes(16)
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(_stretch(password, salt)),
    )
    # O_EXCL: never overwrite an existing key. 0o600: only the owner can read it.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"salt": b64encode(salt).decode(), "pkcs8": pem.decode()}, f)


def load_private_key(path, password):
    with open(path) as f:
        stored = json.load(f)
    secret = _stretch(password, b64decode(stored["salt"]))
    try:
        return serialization.load_pem_private_key(stored["pkcs8"].encode(), secret)
    except ValueError:
        raise WrongPassword("Wrong password.") from None


def public_pem(key):
    """PEM text of the public half of a private key."""
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def load_public_key(pem):
    key = serialization.load_pem_public_key(pem.encode())
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < KEY_BITS:
        raise ValueError(f"Only RSA public keys of at least {KEY_BITS} bits are accepted.")
    return key


def fingerprint(public_key):
    """SHA-256 of the DER public key, as hex."""
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize().hex()
