"""The four answers a verifier can get, and the order of the checks behind them."""
from .envelope import MalformedEnvelope, NotAddressedToYou, TamperedEnvelope, open_envelope
from .signing import BadSignature, verify

VALID = "Valid"
TAMPERED = "Tampered"
REVOKED = "Revoked"
NOT_ADDRESSED = "Not addressed to you"

# Shown on the result page: what each check does, and with which mechanism.
CHECKS = [
    ("Addressed to you", "The envelope names this verifier and its key fingerprint."),
    ("Decrypted without changes", "Your RSA private key unlocked the AES key, and the AES-GCM tag matched."),
    ("Signed by the registrar", "The RSA-PSS signature matches the registrar's public key."),
    ("Not revoked", "The serial is not on the registrar's signed revocation list."),
]


def check(envelope, my_id, my_private_key, registrar_key, revoked):
    """Return (answer, reason, certificate or None, number of CHECKS passed).

    revoked maps serial -> reason and must come from a revocation list whose
    signature has already been checked.
    """
    try:
        signed = open_envelope(envelope, my_id, my_private_key)
    except NotAddressedToYou as e:
        return NOT_ADDRESSED, str(e), None, 0
    except MalformedEnvelope as e:
        return TAMPERED, str(e), None, 0
    except TamperedEnvelope as e:
        return TAMPERED, str(e), None, 1
    try:
        certificate = verify(registrar_key, "certificate", signed)
    except BadSignature as e:
        return TAMPERED, str(e), None, 2
    if certificate["serial"] in revoked:
        reason = f"Revoked by the registrar: {revoked[certificate['serial']]}"
        return REVOKED, reason, certificate, 3
    return VALID, "Signed by the registrar, unchanged, and not revoked.", certificate, 4
