"""Keys, signatures, envelopes and the four answers, without the web apps."""
import copy
import os
from base64 import b64decode, b64encode

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from certsys import keys
from certsys.envelope import NotAddressedToYou, TamperedEnvelope, open_envelope, seal
from certsys.signing import BadSignature, canonical, sign, verify
from certsys.verification import NOT_ADDRESSED, REVOKED, TAMPERED, VALID, check

BODY = {"name": "Rana Khalil", "student_id": "100", "degree": "BE", "gpa": "3.10",
        "date": "2026-06-30", "courses": [], "serial": "AB12"}


def flip(text, position=0):
    data = bytearray(b64decode(text))
    data[position] ^= 1
    return b64encode(data).decode()


@pytest.fixture
def signed(registrar_private):
    return sign(registrar_private, "certificate", BODY)


@pytest.fixture
def envelope(signed, acme_private):
    return seal(signed, "acme", acme_private.public_key())


@pytest.fixture
def answer(acme_private, registrar_private):
    def run(envelope, my_id="acme", key=acme_private, revoked={}):
        return check(envelope, my_id, key, registrar_private.public_key(), revoked)[0]
    return run


# Keys

def test_key_file_round_trip_and_wrong_password(tmp_path, acme_private):
    path = tmp_path / "k.json"
    keys.save_private_key(acme_private, path, "a long password")
    loaded = keys.load_private_key(path, "a long password")
    assert keys.fingerprint(loaded.public_key()) == keys.fingerprint(acme_private.public_key())
    with pytest.raises(keys.WrongPassword):
        keys.load_private_key(path, "a wrong password")


def test_key_file_is_encrypted_private_and_never_overwritten(tmp_path, acme_private):
    path = tmp_path / "k.json"
    keys.save_private_key(acme_private, path, "a long password")
    assert "BEGIN ENCRYPTED PRIVATE KEY" in path.read_text()
    if os.name != "nt":  # Windows has no owner/group/other permission bits
        assert path.stat().st_mode & 0o077 == 0
    with pytest.raises(FileExistsError):
        keys.save_private_key(acme_private, path, "a long password")


def test_short_password_refused(tmp_path, acme_private):
    with pytest.raises(ValueError):
        keys.save_private_key(acme_private, tmp_path / "k.json", "short")


def test_weak_public_key_refused():
    pem = keys.public_pem(rsa.generate_private_key(65537, 1024))
    with pytest.raises(ValueError):
        keys.load_public_key(pem)


# Signatures

def test_signature_survives_reordered_json(signed, registrar_private):
    reordered = {**signed, "body": dict(reversed(signed["body"].items()))}
    assert verify(registrar_private.public_key(), "certificate", reordered) == BODY


@pytest.mark.parametrize("field", BODY)
def test_editing_any_field_breaks_the_signature(field, signed, registrar_private):
    edited = copy.deepcopy(signed)
    edited["body"][field] = "changed"
    with pytest.raises(BadSignature):
        verify(registrar_private.public_key(), "certificate", edited)


def test_signature_cannot_be_reused_for_another_kind(registrar_private):
    signed_list = sign(registrar_private, "revocations", BODY)
    signed_list["kind"] = "certificate"
    with pytest.raises(BadSignature):
        verify(registrar_private.public_key(), "certificate", signed_list)


# Envelopes

def test_envelope_hides_the_document(envelope):
    assert "Rana" not in str(envelope) and "3.10" not in str(envelope)


def test_two_envelopes_share_no_key_or_nonce(signed, acme_private):
    a, b = (seal(signed, "acme", acme_private.public_key()) for _ in range(2))
    for part in ("wrapped_key", "nonce", "ciphertext", "tag"):
        assert a[part] != b[part]


@pytest.mark.parametrize("part", ["wrapped_key", "nonce", "ciphertext", "tag"])
def test_one_flipped_bit_is_tampering(part, envelope, answer):
    envelope[part] = flip(envelope[part])
    assert answer(envelope) == TAMPERED


def test_every_character_of_the_tag_matters(envelope, answer):
    # The last character before "==" has spare bits that plain base64 decoding ignores.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    last = alphabet.index(envelope["tag"][21])
    changed = envelope["tag"][:21] + alphabet[last + 1] + "=="
    assert b64decode(changed) == b64decode(envelope["tag"])
    assert answer({**envelope, "tag": changed}) == TAMPERED


def test_header_is_authenticated(signed, acme_private):
    # Correct key, but the ID in the header is changed to match a renamed recipient.
    envelope = seal(signed, "acme", acme_private.public_key())
    envelope["header"]["recipient"] = "acme2"
    with pytest.raises(TamperedEnvelope):
        open_envelope(envelope, "acme2", acme_private)


def test_every_decryption_failure_looks_the_same(envelope, acme_private):
    messages = set()
    for part in ("wrapped_key", "ciphertext", "tag"):
        with pytest.raises(TamperedEnvelope) as error:
            open_envelope({**envelope, part: flip(envelope[part])}, "acme", acme_private)
        messages.add(str(error.value))
    assert len(messages) == 1


@pytest.mark.parametrize("bad", [
    {}, {"header": None}, {"header": []}, {"header": {"version": "x"}},
])
def test_malformed_envelopes(bad, answer):
    assert answer(bad) == TAMPERED


@pytest.mark.parametrize("change", [
    {"wrapped_key": "not base64!"}, {"nonce": ""}, {"tag": ""}, {"ciphertext": None}, {"wrapped_key": ""},
])
def test_malformed_parts(change, envelope, answer):
    assert answer({**envelope, **change}) == TAMPERED


# The four answers

@pytest.mark.parametrize("change, passed", [
    ({}, 4), ({"nonce": ""}, 0), ({"tag": "AAAAAAAAAAAAAAAAAAAAAA=="}, 1),
])
def test_number_of_checks_passed(change, passed, envelope, acme_private, registrar_private):
    result = check({**envelope, **change}, "acme", acme_private, registrar_private.public_key(), {})
    assert result[3] == passed


def test_valid(envelope, answer):
    assert answer(envelope) == VALID


def test_revoked(envelope, answer):
    assert answer(envelope, revoked={"AB12": "Issued by mistake"}) == REVOKED


def test_wrong_recipient(envelope, answer, other_private):
    assert answer(envelope, my_id="globex", key=other_private) == NOT_ADDRESSED


def test_wrong_key_with_the_right_id(envelope, answer, other_private):
    assert answer(envelope, key=other_private) == NOT_ADDRESSED


def test_redirected_envelope(envelope, answer, other_private):
    envelope["header"].update(recipient="globex", recipient_key=keys.fingerprint(other_private.public_key()))
    assert answer(envelope, my_id="globex", key=other_private) == TAMPERED


def test_edited_gpa_in_a_fresh_envelope(signed, acme_private, answer):
    # GCM is fine here, because the attacker encrypted it. Only the signature catches it.
    signed["body"] = {**signed["body"], "gpa": "4.00"}
    assert answer(seal(signed, "acme", acme_private.public_key())) == TAMPERED


def test_deeply_nested_document(acme_private, answer, monkeypatch):
    nested = b"[" * 50000 + b"]" * 50000
    monkeypatch.setattr("certsys.envelope.canonical",
                        lambda value: nested if value == "nested" else canonical(value))
    assert answer(seal("nested", "acme", acme_private.public_key())) == TAMPERED


def test_attackers_own_signature(acme_private, other_private, answer):
    forged = sign(other_private, "certificate", BODY)
    assert answer(seal(forged, "acme", acme_private.public_key())) == TAMPERED


@pytest.mark.parametrize("document", [None, [], "text", {"kind": "certificate"}])
def test_junk_inside_a_good_envelope(document, acme_private, answer):
    assert answer(seal(document, "acme", acme_private.public_key())) == TAMPERED
