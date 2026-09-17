"""Signing and confidential-payload encryption.

These cover the two security claims the report has to defend: a signature
proves the payload came from the holder of the private key, and GCM proves
the ciphertext was not altered in transit.
"""
import os

import pytest

from app.core import cryptography as cg


MESSAGE = b'{"mediaId":"release-2026-034","message":"hello"}'


@pytest.fixture(scope="module")
def keypair():
    return cg.generate_keypair()


# keypairs

def test_generate_keypair_returns_pem_pair(keypair):
    private_pem, public_pem = keypair
    assert private_pem.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert public_pem.startswith(b"-----BEGIN PUBLIC KEY-----")


def test_keypairs_are_distinct():
    assert cg.generate_keypair()[0] != cg.generate_keypair()[0]


def test_load_private_key_rejects_a_public_key(keypair):
    with pytest.raises(ValueError):
        cg.load_private_key(keypair[1])


def test_fingerprint_is_stable_and_key_specific(keypair):
    public_pem = keypair[1]
    assert cg.public_key_fingerprint(public_pem) == cg.public_key_fingerprint(public_pem)
    assert cg.public_key_fingerprint(public_pem) != cg.public_key_fingerprint(cg.generate_keypair()[1])


def test_fingerprint_is_eight_hex_pairs(keypair):
    parts = cg.public_key_fingerprint(keypair[1]).split(":")
    assert len(parts) == 8
    assert all(len(p) == 2 for p in parts)


# signatures

def test_signature_is_fixed_64_bytes(keypair):
    # fips-186-3 gives raw r||s. DER would vary 70-72 and break the header's
    # fixed SIG_LEN assumption.
    assert len(cg.sign(keypair[0], MESSAGE)) == 64


def test_valid_signature_verifies(keypair):
    assert cg.verify(keypair[1], MESSAGE, cg.sign(keypair[0], MESSAGE))


def test_signature_rejects_modified_message(keypair):
    signature = cg.sign(keypair[0], MESSAGE)
    assert not cg.verify(keypair[1], MESSAGE + b" ", signature)


def test_signature_rejects_single_bit_flip_in_message(keypair):
    signature = cg.sign(keypair[0], MESSAGE)
    flipped = bytes([MESSAGE[0] ^ 1]) + MESSAGE[1:]
    assert not cg.verify(keypair[1], flipped, signature)


def test_signature_rejects_modified_signature(keypair):
    signature = bytearray(cg.sign(keypair[0], MESSAGE))
    signature[-1] ^= 1
    assert not cg.verify(keypair[1], MESSAGE, bytes(signature))


def test_signature_rejects_a_different_key(keypair):
    signature = cg.sign(keypair[0], MESSAGE)
    assert not cg.verify(cg.generate_keypair()[1], MESSAGE, signature)


@pytest.mark.parametrize("bad", [b"", b"not a pem", b"-----BEGIN PUBLIC KEY-----\nxx\n"])
def test_verify_returns_false_for_unusable_key(bad, keypair):
    # A failed check is an expected outcome for this tool, never an exception.
    assert cg.verify(bad, MESSAGE, cg.sign(keypair[0], MESSAGE)) is False


@pytest.mark.parametrize("bad", [b"", b"\x00" * 10, b"\x00" * 128])
def test_verify_returns_false_for_malformed_signature(bad, keypair):
    assert cg.verify(keypair[1], MESSAGE, bad) is False


# encryption

def test_encrypt_round_trips():
    key = os.urandom(32)
    iv, stored = cg.encrypt(key, MESSAGE)
    assert cg.decrypt(key, iv, stored) == MESSAGE


def test_encrypt_returns_twelve_byte_iv_and_appends_tag():
    iv, stored = cg.encrypt(os.urandom(32), MESSAGE)
    assert len(iv) == cg.IV_LEN == 12
    assert len(stored) == len(MESSAGE) + cg.TAG_LEN


def test_ciphertext_does_not_leak_plaintext():
    _, stored = cg.encrypt(os.urandom(32), MESSAGE)
    assert MESSAGE not in stored


def test_iv_is_fresh_every_call():
    # Reusing an IV under one key breaks GCM, so callers must not supply one.
    key = os.urandom(32)
    assert cg.encrypt(key, MESSAGE)[0] != cg.encrypt(key, MESSAGE)[0]


def test_decrypt_rejects_tampered_ciphertext():
    key = os.urandom(32)
    iv, stored = cg.encrypt(key, MESSAGE)
    tampered = bytearray(stored)
    tampered[0] ^= 1
    with pytest.raises(ValueError):
        cg.decrypt(key, iv, bytes(tampered))


def test_decrypt_rejects_tampered_tag():
    key = os.urandom(32)
    iv, stored = cg.encrypt(key, MESSAGE)
    tampered = bytearray(stored)
    tampered[-1] ^= 1
    with pytest.raises(ValueError):
        cg.decrypt(key, iv, bytes(tampered))


def test_decrypt_rejects_wrong_key():
    iv, stored = cg.encrypt(os.urandom(32), MESSAGE)
    with pytest.raises(ValueError):
        cg.decrypt(os.urandom(32), iv, stored)


def test_decrypt_rejects_wrong_iv():
    key = os.urandom(32)
    _, stored = cg.encrypt(key, MESSAGE)
    with pytest.raises(ValueError):
        cg.decrypt(key, os.urandom(12), stored)


def test_decrypt_rejects_body_too_short_for_a_tag():
    with pytest.raises(ValueError):
        cg.decrypt(os.urandom(32), os.urandom(12), b"\x00" * 4)


def test_sign_then_encrypt_order_lets_verifier_check_before_decrypting(keypair):
    # The record signs stored_body (ciphertext||tag), so a forged record is
    # rejected without ever touching the ciphertext.
    key = os.urandom(32)
    iv, stored = cg.encrypt(key, MESSAGE)
    signature = cg.sign(keypair[0], stored)
    assert cg.verify(keypair[1], stored, signature)
    assert cg.decrypt(key, iv, stored) == MESSAGE
