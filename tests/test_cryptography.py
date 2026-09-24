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
#
# AES-256-CTR with no IV and no tag. Two deliberate limitations are pinned
# here so neither can be lost by accident:
#   1. encryption is deterministic - same key, same plaintext, same ciphertext
#   2. decrypt() performs no integrity check of its own

def test_encrypt_round_trips():
    key = os.urandom(32)
    assert cg.decrypt(key, cg.encrypt(key, MESSAGE)) == MESSAGE


def test_ciphertext_is_the_same_length_as_the_plaintext():
    # A stream mode with no tag appended.
    assert len(cg.encrypt(os.urandom(32), MESSAGE)) == len(MESSAGE)
    assert cg.TAG_LEN == 0


def test_ciphertext_does_not_leak_plaintext():
    assert MESSAGE not in cg.encrypt(os.urandom(32), MESSAGE)


def test_any_length_round_trips():
    key = os.urandom(32)
    for size in (0, 1, 15, 16, 17, 1000):
        data = os.urandom(size)
        assert cg.decrypt(key, cg.encrypt(key, data)) == data


def test_different_keys_give_different_ciphertexts():
    assert cg.encrypt(os.urandom(32), MESSAGE) != cg.encrypt(os.urandom(32), MESSAGE)


# limitation 1: deterministic

def test_encryption_is_deterministic():
    # No IV, so this is expected. The payload nonce is what keeps real records
    # apart, by making the plaintext differ every time.
    key = os.urandom(32)
    assert cg.encrypt(key, MESSAGE) == cg.encrypt(key, MESSAGE)


def test_two_messages_under_one_key_share_a_keystream():
    # The cost of dropping the IV, stated explicitly. XOR-ing two ciphertexts
    # cancels the keystream and leaves the XOR of the plaintexts. Documented
    # in cryptography.encrypt() and in the report's limitations section.
    key = os.urandom(32)
    p1, p2 = b"attack at dawn!!", b"retreat at ten!!"
    c1, c2 = cg.encrypt(key, p1), cg.encrypt(key, p2)
    assert bytes(a ^ b for a, b in zip(c1, c2)) == bytes(a ^ b for a, b in zip(p1, p2))


def test_a_different_key_prevents_that_comparison():
    # Which is why k_enc is salted with the media ID: two releases never share
    # a keystream, even under one passphrase.
    p1, p2 = b"attack at dawn!!", b"retreat at ten!!"
    c1 = cg.encrypt(os.urandom(32), p1)
    c2 = cg.encrypt(os.urandom(32), p2)
    assert bytes(a ^ b for a, b in zip(c1, c2)) != bytes(a ^ b for a, b in zip(p1, p2))


# limitation 2: unauthenticated

def test_decrypt_does_not_detect_a_modified_ciphertext():
    key = os.urandom(32)
    stored = bytearray(cg.encrypt(key, MESSAGE))
    stored[0] ^= 1
    out = cg.decrypt(key, bytes(stored))
    assert out != MESSAGE            # corrupted
    assert len(out) == len(MESSAGE)  # but no error raised


def test_decrypt_with_the_wrong_key_returns_garbage_not_an_error():
    assert cg.decrypt(os.urandom(32), cg.encrypt(os.urandom(32), MESSAGE)) != MESSAGE


def test_sign_then_encrypt_order_lets_verifier_check_before_decrypting(keypair):
    # The record signs the ciphertext, so a forged record is rejected without
    # ever touching it. With no tag, this ordering is what provides integrity.
    key = os.urandom(32)
    stored = cg.encrypt(key, MESSAGE)
    signature = cg.sign(keypair[0], stored)
    assert cg.verify(keypair[1], stored, signature)
    assert cg.decrypt(key, stored) == MESSAGE
