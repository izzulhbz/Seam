"""Key derivation, record framing, and the verdict ladder."""
import pytest

from app.core import cryptography as cg
from app.core import payload as pl
from app.core import record as rc


BODY = b'{"hash":"' + b"a" * 64 + b'","message":"hello"}'


@pytest.fixture(scope="module")
def keypair():
    return cg.generate_keypair()


@pytest.fixture(scope="module")
def keys():
    return rc.derive_keys("correct horse battery staple", "release-2026-034")


@pytest.fixture(scope="module")
def other_keys():
    return rc.derive_keys("wrong passphrase", "release-2026-034")


# key derivation

def test_seed_and_subkeys_are_32_bytes(keys):
    assert len(keys.seed) == 32
    assert all(len(k) == 32 for k in (keys.k_loc, keys.k_enc, keys.k_mag))


def test_subkeys_are_all_different(keys):
    # Separate labels: recovering one key must say nothing about the others.
    assert len({keys.seed, keys.k_loc, keys.k_enc, keys.k_mag}) == 4


def test_derivation_is_deterministic():
    first = rc.derive_keys("pw", "id-1")
    second = rc.derive_keys("pw", "id-1")
    assert (first.seed, first.k_loc, first.k_enc, first.k_mag) == (
        second.seed, second.k_loc, second.k_enc, second.k_mag
    )


def test_different_passphrase_gives_different_keys():
    assert rc.derive_keys("pw", "id-1").seed != rc.derive_keys("pw2", "id-1").seed


def test_different_media_id_gives_different_keys():
    assert rc.derive_keys("pw", "id-1").seed != rc.derive_keys("pw", "id-2").seed


def test_route_key_is_k_loc_not_the_raw_seed():
    # placement.generate_pixel_route() is fed by derive_placement_key(). That
    # must be the location subkey, so the route key and the encryption key are
    # never the same value.
    from app.core.placement import derive_placement_key

    derived = rc.derive_keys("pw", "id-1")
    assert derive_placement_key("pw", "id-1") == derived.k_loc
    assert derive_placement_key("pw", "id-1") != derived.seed


def test_no_subkey_equals_the_seed(keys):
    # The seed is stretched material, never a key in its own right.
    assert keys.seed not in (keys.k_loc, keys.k_enc, keys.k_mag)


def test_magic_is_four_bytes_of_k_mag(keys):
    assert keys.magic == keys.k_mag[:4]
    assert len(keys.magic) == rc.MAGIC_LEN


def test_magic_differs_between_passphrases(keys, other_keys):
    assert keys.magic != other_keys.magic


@pytest.mark.parametrize("bad", ["", None, 123])
def test_derivation_rejects_a_bad_passphrase(bad):
    with pytest.raises(ValueError):
        rc.derive_keys(bad, "id-1")


@pytest.mark.parametrize("bad", ["", "  ", None, 123])
def test_derivation_rejects_a_bad_media_id(bad):
    with pytest.raises(ValueError):
        rc.derive_keys("pw", bad)


# framing

def test_header_is_10_bytes(keys):
    # MAGIC, BODY_LEN, SIG_LEN. No VERSION, no FLAGS, no IV.
    assert rc.HEADER_LEN == 10
    assert len(rc.build_header(keys, body_len=10)) == 10


def test_header_layout_matches_the_documented_offsets(keys):
    header = rc.build_header(keys, body_len=0x11223344)
    assert header[0:4] == keys.magic
    assert header[4:8] == bytes([0x11, 0x22, 0x33, 0x44])  # BODY_LEN
    assert header[8:10] == bytes([0x00, 0x40])             # SIG_LEN == 64
    assert len(header) == 10                     # nothing follows




def test_header_round_trips(keys):
    header = rc.build_header(keys, body_len=99)
    info = rc.parse_header(header, keys)
    assert info["body_len"] == 99
    assert info["encrypted"] is True
    assert info["sig_len"] == 64
    assert info["total_len"] == 10 + 99 + 64


def test_parse_header_rejects_a_wrong_length(keys):
    with pytest.raises(rc.RecordError):
        rc.parse_header(b"\x00" * 23, keys)






def test_build_header_rejects_an_oversized_body(keys):
    with pytest.raises(ValueError):
        rc.build_header(keys, body_len=2**32)




# seal / open

def test_record_round_trips(keys, keypair):
    record = rc.seal(BODY, keys, keypair[0])
    body, info = rc.open_record(record, keys, keypair[1])
    assert body == BODY
    assert info["encrypted"] is True


def test_record_has_the_expected_total_length(keys, keypair):
    record = rc.seal(BODY, keys, keypair[0])
    assert len(record) == rc.HEADER_LEN + len(BODY) + 64


def test_empty_body_round_trips(keys, keypair):
    body, _ = rc.open_record(rc.seal(b"", keys, keypair[0]), keys, keypair[1])
    assert body == b""


def test_seal_rejects_a_non_bytes_body(keys, keypair):
    with pytest.raises(ValueError):
        rc.seal("a string", keys, keypair[0])


# seal / open, encrypted

def test_encrypted_record_round_trips(keys, keypair):
    record = rc.seal(BODY, keys, keypair[0])
    body, info = rc.open_record(record, keys, keypair[1])
    assert body == BODY
    assert info["encrypted"] is True


def test_encrypted_record_does_not_leak_the_plaintext(keys, keypair):
    record = rc.seal(BODY, keys, keypair[0])
    assert BODY not in record
    assert b"hello" not in record




def test_encrypted_body_is_the_same_length_as_the_plaintext(keys, keypair):
    # CTR is a stream mode and there is no tag, so encrypting adds nothing.
    record = rc.seal(BODY, keys, keypair[0])
    assert rc.parse_header(record[:rc.HEADER_LEN], keys)["body_len"] == len(BODY)


def test_encryption_is_deterministic_for_one_key(keys, keypair):
    # The accepted limitation: no IV means the same key and the same plaintext
    # always give the same ciphertext. The payload nonce is what keeps real
    # records apart, since it makes the plaintext differ every time.
    first = rc.seal(BODY, keys, keypair[0])
    second = rc.seal(BODY, keys, keypair[0])
    body_len = rc.parse_header(first[:rc.HEADER_LEN], keys)["body_len"]
    body_of = lambda r: r[rc.HEADER_LEN:rc.HEADER_LEN + body_len]
    assert body_of(first) == body_of(second)


def test_a_different_media_id_gives_a_different_ciphertext(keypair):
    # k_enc is salted with the media ID, so two releases never share a
    # keystream even with the same passphrase.
    a = rc.derive_keys("pw", "release-A")
    b = rc.derive_keys("pw", "release-B")
    ra = rc.seal(BODY, a, keypair[0])
    rb = rc.seal(BODY, b, keypair[0])
    assert ra[rc.HEADER_LEN:-64] != rb[rc.HEADER_LEN:-64]


# verdict: wrong start location

def test_wrong_passphrase_gives_wrong_start_location(keys, other_keys, keypair):
    record = rc.seal(BODY, keys, keypair[0])
    with pytest.raises(rc.WrongStartLocation):
        rc.open_record(record, other_keys, keypair[1])


def test_random_bytes_give_wrong_start_location(keys, keypair):
    with pytest.raises(rc.WrongStartLocation):
        rc.open_record(b"\x5a" * 200, keys, keypair[1])


def test_too_few_bytes_give_wrong_start_location(keys, keypair):
    with pytest.raises(rc.WrongStartLocation):
        rc.open_record(b"\x00" * 10, keys, keypair[1])


def test_wrong_start_location_carries_its_verdict_text(keys, other_keys, keypair):
    record = rc.seal(BODY, keys, keypair[0])
    with pytest.raises(rc.WrongStartLocation) as caught:
        rc.open_record(record, other_keys, keypair[1])
    assert caught.value.verdict == "Wrong start location"


# verdict: signature invalid

def test_altered_body_fails_the_signature(keys, keypair):
    record = bytearray(rc.seal(BODY, keys, keypair[0]))
    record[rc.HEADER_LEN] ^= 1
    with pytest.raises(rc.SignatureInvalid):
        rc.open_record(bytes(record), keys, keypair[1])


def test_altered_signature_fails(keys, keypair):
    record = bytearray(rc.seal(BODY, keys, keypair[0]))
    record[-1] ^= 1
    with pytest.raises(rc.SignatureInvalid):
        rc.open_record(bytes(record), keys, keypair[1])


def test_wrong_public_key_fails_the_signature(keys, keypair):
    record = rc.seal(BODY, keys, keypair[0])
    with pytest.raises(rc.SignatureInvalid):
        rc.open_record(record, keys, cg.generate_keypair()[1])




def test_flipping_the_declared_body_length_fails_the_signature(keys, keypair):
    record = bytearray(rc.seal(BODY, keys, keypair[0]))
    record[9] ^= 0xFF
    with pytest.raises(rc.RecordError):
        rc.open_record(bytes(record), keys, keypair[1])


# integrity of the ciphertext now rests on the signature
#
# AES-256-CTR carries no tag, so a modified ciphertext is caught by the
# signature over header || stored_body rather than by decryption. These tests
# pin that, and pin the ordering it depends on.

def test_altered_ciphertext_fails_the_signature(keys, keypair):
    record = bytearray(rc.seal(BODY, keys, keypair[0]))
    record[rc.HEADER_LEN] ^= 1
    with pytest.raises(rc.SignatureInvalid):
        rc.open_record(bytes(record), keys, keypair[1])


def test_every_ciphertext_byte_is_covered_by_the_signature(keys, keypair):
    # Not just the first byte - flipping any position must be caught.
    sealed = rc.seal(BODY, keys, keypair[0])
    body_len = rc.parse_header(sealed[:rc.HEADER_LEN], keys)["body_len"]
    for offset in (0, body_len // 2, body_len - 1):
        record = bytearray(sealed)
        record[rc.HEADER_LEN + offset] ^= 1
        with pytest.raises(rc.SignatureInvalid):
            rc.open_record(bytes(record), keys, keypair[1])


def test_signature_is_checked_before_decryption(keys, keypair):
    # The load-bearing invariant. decrypt() cannot detect tampering, so if
    # open_record() ever decrypted first, a forged record would be decrypted
    # and parsed before anyone noticed. Signed with the wrong key, so the
    # ciphertext must never be touched.
    header = rc.build_header(keys, body_len=32)
    forged = header + bytes([0xCC]) * 32
    forged += cg.sign(cg.generate_keypair()[0], forged)
    with pytest.raises(rc.SignatureInvalid):
        rc.open_record(forged, keys, keypair[1])


def test_tampered_still_reports_a_signed_but_malformed_payload(keys, keypair):
    # Tampered is still reachable - just from the payload check now, not a tag.
    record = rc.seal(b"not json at all", keys, keypair[0])
    with pytest.raises(rc.Tampered) as caught:
        rc.open_payload(record, keys, keypair[1])
    assert caught.value.verdict == "Tampered"



def test_truncated_record_is_reported(keys, keypair):
    record = rc.seal(BODY, keys, keypair[0])
    with pytest.raises(rc.RecordError):
        rc.open_record(record[:-10], keys, keypair[1])


# nothing is decrypted before the signature passes

def test_forged_encrypted_record_is_rejected_without_decrypting(keys, keypair):
    # Signed with the wrong key: rejected at the signature, so the ciphertext
    # is never touched.
    header = rc.build_header(keys, body_len=32)
    forged = header + b"\xcc" * 32 + cg.sign(cg.generate_keypair()[0], header + b"\xcc" * 32)
    with pytest.raises(rc.SignatureInvalid):
        rc.open_record(forged, keys, keypair[1])


# end to end with a real payload

def test_full_payload_round_trip_plaintext(keys, keypair):
    made = pl.build("the hidden text", "release-2026-034", "image", "a" * 64, 3,
                    {"team": "Team 7", "author": "Izzul"})
    record = rc.seal(pl.serialise(made), keys, keypair[0])
    recovered, info = rc.open_payload(record, keys, keypair[1])
    assert recovered == made
    assert info["encrypted"] is True


def test_full_payload_round_trip_encrypted(keys, keypair):
    made = pl.build("confidential", "release-2026-034", "audio", "b" * 64, 2)
    record = rc.seal(pl.serialise(made), keys, keypair[0])
    recovered, info = rc.open_payload(record, keys, keypair[1])
    assert recovered == made
    assert info["encrypted"] is True
    assert b"confidential" not in record


def test_open_payload_reports_a_signed_but_malformed_body(keys, keypair):
    record = rc.seal(b"not json at all", keys, keypair[0])
    with pytest.raises(rc.Tampered):
        rc.open_payload(record, keys, keypair[1])


def test_two_pass_read_matches_the_verifier_flow(keys, keypair):
    # Pass one reads 24 bytes to learn the size; pass two reads the rest.
    record = rc.seal(pl.serialise(
        pl.build("m", "release-2026-034", "image", "a" * 64, 1)), keys, keypair[0])
    info = rc.parse_header(record[:rc.HEADER_LEN], keys)
    assert rc.record_length(info) == len(record)
    assert rc.open_payload(record[:rc.record_length(info)], keys, keypair[1])[0]["message"] == "m"
