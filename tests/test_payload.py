"""Payload fields, canonical serialisation, and what the hash protects."""
import json

import pytest

from app.core import payload as pl


CARRIER_HASH = "a" * 64
NONCE = "b" * 32


def a_payload(**overrides):
    fields = dict(
        message="the hidden text",
        media_id="release-2026-034",
        media_type="image",
        carrier_hash=CARRIER_HASH,
        lsb_depth=3,
        metadata={"team": "Team 7", "author": "Izzul"},
        timestamp="2026-09-15T08:30:00+00:00",
        nonce=NONCE,
    )
    fields.update(overrides)
    return pl.build(**fields)


# building

def test_build_produces_every_required_field():
    assert set(a_payload()) == pl.REQUIRED_FIELDS


def test_build_generates_a_timestamp_when_not_given():
    made = pl.build("m", "id-1", "image", CARRIER_HASH, 1)
    assert made["timestamp"].endswith("+00:00")


def test_build_generates_a_random_nonce_when_not_given():
    first = pl.build("m", "id-1", "image", CARRIER_HASH, 1)
    second = pl.build("m", "id-1", "image", CARRIER_HASH, 1)
    assert first["nonce"] != second["nonce"]
    assert len(first["nonce"]) == pl.NONCE_BYTES * 2


def test_nonce_makes_identical_messages_serialise_differently():
    # An observer must not be able to tell the same message was embedded twice.
    first = pl.build("same message", "id-1", "image", CARRIER_HASH, 1)
    second = pl.build("same message", "id-1", "image", CARRIER_HASH, 1)
    assert pl.serialise(first) != pl.serialise(second)


def test_metadata_defaults_to_an_empty_object():
    assert pl.build("m", "id-1", "image", CARRIER_HASH, 1)["metadata"] == {}


def test_build_copies_metadata_rather_than_aliasing_it():
    supplied = {"team": "Team 7"}
    made = a_payload(metadata=supplied)
    supplied["team"] = "mutated"
    assert made["metadata"]["team"] == "Team 7"


def test_empty_message_is_allowed():
    assert a_payload(message="")["message"] == ""


# validation

@pytest.mark.parametrize("field", sorted(pl.REQUIRED_FIELDS))
def test_missing_field_is_rejected(field):
    broken = a_payload()
    del broken[field]
    with pytest.raises(pl.PayloadError):
        pl.validate(broken)


def test_unexpected_field_is_rejected():
    # A signed record must not smuggle fields past a verifier.
    smuggled = a_payload()
    smuggled["adminOverride"] = "true"
    with pytest.raises(pl.PayloadError):
        pl.validate(smuggled)


@pytest.mark.parametrize("bad", ["video", "", "IMAGE", None, 1])
def test_bad_media_type_is_rejected(bad):
    with pytest.raises(pl.PayloadError):
        a_payload(media_type=bad)


@pytest.mark.parametrize("bad", ["", "   ", None, 7])
def test_bad_media_id_is_rejected(bad):
    with pytest.raises(pl.PayloadError):
        a_payload(media_id=bad)


@pytest.mark.parametrize("bad", ["a" * 63, "a" * 65, "A" * 64, "z" * 64, "", None])
def test_bad_hash_is_rejected(bad):
    with pytest.raises(pl.PayloadError):
        a_payload(carrier_hash=bad)


@pytest.mark.parametrize("bad", ["b" * 31, "b" * 33, "B" * 32, "", 7])
def test_bad_nonce_is_rejected(bad):
    # None is not in this list: it is the sentinel that means "generate one".
    with pytest.raises(pl.PayloadError):
        a_payload(nonce=bad)


@pytest.mark.parametrize("bad", [0, 9, -1, True, 1.5, "3", None])
def test_bad_lsb_depth_is_rejected(bad):
    with pytest.raises(pl.PayloadError):
        a_payload(lsb_depth=bad)


@pytest.mark.parametrize("bad", ["not a date", "", 20260915])
def test_bad_timestamp_is_rejected(bad):
    # None is not in this list: it is the sentinel that means "stamp it now".
    with pytest.raises(pl.PayloadError):
        a_payload(timestamp=bad)


@pytest.mark.parametrize("bad", [{"team": 7}, {7: "team"}, "not a dict", [1, 2]])
def test_bad_metadata_is_rejected(bad):
    with pytest.raises(pl.PayloadError):
        a_payload(metadata=bad)


def test_non_object_payload_is_rejected():
    with pytest.raises(pl.PayloadError):
        pl.validate(["not", "an", "object"])


# canonical serialisation

def test_serialisation_sorts_keys():
    text = pl.serialise(a_payload()).decode()
    keys = [k for k in pl.REQUIRED_FIELDS]
    positions = [text.index(f'"{k}"') for k in sorted(keys)]
    assert positions == sorted(positions)


def test_serialisation_has_no_spaces():
    assert b'", "' not in pl.serialise(a_payload())
    assert b'": "' not in pl.serialise(a_payload())


def test_serialisation_is_deterministic():
    made = a_payload()
    assert pl.serialise(made) == pl.serialise(made)


def test_serialisation_is_independent_of_key_insertion_order():
    # Same fields must give the same bytes however the dict was built.
    forward = a_payload()
    reversed_order = {k: forward[k] for k in reversed(list(forward))}
    assert pl.serialise(forward) == pl.serialise(reversed_order)


def test_serialisation_rejects_an_invalid_payload():
    broken = a_payload()
    broken["lsbDepth"] = 99
    with pytest.raises(pl.PayloadError):
        pl.serialise(broken)


def test_unicode_message_survives_serialisation():
    made = a_payload(message="héllo — 世界")
    assert pl.parse(pl.serialise(made))["message"] == "héllo — 世界"


# parsing

def test_parse_round_trips():
    made = a_payload()
    assert pl.parse(pl.serialise(made)) == made


def test_parse_rejects_non_bytes():
    with pytest.raises(pl.PayloadError):
        pl.parse('{"message":"x"}')


def test_parse_rejects_malformed_json():
    with pytest.raises(pl.PayloadError):
        pl.parse(b'{"message":')


def test_parse_rejects_invalid_utf8():
    with pytest.raises(pl.PayloadError):
        pl.parse(b"\xff\xfe not utf-8")


def test_parse_rejects_valid_json_that_is_not_a_payload():
    with pytest.raises(pl.PayloadError):
        pl.parse(json.dumps({"hello": "world"}).encode())


def test_parse_rejects_a_json_array():
    with pytest.raises(pl.PayloadError):
        pl.parse(b'["message"]')


# what the hash protects

def test_matches_carrier_accepts_the_right_hash_and_depth():
    assert pl.matches_carrier(a_payload(), CARRIER_HASH, bootstrap_depth=3)


def test_matches_carrier_rejects_a_different_carrier():
    # A record lifted into another file: signature intact, hash wrong.
    assert not pl.matches_carrier(a_payload(), "c" * 64, bootstrap_depth=3)


def test_matches_carrier_rejects_a_depth_that_disagrees_with_the_bootstrap():
    # The bootstrap copy of the depth is unauthenticated; the payload copy is
    # signed. Disagreement means the bootstrap was edited after signing.
    assert not pl.matches_carrier(a_payload(), CARRIER_HASH, bootstrap_depth=7)


def test_matches_carrier_skips_the_depth_check_when_not_supplied():
    assert pl.matches_carrier(a_payload(), CARRIER_HASH)
