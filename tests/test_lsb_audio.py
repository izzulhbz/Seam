import wave

import numpy as np
import pytest

from app.core import lsb_audio
from app.core.lsb_audio import (
    BEACON,
    BOOTSTRAP_STRUCT,
    RESERVED_UNITS,
    BootstrapMissing,
    build_bootstrap,
    capacity_bits,
    embed,
    embed_bootstrap,
    extract,
    load_wav,
    parse_bootstrap,
    plan,
    read_bootstrap,
    read_slots,
    save_wav,
    write_slots,
)
from app.core.placement import derive_start_slot, generate_slot_route
from app.core.record import HEADER_LEN, derive_keys, record_length, parse_header, seal
from app.core.cryptography import generate_keypair


RECORD = b"SGV1" + bytes(range(200))
OTHER_PASSPHRASE = "not the right one"


@pytest.fixture
def keys(passphrase, media_id):
    return derive_keys(passphrase, media_id)


@pytest.fixture
def k_loc(keys):
    return keys.k_loc


# --- loading ---------------------------------------------------------------


def test_load_wav_round_trips_samples(cover_wav, pcm_samples):
    samples, params = load_wav(cover_wav)
    assert np.array_equal(samples, pcm_samples)
    assert params.nchannels == 1 and params.sampwidth == 2 and params.framerate == 44100


def test_load_wav_returns_writable_array(cover_wav):
    samples, _ = load_wav(cover_wav)
    samples[0] = 123  # np.frombuffer alone would raise here
    assert samples[0] == 123


def test_load_wav_rejects_8_bit(tmp_path):
    path = tmp_path / "eight.wav"
    with wave.open(str(path), "wb") as out:
        out.setnchannels(1)
        out.setsampwidth(1)
        out.setframerate(8000)
        out.writeframes(b"\x00" * 1000)
    with pytest.raises(ValueError, match="16-bit"):
        load_wav(path)


def test_save_wav_preserves_params(tmp_path, pcm_samples, write_wav):
    source = write_wav(tmp_path / "src.wav", pcm_samples, nchannels=2, framerate=22050)
    samples, params = load_wav(source)
    save_wav(samples, params, tmp_path / "out.wav")
    again, again_params = load_wav(tmp_path / "out.wav")
    assert np.array_equal(samples, again)
    assert again_params.nchannels == 2 and again_params.framerate == 22050


# --- capacity: spec says usable = (n - 32) * d -----------------------------


@pytest.mark.parametrize("depth,expected", [(1, 3968), (2, 7936), (8, 31744)])
def test_capacity_bits_matches_spec_formula(pcm_samples, depth, expected):
    assert len(pcm_samples) == 4000
    assert capacity_bits(pcm_samples, depth) == (4000 - RESERVED_UNITS) * depth == expected


@pytest.mark.parametrize("bad", [0, 9, True, "2", 1.0])
def test_capacity_bits_rejects_bad_depth(pcm_samples, bad):
    with pytest.raises(ValueError, match="depth"):
        capacity_bits(pcm_samples, bad)


def test_plan_rejects_oversized_record(pcm_samples, k_loc):
    with pytest.raises(ValueError, match="only offers"):
        plan(pcm_samples, 1, k_loc, 99999)


# --- bootstrap block: b'SV' | VERSION | DEPTH, units 0..31 -----------------


def test_bootstrap_is_four_bytes():
    assert BOOTSTRAP_STRUCT.size == 4
    assert build_bootstrap(3) == b"SV" + bytes([1, 3])


def test_bootstrap_round_trips(pcm_samples):
    carried = embed_bootstrap(pcm_samples, build_bootstrap(5))
    assert read_bootstrap(carried)[:2] == BEACON
    assert parse_bootstrap(read_bootstrap(carried)) == 5


def test_bootstrap_uses_only_32_units(pcm_samples):
    carried = embed_bootstrap(pcm_samples, build_bootstrap(1))
    assert np.array_equal(carried[RESERVED_UNITS:], pcm_samples[RESERVED_UNITS:])


def test_bootstrap_never_reveals_location():
    """Spec: the block says a payload exists and at what depth, never where."""
    assert BOOTSTRAP_STRUCT.size == 4
    block = build_bootstrap(8)
    assert parse_bootstrap(block) == 8
    # Four bytes is beacon + version + depth with nothing left for an offset.
    assert block == b"SV" + bytes([1, 8])


def test_missing_beacon_is_payload_missing(pcm_samples):
    with pytest.raises(BootstrapMissing):
        parse_bootstrap(read_bootstrap(pcm_samples))


def test_embed_bootstrap_does_not_mutate_input(pcm_samples):
    before = pcm_samples.copy()
    embed_bootstrap(pcm_samples, build_bootstrap(1))
    assert np.array_equal(pcm_samples, before)


# --- placement -------------------------------------------------------------


def test_route_is_prefix_stable(k_loc):
    """The whole two-pass extraction depends on this."""
    usable = 5000
    start = derive_start_slot(k_loc, 8000, 2, usable)
    long_route = generate_slot_route(usable, start, 400, k_loc)
    short_route = generate_slot_route(usable, start, 24 * 8, k_loc)
    assert long_route[: 24 * 8] == short_route


def test_route_is_a_permutation_not_a_run(k_loc):
    # The slots are scattered by a keyed permutation, so no two bits share a
    # slot and consecutive bits are not consecutive slots.
    usable = 5000
    route = generate_slot_route(usable, 1200, 400, k_loc)
    assert len(set(route)) == len(route)              # no collisions
    assert all(0 <= slot < usable for slot in route)  # all in range
    adjacent = sum(1 for a, b in zip(route, route[1:]) if b == a + 1)
    assert adjacent < len(route) // 10                # not a contiguous run


def test_route_covers_the_whole_domain_without_collision(k_loc):
    # Asking for every slot must give a complete permutation.
    usable = 500
    assert sorted(generate_slot_route(usable, 0, usable, k_loc)) == list(range(usable))


def test_route_changes_with_the_key(k_loc):
    other = bytes(b ^ 1 for b in k_loc)
    assert generate_slot_route(5000, 1200, 200, k_loc) !=            generate_slot_route(5000, 1200, 200, other)


def test_start_slot_changes_with_the_key(passphrase, media_id):
    a = derive_keys(passphrase, media_id).k_loc
    b = derive_keys(OTHER_PASSPHRASE, media_id).k_loc
    usable = 100_000
    assert derive_start_slot(a, 200_000, 2, usable) != derive_start_slot(b, 200_000, 2, usable)


def test_start_slot_changes_with_the_media_id(passphrase, media_id):
    a = derive_keys(passphrase, media_id).k_loc
    b = derive_keys(passphrase, "a-different-media-id").k_loc
    usable = 100_000
    assert derive_start_slot(a, 200_000, 2, usable) != derive_start_slot(b, 200_000, 2, usable)


def test_a_wrong_start_shifts_every_bit_position(k_loc):
    """The weakness this replaced changed only slot 0.

    A contiguous run naturally overlaps as a set when the start is off by one -
    what matters is that no bit position reads the slot it was written to, so
    the whole record decodes as garbage rather than losing a single bit.
    """
    usable = 5000
    right = generate_slot_route(usable, 1200, 400, k_loc)
    wrong = generate_slot_route(usable, 1201, 400, k_loc)
    assert sum(a == b for a, b in zip(right, wrong)) == 0


# --- slot read/write -------------------------------------------------------


@pytest.mark.parametrize("depth", [1, 2, 3, 4, 8])
def test_slots_round_trip_at_every_depth(pcm_samples, depth, k_loc):
    _, route = plan(pcm_samples, depth, k_loc, len(RECORD) * 8)
    carried = write_slots(pcm_samples, RECORD, depth, route)
    assert read_slots(carried, len(RECORD), depth, route) == RECORD


def test_slots_survive_all_byte_values(pcm_samples, k_loc):
    data = bytes(range(256))
    _, route = plan(pcm_samples, 2, k_loc, len(data) * 8)
    carried = write_slots(pcm_samples, data, 2, route)
    assert read_slots(carried, len(data), 2, route) == data


def test_depth_one_changes_samples_by_at_most_one(pcm_samples, k_loc):
    _, route = plan(pcm_samples, 1, k_loc, len(RECORD) * 8)
    carried = write_slots(pcm_samples, RECORD, 1, route)
    assert np.abs(carried.astype(np.int32) - pcm_samples.astype(np.int32)).max() <= 1


def test_no_wrap_at_the_rails(pcm_samples, k_loc):
    """Samples pinned to -32768 and 32767 must not flip to the other rail."""
    _, route = plan(pcm_samples, 8, k_loc, len(RECORD) * 8)
    carried = write_slots(pcm_samples, b"\xff" * len(RECORD), 8, route)
    assert carried.dtype == np.int16
    assert np.abs(carried.astype(np.int32) - pcm_samples.astype(np.int32)).max() < 256


def test_slot_maps_past_the_reserved_units(pcm_samples, k_loc):
    _, route = plan(pcm_samples, 2, k_loc, 64)
    carried = write_slots(pcm_samples, b"\xff" * 8, 2, route)
    assert np.array_equal(carried[:RESERVED_UNITS], pcm_samples[:RESERVED_UNITS])


# --- end to end ------------------------------------------------------------


@pytest.mark.parametrize("depth", [1, 2, 5, 8])
def test_embed_extract_round_trip(tmp_path, cover_wav, k_loc, depth):
    out = tmp_path / f"stego-{depth}.wav"
    _, meta = embed(cover_wav, RECORD, out, depth=depth, placement_key=k_loc)
    assert meta["depth"] == depth

    record, read_meta = extract(out, len(RECORD), placement_key=k_loc)
    assert record == RECORD
    assert read_meta["start_slot"] == meta["start_slot"]
    assert read_meta["depth"] == depth


def test_verifier_is_never_told_the_depth(tmp_path, cover_wav, k_loc):
    out = tmp_path / "stego.wav"
    embed(cover_wav, RECORD, out, depth=7, placement_key=k_loc)
    _, meta = extract(out, len(RECORD), placement_key=k_loc)
    assert meta["depth"] == 7


def test_two_pass_extraction(tmp_path, cover_wav, passphrase, media_id):
    """Header pass then full pass, exactly as the spec's step 7 describes."""
    private_pem, public_pem = generate_keypair()
    keys = derive_keys(passphrase, media_id)
    record = seal(b'{"hello":"world"}', keys, private_pem)

    out = tmp_path / "stego.wav"
    embed(cover_wav, record, out, depth=2, placement_key=keys.k_loc)

    header_bytes, _ = extract(out, HEADER_LEN, placement_key=keys.k_loc)
    info = parse_header(header_bytes, keys)
    full, _ = extract(out, record_length(info), placement_key=keys.k_loc)
    assert full == record


def test_stereo_round_trip(tmp_path, stereo_cover_wav, k_loc):
    out = tmp_path / "stego-stereo.wav"
    _, meta = embed(stereo_cover_wav, RECORD, out, depth=2, placement_key=k_loc)
    record, read_meta = extract(out, len(RECORD), placement_key=k_loc)
    assert record == RECORD
    assert read_meta["nchannels"] == 2
    assert read_meta["frame"] * 2 + read_meta["channel"] == read_meta["start_unit"]


def test_stego_file_stays_playable(tmp_path, cover_wav, k_loc):
    out = tmp_path / "stego.wav"
    embed(cover_wav, RECORD, out, depth=1, placement_key=k_loc)
    original, original_params = load_wav(cover_wav)
    stego, stego_params = load_wav(out)
    assert len(stego) == len(original)
    assert stego_params.nchannels == original_params.nchannels
    assert stego_params.framerate == original_params.framerate
    assert stego_params.sampwidth == original_params.sampwidth


def test_wrong_passphrase_does_not_recover_the_record(tmp_path, cover_wav, keys, media_id):
    out = tmp_path / "stego.wav"
    embed(cover_wav, RECORD, out, depth=1, placement_key=keys.k_loc)
    wrong = derive_keys(OTHER_PASSPHRASE, media_id)
    got, _ = extract(out, len(RECORD), placement_key=wrong.k_loc)
    assert got != RECORD


def test_wrong_media_id_does_not_recover_the_record(tmp_path, cover_wav, keys, passphrase):
    out = tmp_path / "stego.wav"
    embed(cover_wav, RECORD, out, depth=1, placement_key=keys.k_loc)
    wrong = derive_keys(passphrase, "some-other-media-id")
    got, _ = extract(out, len(RECORD), placement_key=wrong.k_loc)
    assert got != RECORD


def test_wrong_manual_start_does_not_recover_the_record(tmp_path, cover_wav, k_loc):
    """A one-slot miss now breaks the whole record, not just its first bit."""
    out = tmp_path / "stego.wav"
    _, meta = embed(cover_wav, RECORD, out, depth=1, placement_key=k_loc)
    got, _ = extract(out, len(RECORD), placement_key=k_loc, start_slot=meta["start_slot"] + 1)
    assert got != RECORD
    assert got[:4] != RECORD[:4]


def test_extract_on_a_plain_cover_reports_payload_missing(cover_wav, k_loc):
    with pytest.raises(BootstrapMissing):
        extract(cover_wav, 24, placement_key=k_loc)


def test_tampering_with_the_carrier_breaks_the_record(tmp_path, cover_wav, k_loc):
    out = tmp_path / "stego.wav"
    embed(cover_wav, RECORD, out, depth=1, placement_key=k_loc)
    samples, params = load_wav(out)
    samples[RESERVED_UNITS:] ^= 1
    tampered = tmp_path / "tampered.wav"
    save_wav(samples, params, tampered)
    got, _ = extract(tampered, len(RECORD), placement_key=k_loc)
    assert got != RECORD


def test_embed_refuses_existing_output(tmp_path, cover_wav, k_loc):
    out = tmp_path / "stego.wav"
    out.write_bytes(b"")
    with pytest.raises(FileExistsError):
        embed(cover_wav, RECORD, out, depth=1, placement_key=k_loc)


def test_embed_refuses_non_wav_output(tmp_path, cover_wav, k_loc):
    with pytest.raises(ValueError, match=".wav"):
        embed(cover_wav, RECORD, tmp_path / "stego.mp3", depth=1, placement_key=k_loc)


def test_embed_refuses_overwriting_the_cover(cover_wav, k_loc):
    with pytest.raises((ValueError, FileExistsError)):
        embed(cover_wav, RECORD, cover_wav, depth=1, placement_key=k_loc)


def test_embed_leaves_no_temp_files(tmp_path, cover_wav, k_loc):
    out = tmp_path / "stego.wav"
    embed(cover_wav, RECORD, out, depth=1, placement_key=k_loc)
    assert not list(tmp_path.glob(".stego-*"))


def test_large_cover_is_not_capped(tmp_path, write_wav, k_loc):
    """The old HMAC-per-unit route capped covers at 2,000,000 units."""
    big = np.zeros(3_000_000, dtype=np.int16)
    source = write_wav(tmp_path / "big.wav", big)
    out = tmp_path / "big-stego.wav"
    embed(source, RECORD, out, depth=1, placement_key=k_loc)
    record, _ = extract(out, len(RECORD), placement_key=k_loc)
    assert record == RECORD
