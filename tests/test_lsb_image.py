"""Image LSB embedding: bootstrap header, payload round-trip, file output.

Also pins the cross-module invariant member 1 depends on: the canonical hash
of the cover equals that of the stego image at the same depth.
"""
import numpy as np
import pytest
from PIL import Image

from app.core import hashing, placement
from app.core import lsb_image as li


def route_for(image, start_index, passphrase, media_id):
    key = placement.derive_placement_key(passphrase, media_id)
    return placement.generate_pixel_route(
        image.width * image.height, start_index, key, li.RESERVED_PIXELS
    )


def rgb_planes(path_or_image):
    image = Image.open(path_or_image) if not isinstance(path_or_image, Image.Image) else path_or_image
    return np.array(image)[..., :3].ravel()


# loading

def test_load_png_reads_an_rgb_file(cover_png):
    with li.load_png(cover_png) as image:
        assert image.mode == "RGB"
        assert image.size == (40, 40)


def test_load_png_rejects_a_non_png(tmp_path):
    path = tmp_path / "not.png"
    path.write_bytes(b"\xff\xd8\xff\xe0 this is a jpeg header")
    with pytest.raises(ValueError):
        li.load_png(path)


def test_load_png_rejects_a_truncated_file(tmp_path, cover_png):
    path = tmp_path / "short.png"
    path.write_bytes(cover_png.read_bytes()[:20])
    with pytest.raises(ValueError):
        li.load_png(path)


def test_load_png_rejects_a_palette_png(tmp_path, rgb_image):
    path = tmp_path / "pal.png"
    rgb_image.convert("P", palette=Image.ADAPTIVE).save(path, format="PNG")
    with pytest.raises(ValueError):
        li.load_png(path)


def test_load_png_rejects_a_greyscale_png(tmp_path, rgb_image):
    path = tmp_path / "grey.png"
    rgb_image.convert("L").save(path, format="PNG")
    with pytest.raises(ValueError):
        li.load_png(path)


# capacity

@pytest.mark.parametrize("depth", range(1, 9))
def test_capacity_scales_with_depth(rgb_image, depth):
    assert li.capacity_bits(rgb_image, depth) == (40 * 40 - li.RESERVED_PIXELS) * 3 * depth


def test_capacity_excludes_reserved_pixels(rgb_image):
    assert li.capacity_bits(rgb_image, 1) < 40 * 40 * 3


@pytest.mark.parametrize("depth", [0, 9, -1, True, 1.5, "3"])
def test_capacity_rejects_invalid_depth(rgb_image, depth):
    with pytest.raises(ValueError):
        li.capacity_bits(rgb_image, depth)


# bootstrap header

def test_bootstrap_header_round_trips():
    header = li.build_bootstrap_header(3)
    assert header.startswith(li.FORMAT_MARKER)
    assert li.parse_bootstrap_header(header) == {"lsb_count": 3}


def test_bootstrap_header_matches_the_declared_struct_size():
    # 8 bytes: marker, version, depth, reserved. No start index, no length -
    # the location is derived from k_loc and the record carries its own length.
    assert len(li.build_bootstrap_header(1)) == li.BOOTSTRAP_STRUCT.size == 8


@pytest.mark.parametrize("depth", [0, 9, -1])
def test_bootstrap_rejects_invalid_depth(depth):
    with pytest.raises(ValueError):
        li.build_bootstrap_header(depth)


def test_bootstrap_stores_only_the_depth():
    # No start index and no length: both are derived or read from the
    # record, so a bad start can no longer be encoded here at all.
    assert li.parse_bootstrap_header(li.build_bootstrap_header(5)) == {"lsb_count": 5}


def test_parse_rejects_a_foreign_marker():
    header = bytearray(li.build_bootstrap_header(1))
    header[:4] = b"XXXX"
    with pytest.raises(ValueError):
        li.parse_bootstrap_header(bytes(header))


def test_parse_rejects_an_unknown_version():
    header = bytearray(li.build_bootstrap_header(1))
    header[4] = 99
    with pytest.raises(ValueError):
        li.parse_bootstrap_header(bytes(header))


def test_parse_rejects_nonzero_reserved_bytes():
    header = bytearray(li.build_bootstrap_header(1))
    header[30:32] = b"\x01\x02"
    with pytest.raises(ValueError):
        li.parse_bootstrap_header(bytes(header))


@pytest.mark.parametrize("size", [0, 7, 9, 16])
def test_parse_rejects_wrong_length(size):
    with pytest.raises(ValueError):
        li.parse_bootstrap_header(b"\x00" * size)


def test_bootstrap_survives_a_pixel_round_trip(rgb_image):
    header = li.build_bootstrap_header(5)
    with li.embed_bootstrap_header(rgb_image, header) as carried:
        assert li.read_bootstrap_header(carried) == header


def test_bootstrap_touches_only_the_reserved_pixels(rgb_image):
    header = li.build_bootstrap_header(5)
    with li.embed_bootstrap_header(rgb_image, header) as carried:
        before, after = rgb_planes(rgb_image), rgb_planes(carried)
        assert np.array_equal(before[li.RESERVED_PIXELS * 3:], after[li.RESERVED_PIXELS * 3:])


def test_bootstrap_only_moves_the_lowest_bit(rgb_image):
    header = li.build_bootstrap_header(5)
    with li.embed_bootstrap_header(rgb_image, header) as carried:
        before, after = rgb_planes(rgb_image), rgb_planes(carried)
        assert np.array_equal(before & 0xFE, after & 0xFE)


def test_unmarked_image_has_no_bootstrap(rgb_image):
    # "Payload missing" verdict: nothing was ever embedded.
    with pytest.raises(ValueError):
        li.parse_bootstrap_header(li.read_bootstrap_header(rgb_image))


# payload round-trip

@pytest.mark.parametrize("depth", range(1, 9))
@pytest.mark.parametrize("size", [1, 7, 64, 300])
def test_payload_round_trips(rgb_image, passphrase, media_id, depth, size):
    data = bytes(np.random.default_rng(size).integers(0, 256, size, dtype=np.uint8))
    route = route_for(rgb_image, 90, passphrase, media_id)
    with li.embed_payload_bytes(rgb_image, data, depth, route) as stego:
        assert li.extract_payload_bytes(stego, size, depth, route) == data


def test_empty_payload_leaves_the_image_untouched(rgb_image, passphrase, media_id):
    route = route_for(rgb_image, 90, passphrase, media_id)
    with li.embed_payload_bytes(rgb_image, b"", 1, route) as stego:
        assert np.array_equal(np.array(rgb_image), np.array(stego))
        assert li.extract_payload_bytes(stego, 0, 1, route) == b""


def test_payload_at_exact_capacity_round_trips(rgb_image, passphrase, media_id):
    size = li.capacity_bits(rgb_image, 1) // 8
    data = bytes(np.random.default_rng(1).integers(0, 256, size, dtype=np.uint8))
    route = route_for(rgb_image, 90, passphrase, media_id)
    with li.embed_payload_bytes(rgb_image, data, 1, route) as stego:
        assert li.extract_payload_bytes(stego, size, 1, route) == data


def test_over_capacity_payload_is_rejected(rgb_image, passphrase, media_id):
    size = li.capacity_bits(rgb_image, 1) // 8 + 1
    route = route_for(rgb_image, 90, passphrase, media_id)
    with pytest.raises(ValueError):
        li.embed_payload_bytes(rgb_image, bytes(size), 1, route)


def test_text_payload_must_be_encoded_first(rgb_image, passphrase, media_id):
    route = route_for(rgb_image, 90, passphrase, media_id)
    with pytest.raises(ValueError):
        li.embed_payload_bytes(rgb_image, "a string", 1, route)


def test_route_with_duplicates_is_rejected(rgb_image, passphrase, media_id):
    route = route_for(rgb_image, 90, passphrase, media_id)
    broken = list(route)
    broken[1] = broken[0]
    with pytest.raises(ValueError):
        li.embed_payload_bytes(rgb_image, b"x", 1, broken)


def test_partial_route_is_rejected(rgb_image, passphrase, media_id):
    route = route_for(rgb_image, 90, passphrase, media_id)
    with pytest.raises(ValueError):
        li.embed_payload_bytes(rgb_image, b"x", 1, list(route)[:-1])


def test_reading_at_the_wrong_depth_gives_garbage(rgb_image, passphrase, media_id):
    route = route_for(rgb_image, 90, passphrase, media_id)
    with li.embed_payload_bytes(rgb_image, b"ABCDEFGH", 3, route) as stego:
        assert li.extract_payload_bytes(stego, 8, 1, route) != b"ABCDEFGH"


def test_wrong_passphrase_gives_garbage(rgb_image, passphrase, media_id):
    right = route_for(rgb_image, 90, passphrase, media_id)
    wrong = route_for(rgb_image, 90, "not the passphrase", media_id)
    with li.embed_payload_bytes(rgb_image, b"ABCDEFGH", 2, right) as stego:
        assert li.extract_payload_bytes(stego, 8, 2, wrong) != b"ABCDEFGH"


def test_embedding_preserves_the_alpha_channel(rgba_image, passphrase, media_id):
    route = route_for(rgba_image, 90, passphrase, media_id)
    with li.embed_payload_bytes(rgba_image, b"payload", 3, route) as stego:
        assert stego.mode == "RGBA"
        assert np.array_equal(np.array(rgba_image)[..., 3], np.array(stego)[..., 3])


@pytest.mark.parametrize("depth", [1, 4, 8])
def test_embedding_only_disturbs_the_target_planes(rgb_image, passphrase, media_id, depth):
    route = route_for(rgb_image, 90, passphrase, media_id)
    data = bytes(np.random.default_rng(2).integers(0, 256, 200, dtype=np.uint8))
    keep = 0xFF ^ ((1 << depth) - 1)
    with li.embed_payload_bytes(rgb_image, data, depth, route) as stego:
        assert np.array_equal(rgb_planes(rgb_image) & keep, rgb_planes(stego) & keep)


# end-to-end file output

def test_embed_writes_a_png_that_round_trips(cover_png, tmp_path, passphrase, media_id):
    out = tmp_path / "stego.png"
    li.embed(str(cover_png), b"hello world", str(out), lsb_count=2, passphrase=passphrase, media_id=media_id)
    assert out.exists()
    assert li.extract_for_testing(str(out), passphrase, media_id, len(b"hello world")) == b"hello world"


@pytest.mark.parametrize("depth", range(1, 9))
def test_embed_round_trips_at_every_depth(cover_png, tmp_path, passphrase, media_id, depth):
    out = tmp_path / f"stego{depth}.png"
    payload = b"INF2005 payload " * 3
    li.embed(str(cover_png), payload, str(out), lsb_count=depth, passphrase=passphrase, media_id=media_id)
    assert li.extract_for_testing(str(out), passphrase, media_id, len(payload)) == payload


def test_extract_with_the_wrong_passphrase_does_not_return_the_payload(cover_png, tmp_path, passphrase, media_id):
    out = tmp_path / "stego.png"
    li.embed(str(cover_png), b"a secret message", str(out), lsb_count=2, passphrase=passphrase, media_id=media_id)
    assert li.extract_for_testing(str(out), "wrong passphrase", media_id, 16) != b"a secret message"


def test_extract_with_the_wrong_media_id_does_not_return_the_payload(cover_png, tmp_path, passphrase, media_id):
    # The media ID is the PBKDF2 salt and is never stored in the file, so a
    # verifier who does not know it derives an unrelated route.
    out = tmp_path / "stego.png"
    li.embed(str(cover_png), b"a secret message", str(out), lsb_count=2, passphrase=passphrase, media_id=media_id)
    assert li.extract_for_testing(str(out), passphrase, "release-2026-999", 16) != b"a secret message"


def test_the_media_id_is_not_written_into_the_file(cover_png, tmp_path, passphrase, media_id):
    out = tmp_path / "stego.png"
    li.embed(str(cover_png), b"x", str(out), lsb_count=1, passphrase=passphrase, media_id=media_id)
    assert media_id.encode() not in out.read_bytes()


def test_the_bootstrap_carries_only_the_depth(cover_png, tmp_path, passphrase, media_id):
    # Regression guard: the salt field was removed when the media ID became
    # the salt. Its 16 bytes must not creep back into the header.
    out = tmp_path / "stego.png"
    li.embed(str(cover_png), b"x", str(out), lsb_count=1, passphrase=passphrase, media_id=media_id)
    with Image.open(out) as stego:
        header = li.parse_bootstrap_header(li.read_bootstrap_header(stego))
    assert set(header) == {"lsb_count"}


def test_same_passphrase_different_media_id_gives_different_routes(cover_png, tmp_path, passphrase):
    # Two releases embedded with one passphrase must not reuse a route.
    first, second = tmp_path / "a.png", tmp_path / "b.png"
    li.embed(str(cover_png), b"identical payload", str(first), lsb_count=1, x=10, y=3, passphrase=passphrase, media_id="release-A")
    li.embed(str(cover_png), b"identical payload", str(second), lsb_count=1, x=10, y=3, passphrase=passphrase, media_id="release-B")
    assert rgb_planes(first).tobytes() != rgb_planes(second).tobytes()


def test_embed_leaves_no_temporary_files(cover_png, tmp_path, passphrase, media_id):
    out = tmp_path / "stego.png"
    li.embed(str(cover_png), b"x", str(out), lsb_count=1, passphrase=passphrase, media_id=media_id)
    assert sorted(p.name for p in out.parent.iterdir() if p.name.startswith(".stego-")) == []


def test_embed_refuses_a_non_png_output(cover_png, tmp_path, passphrase, media_id):
    with pytest.raises(ValueError):
        li.embed(str(cover_png), b"x", str(tmp_path / "out.jpg"), lsb_count=1, passphrase=passphrase, media_id=media_id)


def test_embed_refuses_to_overwrite(cover_png, tmp_path, passphrase, media_id):
    out = tmp_path / "stego.png"
    out.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        li.embed(str(cover_png), b"x", str(out), lsb_count=1, passphrase=passphrase, media_id=media_id)


def test_embed_refuses_to_overwrite_the_source(cover_png, passphrase, media_id):
    with pytest.raises(ValueError):
        li.embed(str(cover_png), b"x", str(cover_png), lsb_count=1, passphrase=passphrase, media_id=media_id)


@pytest.mark.parametrize("x,y", [(-1, 0), (0, -1), (40, 0), (0, 40)])
def test_embed_rejects_out_of_bounds_start(cover_png, tmp_path, passphrase, media_id, x, y):
    with pytest.raises(ValueError):
        li.embed(str(cover_png), b"x", str(tmp_path / "o.png"), lsb_count=1, x=x, y=y, passphrase=passphrase, media_id=media_id)


def test_embed_rejects_a_start_inside_the_reserved_block(cover_png, tmp_path, passphrase, media_id):
    with pytest.raises(ValueError):
        li.embed(str(cover_png), b"x", str(tmp_path / "o.png"), lsb_count=1, x=0, y=0, passphrase=passphrase, media_id=media_id)


def test_start_coordinates_are_pixel_indexed(rgb_image):
    # The module docstring promises y * width + x. Members 3 and 5 rely on it.
    assert li.validate_encoding_settings(rgb_image, b"x", 1, 10, 3) == 3 * 40 + 10


# cross-module invariant

@pytest.mark.parametrize("depth", [1, 3, 8])
def test_canonical_hash_is_identical_before_and_after_embedding(cover_png, tmp_path, passphrase, media_id, depth):
    # The whole Tampered verdict rests on this.
    out = tmp_path / f"stego{depth}.png"
    li.embed(str(cover_png), b"payload bytes", str(out), lsb_count=depth, passphrase=passphrase, media_id=media_id)
    cover, stego = rgb_planes(cover_png), rgb_planes(out)
    assert not np.array_equal(cover, stego)
    assert hashing.canonical_hash(cover, depth) == hashing.canonical_hash(stego, depth)


def test_bootstrap_header_is_unauthenticated(cover_png, tmp_path, passphrase, media_id):
    # Known gap: flipping the depth byte still parses. A decoder then reads at
    # the wrong depth and reports a location failure rather than "Tampered".
    out = tmp_path / "stego.png"
    li.embed(str(cover_png), b"payload", str(out), lsb_count=3, x=10, y=3, passphrase=passphrase, media_id=media_id)
    with Image.open(out) as stego:
        raw = bytearray(li.read_bootstrap_header(stego))
    assert li.parse_bootstrap_header(bytes(raw))["lsb_count"] == 3
    raw[5] = 7
    assert li.parse_bootstrap_header(bytes(raw))["lsb_count"] == 7


# extract() tests

def test_extract_returns_payload_and_metadata(cover_png, tmp_path, passphrase, media_id):
    out = tmp_path / "stego.png"
    secret = b"confidential payload bytes"
    li.embed(str(cover_png), secret, str(out), lsb_count=2, passphrase=passphrase, media_id=media_id)

    payload, meta = li.extract(str(out), passphrase, media_id, length=len(secret))
    assert payload == secret
    # The start is derived, not fixed, so assert it is consistent and in range
    # rather than pinning a pixel the old stored-index version happened to use.
    assert li.RESERVED_PIXELS <= meta["start_index"] < 40 * 40
    assert meta["start_index"] == meta["y"] * 40 + meta["x"]
    assert li.extract(str(out), passphrase, media_id, length=len(secret))[1]["start_index"] == meta["start_index"]
    assert meta["lsb_count"] == 2
    assert meta["payload_length"] == len(secret)
    assert meta["width"] == 40
    assert meta["height"] == 40


def test_extract_positional_backward_compatibility(cover_png, tmp_path, passphrase, media_id):
    out = tmp_path / "stego.png"
    secret = b"short"
    li.embed(str(cover_png), secret, str(out), lsb_count=1, x=15, y=2, passphrase=passphrase, media_id=media_id)

    start_idx = 2 * 40 + 15
    payload, meta = li.extract(str(out), start_index=start_idx, length=len(secret))
    assert meta["start_index"] == start_idx
    assert meta["payload_length"] == len(secret)

