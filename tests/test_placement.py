"""Passphrase-derived start location and pixel route."""
import pytest

from app.core import placement


SALT = "release-2026-034"
OTHER_SALT = "release-2026-035"


# salt derivation from the media ID

def test_media_salt_is_domain_separated():
    # Prefixing stops the salt colliding with any other use of the same string.
    assert placement.media_salt("abc").startswith(placement.PLACEMENT_SALT_DOMAIN)


def test_media_salt_includes_the_id():
    assert placement.media_salt("release-2026-034").endswith(b"release-2026-034")


def test_media_salt_ignores_surrounding_whitespace():
    assert placement.media_salt("  release-2026-034 ") == placement.media_salt("release-2026-034")


def test_media_salt_normalises_equivalent_unicode():
    # NFC: the same visible ID must derive the same key whatever encoded it.
    assert placement.media_salt("café-01") == placement.media_salt("café-01")


@pytest.mark.parametrize("bad", ["", "   ", None, 123, b"bytes-not-str"])
def test_media_salt_rejects_an_unusable_id(bad):
    with pytest.raises(ValueError):
        placement.media_salt(bad)


# key derivation

def test_key_is_32_bytes(passphrase):
    assert len(placement.derive_placement_key(passphrase, SALT)) == 32


def test_key_derivation_is_deterministic(passphrase):
    assert placement.derive_placement_key(passphrase, SALT) == placement.derive_placement_key(passphrase, SALT)


def test_different_passphrase_gives_a_different_key(passphrase):
    assert placement.derive_placement_key(passphrase, SALT) != placement.derive_placement_key(passphrase + "!", SALT)


def test_different_media_id_gives_a_different_key(passphrase):
    # The media ID is the salt, so one passphrase never derives the same key
    # for two different releases.
    assert placement.derive_placement_key(passphrase, SALT) != placement.derive_placement_key(passphrase, OTHER_SALT)


def test_media_id_is_case_sensitive(passphrase):
    assert placement.derive_placement_key(passphrase, "Release-01") != placement.derive_placement_key(passphrase, "release-01")


def test_key_derivation_is_case_sensitive():
    assert placement.derive_placement_key("Secret", SALT) != placement.derive_placement_key("secret", SALT)


def test_unicode_passphrase_is_accepted():
    assert len(placement.derive_placement_key("pässwörd-é中", SALT)) == 32


@pytest.mark.parametrize("bad", ["", None, 123, b"bytes-not-str"])
def test_rejects_unusable_passphrase(bad):
    with pytest.raises(ValueError):
        placement.derive_placement_key(bad, SALT)


@pytest.mark.parametrize("bad", ["", "   ", None, 123, b"bytes-not-str"])
def test_rejects_unusable_media_id(bad, passphrase):
    with pytest.raises(ValueError):
        placement.derive_placement_key(passphrase, bad)


def test_iteration_count_is_not_silently_weakened():
    # Lowering this is the cheapest way to gut the scheme; pin it.
    assert placement.PLACEMENT_KDF_ITERATIONS == 200_000


# route generation

@pytest.fixture
def key(passphrase):
    return placement.derive_placement_key(passphrase, SALT)


def test_route_is_a_permutation_of_every_eligible_pixel(key):
    route = placement.generate_pixel_route(500, 90, key, 86)
    assert sorted(route) == list(range(86, 500))


def test_route_excludes_reserved_pixels(key):
    route = placement.generate_pixel_route(500, 90, key, 86)
    assert min(route) >= 86


def test_route_contains_no_duplicates(key):
    route = placement.generate_pixel_route(500, 90, key, 86)
    assert len(route) == len(set(route))


def test_route_begins_at_the_chosen_start_pixel(key):
    assert placement.generate_pixel_route(500, 90, key, 86)[0] == 90
    assert placement.generate_pixel_route(500, 401, key, 86)[0] == 401


def test_route_is_deterministic(key):
    assert placement.generate_pixel_route(500, 90, key, 86) == placement.generate_pixel_route(500, 90, key, 86)


def test_wrong_passphrase_gives_a_different_route(passphrase):
    right = placement.generate_pixel_route(500, 90, placement.derive_placement_key(passphrase, SALT), 86)
    wrong = placement.generate_pixel_route(500, 90, placement.derive_placement_key("wrong", SALT), 86)
    assert right != wrong


def test_route_is_scattered_not_sequential(key):
    # A sequential run after the start pixel would make the payload trivially
    # visible to a run-of-LSBs detector.
    route = placement.generate_pixel_route(500, 90, key, 86)
    sequential = sum(1 for a, b in zip(route, route[1:]) if b == a + 1)
    assert sequential < len(route) // 4


def test_reserved_zero_allows_the_whole_image(key):
    assert sorted(placement.generate_pixel_route(300, 0, key, 0)) == list(range(300))


@pytest.mark.parametrize("bad", [True, 1.5, "500", None])
def test_rejects_non_integer_pixel_count(bad, key):
    with pytest.raises(ValueError):
        placement.generate_pixel_route(bad, 90, key, 86)


@pytest.mark.parametrize("count", [86, 50, 0, -1])
def test_rejects_pixel_count_not_above_reserved(count, key):
    with pytest.raises(ValueError):
        placement.generate_pixel_route(count, 90, key, 86)


def test_rejects_pixel_count_above_the_operational_limit(key):
    with pytest.raises(ValueError):
        placement.generate_pixel_route(placement.MAX_ROUTE_PIXELS + 1, 90, key, 86)


@pytest.mark.parametrize("start", [85, 0, 500, 501, -1])
def test_rejects_start_index_outside_the_usable_range(start, key):
    with pytest.raises(ValueError):
        placement.generate_pixel_route(500, start, key, 86)


@pytest.mark.parametrize("bad", [b"", b"\x00" * 31, b"\x00" * 33, "not bytes", None])
def test_rejects_key_that_is_not_32_bytes(bad):
    with pytest.raises(ValueError):
        placement.generate_pixel_route(500, 90, bad, 86)


@pytest.mark.parametrize("bad", [-1, True, 1.5, None])
def test_rejects_invalid_reserved_count(bad, key):
    with pytest.raises(ValueError):
        placement.generate_pixel_route(500, 90, key, bad)
