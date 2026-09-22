"""The strip-then-hash rule.

The claim under test: hashing the carrier with planes 0..d-1 forced to zero
gives the same digest before and after embedding, while real edits break it.
Everything in the Tampered verdict rests on this holding.
"""
import hashlib

import numpy as np
import pytest

from app.core import hashing


def noise(size, seed, dtype=np.uint8):
    rng = np.random.default_rng(seed)
    if dtype == np.uint8:
        return rng.integers(0, 256, size, dtype=np.uint8)
    return rng.integers(-32768, 32768, size, dtype=np.int16)


def churn_low_bits(units, depth, seed):
    """Randomise planes 0..depth-1, exactly what embedding does."""
    rng = np.random.default_rng(seed)
    unsigned = units.view(np.uint16) if units.dtype == np.int16 else units
    width = 16 if units.dtype == np.int16 else 8
    keep = ((1 << width) - 1) ^ ((1 << depth) - 1)
    noisy = (unsigned & keep) | rng.integers(0, 1 << depth, units.size, dtype=unsigned.dtype)
    return noisy.view(units.dtype)


# digests

def test_sha256_matches_hashlib():
    assert hashing.sha256(b"abc") == hashlib.sha256(b"abc").digest()


def test_sha256_is_32_bytes():
    assert len(hashing.sha256(b"abc")) == 32


def test_sha256_hex_is_64_lowercase_chars():
    digest = hashing.sha256_hex(b"abc")
    assert len(digest) == 64
    assert digest == digest.lower()


# strip_planes

@pytest.mark.parametrize("depth", range(1, 9))
def test_strip_planes_clears_exactly_the_embedding_planes(depth):
    units = noise(3000, 0)
    stripped = hashing.strip_planes(units, depth)
    assert int((stripped & ((1 << depth) - 1)).max()) == 0


@pytest.mark.parametrize("depth", range(1, 9))
def test_strip_planes_leaves_higher_planes_alone(depth):
    units = noise(3000, 1)
    keep = 0xFF ^ ((1 << depth) - 1)
    assert np.array_equal(hashing.strip_planes(units, depth), units & keep)


def test_strip_planes_does_not_mutate_its_input():
    units = noise(500, 2)
    before = units.copy()
    hashing.strip_planes(units, 4)
    assert np.array_equal(units, before)


@pytest.mark.parametrize("dtype", [np.uint8, np.int16])
def test_strip_planes_preserves_dtype(dtype):
    # Changing dtype would change tobytes() and therefore the digest.
    units = noise(500, 3, dtype)
    assert hashing.strip_planes(units, 3).dtype == np.dtype(dtype)


def test_strip_planes_handles_negative_int16_samples():
    # Masking a negative int16 directly trips numpy's range checks; the
    # unsigned-twin view is what makes this work.
    units = np.array([-32768, -1, -12345, 0, 32767], dtype=np.int16)
    stripped = hashing.strip_planes(units, 4)
    assert stripped.dtype == np.int16
    assert int((stripped.view(np.uint16) & 0xF).max()) == 0


@pytest.mark.parametrize("depth", [0, 9, -1, 100])
def test_strip_planes_rejects_out_of_range_depth(depth):
    with pytest.raises(ValueError):
        hashing.strip_planes(noise(10, 4), depth)


@pytest.mark.parametrize("dtype", [np.float32, np.float64, np.int64])
def test_strip_planes_rejects_unsupported_dtype(dtype):
    with pytest.raises(TypeError):
        hashing.strip_planes(np.zeros(4, dtype=dtype), 1)


# the invariant that matters

@pytest.mark.parametrize("depth", range(1, 9))
def test_hash_survives_embedding_at_the_same_depth(depth):
    units = noise(3000, 5)
    stego = churn_low_bits(units, depth, seed=6)
    assert hashing.canonical_hash(units, depth) == hashing.canonical_hash(stego, depth)


@pytest.mark.parametrize("depth", [1, 4, 8])
def test_hash_survives_embedding_in_int16_audio(depth):
    units = noise(2000, 7, np.int16)
    stego = churn_low_bits(units, depth, seed=8)
    assert hashing.canonical_hash(units, depth) == hashing.canonical_hash(stego, depth)


def test_hash_breaks_on_a_brightness_shift():
    units = noise(3000, 9)
    brighter = np.clip(units.astype(int) + 8, 0, 255).astype(np.uint8)
    assert hashing.canonical_hash(units, 1) != hashing.canonical_hash(brighter, 1)


def test_hash_breaks_on_a_crop():
    units = noise(3000, 10)
    assert hashing.canonical_hash(units, 1) != hashing.canonical_hash(units[:2900], 1)


def test_hash_breaks_on_a_single_high_bit_flip():
    units = noise(3000, 11)
    edited = units.copy()
    edited[1500] ^= 0x80
    assert hashing.canonical_hash(units, 1) != hashing.canonical_hash(edited, 1)


def test_hash_is_depth_bound():
    # Verifier must hash at the same depth the encoder used; a depth-3 embed
    # read at depth 1 does not match. This is why depth is cross-checked
    # against the signed payload.
    units = noise(3000, 12)
    stego = churn_low_bits(units, 3, seed=13)
    assert hashing.canonical_hash(units, 1) != hashing.canonical_hash(stego, 1)
    assert hashing.canonical_hash(units, 3) == hashing.canonical_hash(stego, 3)


def test_known_limitation_lsb_only_edits_do_not_break_the_hash():
    # Documented in hashing.py and stated in the report: an attacker confined
    # to planes 0..d-1 leaves the hash intact. They destroy the signature
    # instead, so the tool still fails the file, under a different verdict.
    units = noise(3000, 14)
    attacked = churn_low_bits(units, 2, seed=15)
    assert hashing.canonical_hash(units, 2) == hashing.canonical_hash(attacked, 2)
    assert not np.array_equal(units, attacked)
