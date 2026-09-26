"""LSB replacement for audio (FR2, FR6, FR8). Uncompressed 16-bit PCM WAV only -
MP3 or AAC re-encoding destroys the LSBs.

Follows the team workflow spec rather than lsb_image.py's current shape:

* Units are int16 samples. Stereo stays interleaved and both channels carry
  data, so a unit index is frame * nchannels + channel.
* Units 0..31 are the bootstrap block: plane 0 only, always depth 1, four bytes
  of b'SV' | VERSION | DEPTH. It says a payload exists and at what depth. It
  never says where.
* Everything from unit 32 on is addressed as slots. A slot is one bit plane of
  one unit: unit = 32 + slot // d, plane = slot % d. Usable slots = (n - 32) * d.
* The start slot is derived from the passphrase and media ID, never stored.
  Slots are then scattered by a keyed permutation under k_loc, so consecutive
  payload bits land far apart. It stays prefix-stable, so the verifier can read
  the record header first and the whole record second from the same start.
"""


import os
import struct
import tempfile
import wave
from pathlib import Path

import numpy as np

from .placement import derive_start_slot, generate_slot_route


RESERVED_UNITS = 32
BOOTSTRAP_STRUCT = struct.Struct(">2sBB")     # BEACON | VERSION | DEPTH
BEACON = b"SV"
FORMAT_VERSION = 1


class BootstrapMissing(ValueError):
    """No beacon in units 0..31, so nothing was ever embedded."""


def load_wav(audio_path):
    """Read the data chunk into a flat int16 array, plus the params to rewrite it.

    Only the sound section is touched. The settings and track-info chunks are
    left to the wave module, so the stego file still plays.
    """
    try:
        with wave.open(str(audio_path), "rb") as source:
            params = source.getparams()
            if params.sampwidth != 2:
                raise ValueError("Only 16-bit PCM WAV audio is supported.")
            if params.comptype != "NONE":
                raise ValueError("Compressed WAV audio is not supported.")
            if params.nchannels not in (1, 2):
                raise ValueError("Only mono or stereo WAV audio is supported.")
            frames = source.readframes(params.nframes)
    except wave.Error as exc:
        raise ValueError("WAV audio data is corrupt or incomplete.") from exc

    if len(frames) % 2:
        raise ValueError("WAV audio data is corrupt or incomplete.")

    # 16-bit PCM is little-endian regardless of the host byte order.
    return np.frombuffer(frames, dtype="<i2").astype(np.int16), params


def save_wav(samples, params, output_path):
    """Write samples back out with the original channels, width and frame rate."""
    with wave.open(str(output_path), "wb") as output:
        output.setnchannels(params.nchannels)
        output.setsampwidth(params.sampwidth)
        output.setframerate(params.framerate)
        output.setcomptype("NONE", "not compressed")
        output.writeframes(samples.astype("<i2").tobytes())


def capacity_bits(samples, depth):
    """Usable bits = (n - 32) * d. The reserved units are not payload space."""
    if not isinstance(samples, np.ndarray) or samples.dtype != np.int16:
        raise ValueError("Expected a loaded int16 sample array.")
    if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 8:
        raise ValueError("LSB depth must be an integer from 1 through 8.")

    return max(0, len(samples) - RESERVED_UNITS) * depth


# --- bootstrap block -------------------------------------------------------


def build_bootstrap(depth):
    if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 8:
        raise ValueError("LSB depth must be an integer from 1 through 8.")
    return BOOTSTRAP_STRUCT.pack(BEACON, FORMAT_VERSION, depth)


def parse_bootstrap(block):
    """Returns the depth. Raises BootstrapMissing when the beacon is absent."""
    if not isinstance(block, bytes) or len(block) != BOOTSTRAP_STRUCT.size:
        raise ValueError(f"Bootstrap block must be exactly {BOOTSTRAP_STRUCT.size} bytes.")

    beacon, version, depth = BOOTSTRAP_STRUCT.unpack(block)
    if beacon != BEACON:
        raise BootstrapMissing("No bootstrap beacon; nothing was embedded in this file.")
    if version != FORMAT_VERSION:
        raise ValueError("Unsupported bootstrap version.")
    if not 1 <= depth <= 8:
        raise ValueError("Bootstrap depth must be from 1 through 8.")
    return depth


def embed_bootstrap(samples, block):
    """Write the block into plane 0 of units 0..31. Returns a copy."""
    if len(samples) < RESERVED_UNITS:
        raise ValueError(f"Audio must contain at least {RESERVED_UNITS} samples.")

    result = samples.copy()
    for bit_index in range(BOOTSTRAP_STRUCT.size * 8):
        byte_index, bit_offset = divmod(bit_index, 8)
        bit = (block[byte_index] >> (7 - bit_offset)) & 1
        result[bit_index] = (int(result[bit_index]) & ~1) | bit
    return result


def read_bootstrap(samples):
    """Read the four raw bootstrap bytes. Parse them separately."""
    if len(samples) < RESERVED_UNITS:
        raise ValueError(f"Audio must contain at least {RESERVED_UNITS} samples.")

    block = bytearray(BOOTSTRAP_STRUCT.size)
    for bit_index in range(BOOTSTRAP_STRUCT.size * 8):
        byte_index = bit_index // 8
        block[byte_index] = (block[byte_index] << 1) | (int(samples[bit_index]) & 1)
    return bytes(block)


# --- slot addressing -------------------------------------------------------


def _slot_location(slot, depth):
    """A slot is one plane of one unit, counted from the first unpaid unit."""
    unit, plane = divmod(slot, depth)
    return RESERVED_UNITS + unit, plane


def write_slots(samples, data, depth, route):
    """Write data bits MSB-first into the given slots. Returns a copy."""
    if not isinstance(data, bytes):
        raise ValueError("Payload must be bytes; encode text as UTF-8 first.")
    if len(data) * 8 > len(route):
        raise ValueError("Route is shorter than the data to write.")

    result = samples.copy()
    for bit_position in range(len(data) * 8):
        byte_index, bit_offset = divmod(bit_position, 8)
        bit = (data[byte_index] >> (7 - bit_offset)) & 1
        unit, plane = _slot_location(route[bit_position], depth)
        result[unit] = (int(result[unit]) & ~(1 << plane)) | (bit << plane)
    return result


def read_slots(samples, length, depth, route):
    """Read `length` bytes back out of the given slots, MSB-first."""
    if length * 8 > len(route):
        raise ValueError("Route is shorter than the data to read.")

    out = bytearray(length)
    for bit_position in range(length * 8):
        unit, plane = _slot_location(route[bit_position], depth)
        bit = (int(samples[unit]) >> plane) & 1
        out[bit_position // 8] = (out[bit_position // 8] << 1) | bit
    return bytes(out)


def plan(samples, depth, placement_key, needed_bits, start_slot=None):
    """Work out where a record of `needed_bits` bits goes.

    Returns (start_slot, route). A caller that already knows the start - the
    manual location mode in the GUI - passes it in; otherwise it is derived.
    """
    usable = capacity_bits(samples, depth)
    if usable == 0:
        raise ValueError(f"Audio must contain more than {RESERVED_UNITS} samples.")
    if needed_bits > usable:
        raise ValueError(
            f"Payload needs {needed_bits} bits but the cover only offers {usable} "
            f"at depth {depth}. Use a longer clip or a higher depth."
        )

    capacity = len(samples) * depth
    if start_slot is None:
        start_slot = derive_start_slot(placement_key, capacity, depth, usable)
    return start_slot, generate_slot_route(usable, start_slot, needed_bits, placement_key)


# --- end to end ------------------------------------------------------------


def embed(audio_path, record_bytes, output_path, *, depth, placement_key, start_slot=None):
    """Embed a sealed record into a WAV and write the stego file.

    Bootstrap block first, then the record at the derived slots. Returns
    (output_path, metadata) so the route can report how the location was chosen.
    """
    source_path = Path(audio_path)
    destination = Path(output_path)
    if destination.suffix.lower() != ".wav":
        raise ValueError("Output path must have a .wav extension.")
    if destination.resolve() == source_path.resolve():
        raise ValueError("Output path must differ from the original audio path.")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("Output path already exists; choose a new WAV filename.")
    if not destination.parent.is_dir():
        raise FileNotFoundError("Output directory does not exist.")

    samples, params = load_wav(source_path)
    start_slot, route = plan(
        samples, depth, placement_key, len(record_bytes) * 8, start_slot
    )

    carried = embed_bootstrap(samples, build_bootstrap(depth))
    carried = write_slots(carried, record_bytes, depth, route)

    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w+b", prefix=".stego-", suffix=".wav",
            dir=destination.parent, delete=False,
        ) as output:
            temporary_path = Path(output.name)
        save_wav(carried, params, temporary_path)
        # Unlike replace/rename, link fails if another file appeared at the
        # destination while encoding was in progress.
        os.link(temporary_path, destination)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)

    return destination, _metadata(start_slot, depth, samples, params, len(record_bytes))


def extract(audio_path, length, *, placement_key, start_slot=None):
    """Read `length` bytes of record from a stego WAV.

    Depth comes off the bootstrap block, so the verifier is never asked for it.
    Because the route is prefix-stable, calling this for 24 bytes and then again
    for the full record length reads the same run from the same start - that is
    the two-pass extraction the spec describes.

    Returns (record_bytes, metadata).
    """
    samples, params = load_wav(Path(audio_path))
    depth = parse_bootstrap(read_bootstrap(samples))
    start_slot, route = plan(samples, depth, placement_key, length * 8, start_slot)
    record = read_slots(samples, length, depth, route)
    return record, _metadata(start_slot, depth, samples, params, length)


def _metadata(start_slot, depth, samples, params, length):
    """What the route puts in the step detail, so the marker can read it."""
    unit, plane = _slot_location(start_slot, depth)
    return {
        "depth": depth,
        "start_slot": start_slot,
        "start_unit": unit,
        "start_plane": plane,
        "frame": unit // params.nchannels,
        "channel": unit % params.nchannels,
        "record_length": length,
        "sample_count": len(samples),
        "usable_bits": capacity_bits(samples, depth),
        "nchannels": params.nchannels,
        "framerate": params.framerate,
    }
