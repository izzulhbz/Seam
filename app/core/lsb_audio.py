"""LSB replacement for audio (FR2, FR6, FR8). PCM WAV only - MP3 and other
lossy formats re-encode the waveform and destroy the LSBs.

Use the stdlib `wave` module plus numpy. start_index counts interleaved samples,
so on stereo, index 1 is the right channel of frame 0. Write frames back with
the same params (channels, sample width, frame rate) or playback breaks.
"""


def capacity_bits(audio_path):
    """Bits this file can hold = total samples (at 1 bit per sample)."""
    raise NotImplementedError


def embed(audio_path, data, start_index, output_path):
    """Write `data` (bytes) into the sample LSBs from `start_index` on."""
    raise NotImplementedError


def extract(audio_path, start_index, length):
    """Read `length` bytes back out of the sample LSBs."""
    raise NotImplementedError
