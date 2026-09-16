"""LSB replacement for images (FR1, FR5, FR8). PNG only - JPEG re-encoding
destroys the LSBs.

start_index counts channel values, not pixels: index 4 on an RGB image is the
green channel of pixel 1. Keep embed() and extract() using the same convention.
"""


def capacity_bits(image_path):
    """Bits this image can hold = width * height * channels."""
    raise NotImplementedError


def embed(image_path, data, start_index, output_path):
    """Write `data` (bytes) into the LSBs from `start_index` on. Save as PNG."""
    raise NotImplementedError


def extract(image_path, start_index, length):
    """Read `length` bytes back out of the LSBs from `start_index` on."""
    raise NotImplementedError
