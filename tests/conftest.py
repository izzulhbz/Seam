import sys
from pathlib import Path

import numpy as np
import pytest
from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


MEDIA_ID = "release-2026-034"
PASSPHRASE = "correct horse battery staple"


def _noise(shape, seed):
    return np.random.default_rng(seed).integers(0, 256, shape, dtype=np.uint8)


@pytest.fixture
def rgb_image():
    """40x40 noise. Large enough to clear the 86 reserved pixels."""
    return Image.frombytes("RGB", (40, 40), _noise(40 * 40 * 3, 0).tobytes())


@pytest.fixture
def rgba_image():
    return Image.frombytes("RGBA", (40, 40), _noise(40 * 40 * 4, 1).tobytes())


@pytest.fixture
def cover_png(tmp_path, rgb_image):
    path = tmp_path / "cover.png"
    rgb_image.save(path, format="PNG")
    return path


@pytest.fixture
def media_id():
    return MEDIA_ID


@pytest.fixture
def passphrase():
    return PASSPHRASE
