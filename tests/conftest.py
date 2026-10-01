import sys
import wave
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
def pcm_samples():
    """4000 int16 samples. Large enough to clear the 256 reserved samples."""
    rng = np.random.default_rng(2)
    samples = rng.integers(-20000, 20000, 4000).astype(np.int16)
    # Pin the extremes and a silent run so edge cases are always exercised.
    samples[300:320] = 0
    samples[320:340] = -32768
    samples[340:360] = 32767
    return samples


def _write_wav(path, samples, nchannels=1, framerate=44100):
    with wave.open(str(path), "wb") as output:
        output.setnchannels(nchannels)
        output.setsampwidth(2)
        output.setframerate(framerate)
        output.writeframes(samples.astype("<i2").tobytes())
    return path


@pytest.fixture
def write_wav():
    """Build a WAV on disk: write_wav(path, samples, nchannels=..., framerate=...)."""
    return _write_wav


@pytest.fixture
def cover_wav(tmp_path, pcm_samples):
    return _write_wav(tmp_path / "cover.wav", pcm_samples)


@pytest.fixture
def stereo_cover_wav(tmp_path, pcm_samples):
    return _write_wav(tmp_path / "cover-stereo.wav", pcm_samples, nchannels=2)


@pytest.fixture
def media_id():
    return MEDIA_ID


@pytest.fixture
def passphrase():
    return PASSPHRASE
