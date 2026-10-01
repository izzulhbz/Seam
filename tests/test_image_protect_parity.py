"""The image Protect form matched to the audio one.

Covers the two controls the image lane was missing: selectable LSB depth 1-8
(mandatory scope requires it as part of the GUI) and a start location that is
actually derived from the passphrase and media ID rather than fixed.
"""
import io
import re

import numpy as np
import pytest
from PIL import Image

from app import create_app
from app.core import cryptography as cg
from app.core import lsb_image as li


MEDIA_ID = "IMG-2026-014"
PASSPHRASE = "hunter2"
MESSAGE = "attack at dawn"


@pytest.fixture
def client(tmp_path):
    app = create_app()
    app.config.update(
        TESTING=True,
        UPLOAD_DIR=str(tmp_path / "uploads"),
        OUTPUT_DIR=str(tmp_path / "outputs"),
    )
    (tmp_path / "uploads").mkdir(exist_ok=True)
    (tmp_path / "outputs").mkdir(exist_ok=True)
    app.instance_path = str(tmp_path / "instance")
    with app.test_client() as c:
        yield c


@pytest.fixture
def cover():
    pixels = np.random.default_rng(0).integers(0, 256, 120 * 120 * 3, dtype=np.uint8)
    buf = io.BytesIO()
    Image.frombytes("RGB", (120, 120), pixels.tobytes()).save(buf, format="PNG")
    return buf.getvalue()


@pytest.fixture(scope="module")
def keypair():
    return cg.generate_keypair()


def protect(client, cover, keypair, **extra):
    data = {
        "media_id": MEDIA_ID, "message": MESSAGE, "passphrase": PASSPHRASE,
        "location_mode": "derived", "lsb_count": "2",
        "cover": (io.BytesIO(cover), "cover.png"),
        "private_key": (io.BytesIO(keypair[0]), "k.pem"),
    }
    data.update(extra)
    return client.post("/image/protect", data=data, content_type="multipart/form-data").get_json()


def verify(client, stego, keypair, **extra):
    data = {
        "media_id": MEDIA_ID, "passphrase": PASSPHRASE, "location_mode": "derived",
        "stego": (io.BytesIO(stego), "stego.png"),
        "public_key": (io.BytesIO(keypair[1]), "k.pem"),
    }
    data.update(extra)
    return client.post("/image/verify", data=data, content_type="multipart/form-data").get_json()


def start_index_of(result):
    detail = next(s for s in result["steps"] if s["id"] == "embed")["detail"]
    return int(re.search(r"index (\d+)", detail).group(1))


# the form exposes both controls

def test_protect_form_offers_every_lsb_depth(client):
    html = client.get("/image/").data.decode()
    assert 'name="lsb_count"' in html
    for depth in range(1, 9):
        assert f'value="{depth}"' in html


def test_protect_form_offers_a_derived_start_location(client):
    html = client.get("/image/").data.decode()
    assert 'name="location_mode"' in html
    assert 'value="derived"' in html and 'value="manual"' in html


# depth 1-8 works end to end

@pytest.mark.parametrize("depth", range(1, 9))
def test_every_depth_round_trips(client, cover, keypair, depth):
    protected = protect(client, cover, keypair, lsb_count=str(depth))
    assert protected["ok"], protected.get("reason")
    stego = client.get(protected["download_url"]).data
    result = verify(client, stego, keypair)
    assert result["verdict"] == "authentic"
    assert result["payload"]["message"] == MESSAGE


@pytest.mark.parametrize("depth", range(1, 9))
def test_chosen_depth_is_what_gets_signed(client, cover, keypair, depth):
    protected = protect(client, cover, keypair, lsb_count=str(depth))
    stego = client.get(protected["download_url"]).data
    assert verify(client, stego, keypair)["payload"]["lsbDepth"] == depth


@pytest.mark.parametrize("bad", ["0", "9", "-1", "abc"])
def test_out_of_range_depth_is_rejected(client, cover, keypair, bad):
    result = protect(client, cover, keypair, lsb_count=bad)
    if bad == "abc":
        # Unparseable falls back to the default rather than erroring.
        assert result["ok"]
    else:
        assert result["ok"] is False


# the derived start is actually derived

def test_derived_start_is_not_a_fixed_pixel(client, cover, keypair):
    # It used to be hardcoded to x=10, y=3 on a 120-wide image, i.e. index 130.
    assert start_index_of(protect(client, cover, keypair)) != 3 * 120 + 10


def test_derived_start_changes_with_the_media_id(client, cover, keypair):
    seen = {start_index_of(protect(client, cover, keypair, media_id=m))
            for m in ("IMG-A", "IMG-B", "IMG-C", "IMG-D")}
    assert len(seen) > 1


def test_derived_start_changes_with_the_passphrase(client, cover, keypair):
    first = start_index_of(protect(client, cover, keypair, passphrase="one"))
    second = start_index_of(protect(client, cover, keypair, passphrase="two"))
    assert first != second


def test_derived_start_changes_with_the_depth(client, cover, keypair):
    seen = {start_index_of(protect(client, cover, keypair, lsb_count=str(d)))
            for d in range(1, 9)}
    assert len(seen) > 1


def test_derived_start_is_reproducible(client, cover, keypair):
    assert start_index_of(protect(client, cover, keypair)) == start_index_of(
        protect(client, cover, keypair)
    )


def test_derived_start_lands_past_the_reserved_block(client, cover, keypair):
    for media in ("IMG-A", "IMG-B", "IMG-C", "IMG-D", "IMG-E"):
        index = start_index_of(protect(client, cover, keypair, media_id=media))
        assert li.RESERVED_PIXELS <= index < 120 * 120


# manual mode still behaves

def test_manual_start_is_honoured(client, cover, keypair):
    protected = protect(client, cover, keypair, location_mode="manual", start_offset="900")
    assert start_index_of(protected) == 900


def test_manual_start_round_trips(client, cover, keypair):
    protected = protect(client, cover, keypair, location_mode="manual", start_offset="900")
    stego = client.get(protected["download_url"]).data
    result = verify(client, stego, keypair, location_mode="manual", start_offset="900")
    assert result["verdict"] == "authentic"


@pytest.mark.parametrize("bad", ["10", "0", "999999"])
def test_manual_start_outside_the_usable_range_is_rejected(client, cover, keypair, bad):
    result = protect(client, cover, keypair, location_mode="manual", start_offset=bad)
    assert result["ok"] is False


# the trace explains itself, which FR7 and rubric item 1 both ask for

def test_embed_step_reports_how_the_location_was_chosen(client, cover, keypair):
    derived = next(s for s in protect(client, cover, keypair)["steps"] if s["id"] == "embed")
    manual = next(s for s in protect(client, cover, keypair, location_mode="manual",
                                     start_offset="900")["steps"] if s["id"] == "embed")
    assert "derived from passphrase and media ID" in derived["detail"]
    assert "operator-chosen" in manual["detail"]


def test_embed_step_reports_the_depth_and_capacity(client, cover, keypair):
    detail = next(s for s in protect(client, cover, keypair, lsb_count="4")["steps"]
                  if s["id"] == "embed")["detail"]
    assert "4 LSB/channel" in detail
    assert "capacity" in detail
