"""Route integration tests for /image/protect and /image/verify."""

import io
from pathlib import Path
import pytest
from PIL import Image
import numpy as np

from app import create_app


@pytest.fixture
def app(tmp_path):
    test_app = create_app()
    test_app.config.update({
        "TESTING": True,
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "OUTPUT_DIR": str(tmp_path / "outputs"),
    })
    Path(test_app.config["UPLOAD_DIR"]).mkdir(parents=True, exist_ok=True)
    Path(test_app.config["OUTPUT_DIR"]).mkdir(parents=True, exist_ok=True)
    return test_app


@pytest.fixture
def client(app):
    return app.test_client()


def create_dummy_png_bytes(width=40, height=40):
    img = Image.new("RGB", (width, height), color=(120, 150, 180))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return buf


def test_image_page(client):
    response = client.get("/image/")
    assert response.status_code == 200
    assert b"PNG only" in response.data


def test_image_protect_and_verify_roundtrip(client):
    cover_buf = create_dummy_png_bytes(50, 50)
    protect_data = {
        "cover": (cover_buf, "test_cover.png"),
        "media_id": "IMG-DEMO-001",
        "metadata": "Test secret payload message",
        "location_mode": "derived",
    }
    res_protect = client.post("/image/protect", data=protect_data, content_type="multipart/form-data")
    assert res_protect.status_code == 200
    protect_json = res_protect.get_json()
    assert protect_json["ok"] is True
    assert "download_url" in protect_json

    download_url = protect_json["download_url"]
    filename = download_url.split("/")[-1]
    res_download = client.get(f"/download/{filename}")
    assert res_download.status_code == 200
    stego_bytes = io.BytesIO(res_download.data)

    # Now verify with matching media_id
    verify_data = {
        "stego": (stego_bytes, "stego.png"),
        "media_id": "IMG-DEMO-001",
        "location_mode": "derived",
    }
    res_verify = client.post("/image/verify", data=verify_data, content_type="multipart/form-data")
    assert res_verify.status_code == 200
    verify_json = res_verify.get_json()
    assert verify_json["ok"] is True
    assert verify_json["verdict"] == "authentic"
    assert "Test secret payload message" in verify_json["reason"]
    assert all(step["status"] == "done" for step in verify_json["steps"])


def test_image_verify_wrong_media_id(client):
    cover_buf = create_dummy_png_bytes(50, 50)
    protect_data = {
        "cover": (cover_buf, "test_cover.png"),
        "media_id": "IMG-DEMO-CORRECT",
        "metadata": "Secret",
        "location_mode": "derived",
    }
    res_protect = client.post("/image/protect", data=protect_data, content_type="multipart/form-data")
    protect_json = res_protect.get_json()
    filename = protect_json["download_url"].split("/")[-1]
    res_download = client.get(f"/download/{filename}")

    # Verify with WRONG media_id
    verify_data = {
        "stego": (io.BytesIO(res_download.data), "stego.png"),
        "media_id": "IMG-DEMO-WRONG",
        "location_mode": "derived",
    }
    res_verify = client.post("/image/verify", data=verify_data, content_type="multipart/form-data")
    assert res_verify.status_code == 200
    verify_json = res_verify.get_json()
    assert verify_json["ok"] is False
    assert verify_json["verdict"] == "wrong-start-location"


def test_image_verify_clean_cover_payload_missing(client):
    cover_buf = create_dummy_png_bytes(50, 50)
    verify_data = {
        "stego": (cover_buf, "clean.png"),
        "media_id": "IMG-DEMO-ANY",
        "location_mode": "derived",
    }
    res_verify = client.post("/image/verify", data=verify_data, content_type="multipart/form-data")
    assert res_verify.status_code == 200
    verify_json = res_verify.get_json()
    assert verify_json["ok"] is False
    assert verify_json["verdict"] == "payload-missing"
