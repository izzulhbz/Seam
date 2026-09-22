"""Who signs, and with which key.

The Protect flow lets an operator upload their own ECDSA private key. These
tests pin the three things that make that trustworthy: the uploaded key is the
one actually used, a bad key is refused rather than quietly swapped for the
demo key, and no key material is ever written to disk.
"""
import io

import numpy as np
import pytest
from PIL import Image

from app import create_app
from app.core import cryptography as cg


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
        c._tmp_path = tmp_path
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


def protect(client, cover, **extra):
    data = {
        "media_id": MEDIA_ID, "message": MESSAGE, "passphrase": PASSPHRASE,
        "location_mode": "derived", "cover": (io.BytesIO(cover), "cover.png"),
    }
    data.update(extra)
    return client.post("/image/protect", data=data, content_type="multipart/form-data").get_json()


def verify(client, stego, public_pem=None, passphrase=PASSPHRASE):
    data = {
        "media_id": MEDIA_ID, "passphrase": passphrase, "location_mode": "derived",
        "stego": (io.BytesIO(stego), "stego.png"),
    }
    if public_pem is not None:
        data["public_key"] = (io.BytesIO(public_pem), "key.pem")
    return client.post("/image/verify", data=data, content_type="multipart/form-data").get_json()


def sign_step(response):
    return next(s for s in response["steps"] if s["id"] == "sign")


# the uploaded key is the one that signs

def test_uploaded_key_is_used_to_sign(client, cover, keypair):
    private_pem, public_pem = keypair
    result = protect(client, cover, private_key=(io.BytesIO(private_pem), "mine.pem"))
    assert result["ok"]
    assert cg.public_key_fingerprint(public_pem) in sign_step(result)["detail"]


def test_file_signed_with_an_uploaded_key_verifies_with_its_public_half(client, cover, keypair):
    private_pem, public_pem = keypair
    protected = protect(client, cover, private_key=(io.BytesIO(private_pem), "mine.pem"))
    stego = client.get(protected["download_url"]).data
    assert verify(client, stego, public_pem)["verdict"] == "authentic"


def test_recovered_message_matches_what_was_embedded(client, cover, keypair):
    private_pem, public_pem = keypair
    protected = protect(client, cover, private_key=(io.BytesIO(private_pem), "mine.pem"))
    stego = client.get(protected["download_url"]).data
    assert verify(client, stego, public_pem)["payload"]["message"] == MESSAGE


def test_a_different_public_key_gives_signature_invalid(client, cover, keypair):
    private_pem, _ = keypair
    protected = protect(client, cover, private_key=(io.BytesIO(private_pem), "mine.pem"))
    stego = client.get(protected["download_url"]).data
    _, unrelated_pub = cg.generate_keypair()
    assert verify(client, stego, unrelated_pub)["verdict"] == "signature-invalid"


def test_demo_key_and_uploaded_key_are_not_interchangeable(client, cover, keypair):
    # Signed with the operator's key, checked against the demo key: must fail.
    private_pem, _ = keypair
    protected = protect(client, cover, private_key=(io.BytesIO(private_pem), "mine.pem"))
    stego = client.get(protected["download_url"]).data
    demo_pub = client.get("/keys/demo-public.pem").data
    assert verify(client, stego, demo_pub)["verdict"] == "signature-invalid"


# a bad key is refused, never silently swapped

@pytest.mark.parametrize("bad", [
    b"-----BEGIN PRIVATE KEY-----\nnot base64 at all\n-----END PRIVATE KEY-----\n",
    b"just some text",
    b"",
])
def test_unusable_private_key_is_rejected(client, cover, bad):
    # Falling back to the demo key here would sign with the wrong key and
    # still report success, which is the dangerous failure mode.
    result = protect(client, cover, private_key=(io.BytesIO(bad), "bad.pem"))
    assert result["ok"] is False


def test_public_key_sent_where_a_private_key_is_expected_is_rejected(client, cover, keypair):
    _, public_pem = keypair
    result = protect(client, cover, private_key=(io.BytesIO(public_pem), "oops.pem"))
    assert result["ok"] is False


@pytest.mark.parametrize("bad", [b"not a key", b""])
def test_unusable_public_key_is_rejected_on_verify(client, cover, keypair, bad):
    private_pem, _ = keypair
    protected = protect(client, cover, private_key=(io.BytesIO(private_pem), "mine.pem"))
    stego = client.get(protected["download_url"]).data
    assert verify(client, stego, bad)["ok"] is False


# falling back to the demo key is allowed, but must be stated

def test_no_key_supplied_falls_back_to_the_demo_key(client, cover):
    result = protect(client, cover)
    assert result["ok"]
    assert "demo key" in sign_step(result)["detail"]


def test_demo_signed_file_verifies_with_the_published_demo_public_key(client, cover):
    protected = protect(client, cover)
    stego = client.get(protected["download_url"]).data
    demo_pub = client.get("/keys/demo-public.pem").data
    assert verify(client, stego, demo_pub)["verdict"] == "authentic"


def test_the_sign_step_always_names_the_key_it_used(client, cover, keypair):
    # The marker has to be able to tell a real signature from a demo one.
    uploaded = protect(client, cover, private_key=(io.BytesIO(keypair[0]), "mine.pem"))
    fallback = protect(client, cover)
    assert "uploaded signing key" in sign_step(uploaded)["detail"]
    assert "demo key" in sign_step(fallback)["detail"]


# key material never reaches disk

def test_uploaded_private_key_is_never_written_to_disk(client, cover, keypair):
    private_pem, _ = keypair
    protect(client, cover, private_key=(io.BytesIO(private_pem), "mine.pem"))

    marker = private_pem.split(b"\n")[1][:24]
    for path in client._tmp_path.rglob("*"):
        if path.is_file() and path.name != "private_key.pem":
            assert marker not in path.read_bytes(), f"key material leaked into {path}"


def test_demo_endpoint_serves_only_the_public_half(client):
    body = client.get("/keys/demo-public.pem").data
    assert b"BEGIN PUBLIC KEY" in body
    assert b"PRIVATE" not in body


def test_demo_endpoint_is_stable_across_calls(client):
    assert client.get("/keys/demo-public.pem").data == client.get("/keys/demo-public.pem").data
