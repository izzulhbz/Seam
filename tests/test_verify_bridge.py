"""Unit tests for verify_bridge: covers the 4-step ladder and all 6 verdicts."""

import pytest
import numpy as np
from PIL import Image

from app.core import cryptography as cg
from app.core import hashing as hs
from app.core import lsb_audio as la
from app.core import lsb_image as li
from app.core import payload as pl
from app.core import record as rc
from app.core.verify_bridge import rgb_planes, verify_audio, verify_image


@pytest.fixture
def keypair():
    return cg.generate_keypair()


def make_protected_image(cover_path, out_path, message, media_id, passphrase, private_pem, depth=2, x=10, y=3):
    """Helper creating an authentically sealed and embedded stego image."""
    with Image.open(cover_path) as img:
        units = np.array(img)[..., :3].ravel()
    carrier_hash = hs.canonical_hash(units, depth)

    payload_dict = pl.build(
        message=message,
        media_id=media_id,
        media_type="image",
        carrier_hash=carrier_hash,
        lsb_depth=depth,
        metadata={"operator": "Uwais"},
    )
    payload_bytes = pl.serialise(payload_dict)

    keys = rc.derive_keys(passphrase, media_id)
    sealed_record = rc.seal(payload_bytes, keys, private_pem, encrypt_body=False)

    li.embed(
        str(cover_path),
        sealed_record,
        str(out_path),
        lsb_count=depth,
        x=x,
        y=y,
        passphrase=passphrase,
        media_id=media_id,
    )
    return out_path, payload_dict


def test_verdict_authentic(cover_png, tmp_path, passphrase, media_id, keypair):
    priv_pem, pub_pem = keypair
    stego_path = tmp_path / "stego_auth.png"
    make_protected_image(cover_png, stego_path, "Classified intelligence", media_id, passphrase, priv_pem)

    res = verify_image(stego_path, media_id, passphrase, pub_pem)
    assert res["ok"] is True
    assert res["verdict"] == "authentic"
    assert res["payload"]["message"] == "Classified intelligence"
    assert res["payload"]["mediaId"] == media_id
    assert all(step["status"] == "done" for step in res["steps"])


def test_verdict_tampered_carrier_modified(cover_png, tmp_path, passphrase, media_id, keypair):
    priv_pem, pub_pem = keypair
    stego_path = tmp_path / "stego_tampered.png"
    make_protected_image(cover_png, stego_path, "Classified intelligence", media_id, passphrase, priv_pem, depth=1)

    # Tamper with the image by flipping high bit of pixel (30, 30)
    with Image.open(stego_path) as img:
        arr = np.array(img)
        arr[30, 30, 0] ^= 0x80  # flip MSB of red channel
        tampered_img = Image.fromarray(arr)
        tampered_img.save(stego_path, format="PNG")

    res = verify_image(stego_path, media_id, passphrase, pub_pem)
    assert res["ok"] is False
    assert res["verdict"] == "tampered"
    assert res["steps"][0]["status"] == "done"
    assert res["steps"][1]["status"] == "done"
    assert res["steps"][2]["status"] == "failed"


def test_verdict_tampered_depth_mismatch(cover_png, tmp_path, passphrase, media_id, keypair):
    priv_pem, pub_pem = keypair
    stego_path = tmp_path / "stego_depth.png"
    make_protected_image(cover_png, stego_path, "Secret", media_id, passphrase, priv_pem, depth=2)

    # Tamper with the bootstrap header by changing depth byte from 2 to 3
    with Image.open(stego_path) as img:
        raw = bytearray(li.read_bootstrap_header(img))
        raw[5] = 3
        # Embed modified bootstrap back
        with li.embed_bootstrap_header(img, bytes(raw)) as mod_img:
            mod_img.save(stego_path, format="PNG")

    # Decoding at depth 3 alters extracted record and/or payload
    res = verify_image(stego_path, media_id, passphrase, pub_pem)
    assert res["ok"] is False
    assert res["verdict"] in ("tampered", "wrong-start-location", "signature-invalid")


def test_verdict_wrong_start_location(cover_png, tmp_path, passphrase, media_id, keypair):
    priv_pem, pub_pem = keypair
    stego_path = tmp_path / "stego_loc.png"
    make_protected_image(cover_png, stego_path, "Classified", media_id, passphrase, priv_pem)

    # Pass incorrect passphrase
    res = verify_image(stego_path, media_id, "wrong passphrase", pub_pem)
    assert res["ok"] is False
    assert res["verdict"] == "wrong-start-location"
    assert res["steps"][0]["status"] == "failed"


def test_verdict_signature_invalid(cover_png, tmp_path, passphrase, media_id, keypair):
    priv_pem, pub_pem = keypair
    stego_path = tmp_path / "stego_sig.png"
    make_protected_image(cover_png, stego_path, "Classified", media_id, passphrase, priv_pem)

    # Verify with another different public key
    _, other_pub_pem = cg.generate_keypair()
    res = verify_image(stego_path, media_id, passphrase, other_pub_pem)
    assert res["ok"] is False
    assert res["verdict"] == "signature-invalid"
    assert res["steps"][1]["status"] == "failed"


def test_verdict_payload_missing(cover_png, passphrase, media_id, keypair):
    # Pure cover image without steganographic payload
    _, pub_pem = keypair
    res = verify_image(cover_png, media_id, passphrase, pub_pem)
    assert res["ok"] is False
    assert res["verdict"] == "payload-missing"
    assert res["steps"][0]["status"] == "failed"


def test_verdict_cannot_verify_nonexistent_file(tmp_path, media_id, passphrase, keypair):
    _, pub_pem = keypair
    fake_path = tmp_path / "does_not_exist.png"
    res = verify_image(fake_path, media_id, passphrase, pub_pem)
    assert res["ok"] is False
    assert res["verdict"] == "cannot-verify"
    assert res["steps"][0]["status"] == "failed"


# --- audio: same 4-step ladder, same 6 verdicts, driven through verify_audio ---


def make_protected_audio(cover_path, out_path, message, media_id, passphrase, private_pem, depth=2):
    """Helper creating an authentically sealed and embedded stego WAV."""
    samples, _params = la.load_wav(cover_path)
    carrier_hash = hs.canonical_hash(samples, depth)

    payload_dict = pl.build(
        message=message,
        media_id=media_id,
        media_type="audio",
        carrier_hash=carrier_hash,
        lsb_depth=depth,
        metadata={"operator": "Lutfi"},
    )
    payload_bytes = pl.serialise(payload_dict)

    keys = rc.derive_keys(passphrase, media_id)
    sealed_record = rc.seal(payload_bytes, keys, private_pem, encrypt_body=False)

    la.embed(
        audio_path=cover_path,
        record_bytes=sealed_record,
        output_path=str(out_path),
        depth=depth,
        placement_key=keys.k_loc,
    )
    return out_path, payload_dict


def test_audio_verdict_authentic(cover_wav, tmp_path, passphrase, media_id, keypair):
    priv_pem, pub_pem = keypair
    stego_path = tmp_path / "stego_auth.wav"
    make_protected_audio(cover_wav, stego_path, "Classified intelligence", media_id, passphrase, priv_pem)

    res = verify_audio(stego_path, media_id, passphrase, pub_pem)
    assert res["ok"] is True
    assert res["verdict"] == "authentic"
    assert res["payload"]["message"] == "Classified intelligence"
    assert res["payload"]["mediaId"] == media_id
    assert all(step["status"] == "done" for step in res["steps"])


def test_audio_verdict_tampered_carrier_modified(cover_wav, tmp_path, passphrase, media_id, keypair):
    priv_pem, pub_pem = keypair
    stego_path = tmp_path / "stego_tampered.wav"
    make_protected_audio(cover_wav, stego_path, "Classified intelligence", media_id, passphrase, priv_pem, depth=1)

    # Flip a high bit (well above any LSB plane used) of a sample far from the
    # bootstrap block, so the record still extracts cleanly but the canonical
    # hash - which only masks the low bits - no longer matches.
    samples, params = la.load_wav(stego_path)
    samples[2000] = np.int16(int(samples[2000]) ^ 0x0400)
    la.save_wav(samples, params, stego_path)

    res = verify_audio(stego_path, media_id, passphrase, pub_pem)
    assert res["ok"] is False
    assert res["verdict"] == "tampered"
    assert res["steps"][0]["status"] == "done"
    assert res["steps"][1]["status"] == "done"
    assert res["steps"][2]["status"] == "failed"


def test_audio_verdict_tampered_depth_mismatch(cover_wav, tmp_path, passphrase, media_id, keypair):
    priv_pem, pub_pem = keypair
    stego_path = tmp_path / "stego_depth.wav"
    make_protected_audio(cover_wav, stego_path, "Secret", media_id, passphrase, priv_pem, depth=2)

    # Tamper with the bootstrap block by changing the depth byte from 2 to 3.
    samples, params = la.load_wav(stego_path)
    raw = bytearray(la.read_bootstrap(samples))
    raw[3] = 3
    tampered = la.embed_bootstrap(samples, bytes(raw))
    la.save_wav(tampered, params, stego_path)

    res = verify_audio(stego_path, media_id, passphrase, pub_pem)
    assert res["ok"] is False
    assert res["verdict"] in ("tampered", "wrong-start-location", "signature-invalid")


def test_audio_verdict_wrong_start_location(cover_wav, tmp_path, passphrase, media_id, keypair):
    priv_pem, pub_pem = keypair
    stego_path = tmp_path / "stego_loc.wav"
    make_protected_audio(cover_wav, stego_path, "Classified", media_id, passphrase, priv_pem)

    res = verify_audio(stego_path, media_id, "wrong passphrase", pub_pem)
    assert res["ok"] is False
    assert res["verdict"] == "wrong-start-location"
    assert res["steps"][0]["status"] == "failed"


def test_audio_verdict_signature_invalid(cover_wav, tmp_path, passphrase, media_id, keypair):
    priv_pem, pub_pem = keypair
    stego_path = tmp_path / "stego_sig.wav"
    make_protected_audio(cover_wav, stego_path, "Classified", media_id, passphrase, priv_pem)

    _, other_pub_pem = cg.generate_keypair()
    res = verify_audio(stego_path, media_id, passphrase, other_pub_pem)
    assert res["ok"] is False
    assert res["verdict"] == "signature-invalid"
    assert res["steps"][1]["status"] == "failed"


def test_audio_verdict_payload_missing(cover_wav, passphrase, media_id, keypair):
    # Pure cover WAV without a steganographic payload.
    _, pub_pem = keypair
    res = verify_audio(cover_wav, media_id, passphrase, pub_pem)
    assert res["ok"] is False
    assert res["verdict"] == "payload-missing"
    assert res["steps"][0]["status"] == "failed"


def test_audio_verdict_cannot_verify_nonexistent_file(tmp_path, media_id, passphrase, keypair):
    _, pub_pem = keypair
    fake_path = tmp_path / "does_not_exist.wav"
    res = verify_audio(fake_path, media_id, passphrase, pub_pem)
    assert res["ok"] is False
    assert res["verdict"] == "cannot-verify"
    assert res["steps"][0]["status"] == "failed"
