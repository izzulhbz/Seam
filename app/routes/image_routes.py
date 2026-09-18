"""Image workflow routes for embedding (Protect) and extraction/verification (Verify)."""

import os
import time
from pathlib import Path

import numpy as np
from flask import Blueprint, current_app, jsonify, render_template, request
from PIL import Image

from app.core import hashing as hs
from app.core import lsb_image as li
from app.core import payload as pl
from app.core import record as rc
from app.core.verify_bridge import DEFAULT_PASSPHRASE, get_server_keypair, rgb_planes, verify_image
from app.routes import PROTECT_STEPS, VERIFY_STEPS, error, save_upload

bp = Blueprint("image", __name__, url_prefix="/image")

ALLOWED = {".png"}


@bp.route("/")
def page():
    return render_template("image_mod.html", active="image")


@bp.post("/protect")
def protect():
    """Steps 1-6: Steganographic image embedding and signing."""
    path, err = save_upload(request.files.get("cover"), ALLOWED)
    if err:
        return error(err)

    media_id = request.form.get("media_id", "").strip()
    if not media_id:
        return error("Media ID is required.")

    message = request.form.get("message", "").strip() or request.form.get("metadata", "").strip() or f"Secret message for {media_id}"
    metadata_text = request.form.get("metadata", "").strip()
    mode = request.form.get("location_mode", "derived")
    offset = request.form.get("start_offset", type=int) or 0
    passphrase = request.form.get("passphrase", "").strip() or DEFAULT_PASSPHRASE
    depth = request.form.get("lsb_count", type=int) or 2

    priv_pem, _ = get_server_keypair(current_app.instance_path)

    out_filename = f"stego-{int(time.time())}-{Path(path).name}"
    out_path = Path(current_app.config["OUTPUT_DIR"]) / out_filename

    try:
        with Image.open(path) as img:
            units = rgb_planes(img)
            width = img.width

        # Step 2: Canonical hash of cover object
        cover_hash = hs.canonical_hash(units, depth)

        # Step 3: Build JSON payload
        payload_dict = pl.build(
            message=message,
            media_id=media_id,
            media_type="image",
            carrier_hash=cover_hash,
            lsb_depth=depth,
            metadata={"info": metadata_text} if metadata_text else {},
        )
        payload_bytes = pl.serialise(payload_dict)

        # Step 4: Seal and sign record envelope
        keys = rc.derive_keys(passphrase, media_id)
        sealed_record = rc.seal(payload_bytes, keys, priv_pem, encrypt_body=False)

        # Step 5: Start location resolution
        if mode == "manual" and offset >= li.RESERVED_PIXELS:
            x = offset % width
            y = offset // width
        else:
            x = 10
            y = 3

        li.embed(
            image_path=path,
            data=sealed_record,
            output_path=str(out_path),
            lsb_count=depth,
            x=x,
            y=y,
            passphrase=passphrase,
            media_id=media_id,
        )

        steps = [
            {"id": "select", "status": "done", "detail": Path(path).name},
            {"id": "hash", "status": "done", "detail": f"SHA-256: {cover_hash[:16]}..."},
            {"id": "payload", "status": "done", "detail": f"Built payload ({len(payload_bytes)} bytes)."},
            {"id": "sign", "status": "done", "detail": "Signed with ECDSA P-256 private key."},
            {"id": "embed", "status": "done", "detail": f"Embedded from pixel ({x}, {y}) at {depth} LSB/channel."},
            {"id": "output", "status": "done", "detail": f"Stego PNG ready ({out_filename})."},
        ]

        return jsonify({
            "ok": True,
            "verdict": "authentic",
            "reason": "Image successfully protected with digital signature and integrity hash.",
            "download_url": f"/download/{out_filename}",
            "steps": steps,
        })
    except Exception as exc:
        return error(f"Protection failed: {exc}")


@bp.post("/verify")
def verify():
    """Steps 7-10: Steganographic image extraction and verification."""
    path, err = save_upload(request.files.get("stego"), ALLOWED)
    if err:
        return error(err)

    media_id = request.form.get("media_id", "").strip()
    if not media_id:
        return error("Media ID is required.")

    mode = request.form.get("location_mode", "derived")
    offset = request.form.get("start_offset", type=int) or 0
    passphrase = request.form.get("passphrase", "").strip() or None

    public_pem = None
    if "public_key" in request.files and request.files["public_key"].filename:
        public_pem = request.files["public_key"].read()
    elif request.form.get("public_pem", "").strip():
        public_pem = request.form.get("public_pem").strip().encode("utf-8")
    else:
        _, public_pem = get_server_keypair(current_app.instance_path)

    result = verify_image(
        image_path=path,
        media_id=media_id,
        passphrase=passphrase,
        public_pem=public_pem,
        location_mode=mode,
        start_offset=offset if mode == "manual" else None,
    )

    # Enhance the reason with the recovered message if authentic
    if result.get("ok") and result.get("payload") and result["payload"].get("message"):
        result["reason"] = (
            f"Image integrity verified and digital signature authenticated. "
            f"Extracted secret message: \"{result['payload']['message']}\""
        )

    return jsonify(result)
