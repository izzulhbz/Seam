"""Image workflow routes for embedding (Protect) and extraction/verification (Verify)."""

import os
import secrets
import time
from pathlib import Path

import numpy as np
from flask import Blueprint, current_app, jsonify, render_template, request
from PIL import Image

from app.core import hashing as hs
from app.core import lsb_image as li
from app.core import payload as pl
from app.core import placement as pm
from app.core import record as rc
from app.core import cryptography as cg
from app.core.verify_bridge import (
    DEFAULT_PASSPHRASE,
    get_server_keypair,
    load_uploaded_private_key,
    load_uploaded_public_key,
    rgb_planes,
    verify_image,
)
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
    # `or 2` would turn an explicit 0 into 2 and silently embed at the wrong
    # depth, so absent and invalid are kept apart.
    requested_depth = request.form.get("lsb_count", type=int)
    depth = 2 if requested_depth is None else requested_depth
    if not 1 <= depth <= 8:
        return error("LSB depth must be from 1 through 8.")

    # Step 4: the signing key. An uploaded key is read in memory and never
    # saved; with none supplied we fall back to the demo key and say so, rather
    # than letting the UI imply the operator signed this themselves.
    try:
        uploaded_priv = load_uploaded_private_key(request.files.get("private_key"))
    except ValueError as exc:
        return error(str(exc))

    if uploaded_priv is not None:
        priv_pem = uploaded_priv
        signer_pub = cg.load_private_key(priv_pem).public_key().export_key(format="PEM").encode()
        key_source = "uploaded signing key"
    else:
        priv_pem, signer_pub = get_server_keypair(current_app.instance_path)
        key_source = "built-in demo key"
    signer_fp = cg.public_key_fingerprint(signer_pub)

    # time.time() alone collides when two protects land in the same second,
    # and embed() refuses to overwrite, so the second one fails outright.
    out_filename = f"stego-{int(time.time())}-{secrets.token_hex(4)}-{Path(path).name}"
    out_path = Path(current_app.config["OUTPUT_DIR"]) / out_filename

    try:
        with Image.open(path) as img:
            units = rgb_planes(img)
            width = img.width
            pixel_count = img.width * img.height
            capacity = li.capacity_bits(img, depth)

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

        # Step 5: start location. Derived mode mirrors the audio lane - the
        # start pixel comes from k_loc, so it moves with the passphrase, media
        # ID, capacity and depth instead of sitting at a fixed pixel. Manual
        # mode takes an absolute pixel index, which is what verify reads back.
        usable_pixels = pixel_count - li.RESERVED_PIXELS
        if usable_pixels <= 0:
            return error("Image is too small to hold a payload past the reserved pixels.")

        if mode == "manual":
            if not li.RESERVED_PIXELS <= offset < pixel_count:
                return error(
                    f"Start pixel must be from {li.RESERVED_PIXELS} through {pixel_count - 1}."
                )
            start_index = offset
            location_note = f"operator-chosen pixel {offset}"
        else:
            start_index = li.RESERVED_PIXELS + pm.derive_start_slot(
                keys.k_loc, capacity, depth, usable_pixels
            )
            location_note = "derived from passphrase and media ID"

        x = start_index % width
        y = start_index // width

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
            {"id": "sign", "status": "done",
             "detail": f"Signed with ECDSA P-256 {key_source} [{signer_fp}]. "
                       f"Verify with the matching public key."},
            {"id": "embed", "status": "done",
             "detail": f"Embedded from pixel ({x}, {y}) [index {start_index}, {location_note}] "
                       f"at {depth} LSB/channel; {capacity // 8} bytes of capacity."},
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

    try:
        public_pem = load_uploaded_public_key(request.files.get("public_key"))
    except ValueError as exc:
        return error(str(exc))

    if public_pem is None and request.form.get("public_pem", "").strip():
        public_pem = request.form.get("public_pem").strip().encode("utf-8")
    if public_pem is None:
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
