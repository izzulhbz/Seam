"""Audio workflow routes for embedding (Protect) and extraction/verification (Verify)."""

import secrets
import time
from pathlib import Path

from flask import Blueprint, current_app, jsonify, render_template, request

from app.core import cryptography as cg
from app.core import hashing as hs
from app.core import lsb_audio as la
from app.core import payload as pl
from app.core import record as rc
from app.core.verify_bridge import (
    DEFAULT_PASSPHRASE,
    get_server_keypair,
    load_uploaded_private_key,
    load_uploaded_public_key,
    verify_audio,
)
from app.routes import PROTECT_STEPS, VERIFY_STEPS, error, save_upload

bp = Blueprint("audio", __name__, url_prefix="/audio")

ALLOWED = {".wav"}


@bp.route("/")
def page():
    return render_template("audio_mod.html", active="audio")


@bp.post("/protect")
def protect():
    """Steps 1-6: steganographic audio embedding and signing."""
    path, err = save_upload(request.files.get("cover"), ALLOWED)
    if err:
        return error(err)

    media_id = request.form.get("media_id", "").strip()
    if not media_id:
        return error("Media ID is required.")

    message = (
        request.form.get("message", "").strip()
        or request.form.get("metadata", "").strip()
        or f"Secret message for {media_id}"
    )
    metadata_text = request.form.get("metadata", "").strip()
    mode = request.form.get("location_mode", "derived")          # derived | manual
    manual_slot = request.form.get("start_offset", type=int)
    passphrase = request.form.get("passphrase", "").strip() or DEFAULT_PASSPHRASE
    depth = request.form.get("lsb_count", type=int) or 2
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
        samples, _params = la.load_wav(path)

        # Step 2: canonical hash of the cover, planes 0..depth-1 zeroed
        cover_hash = hs.canonical_hash(samples, depth)

        # Step 3: build JSON payload
        payload_dict = pl.build(
            message=message,
            media_id=media_id,
            media_type="audio",
            carrier_hash=cover_hash,
            lsb_depth=depth,
            metadata={"info": metadata_text} if metadata_text else {},
        )
        payload_bytes = pl.serialise(payload_dict)

        # Step 4: seal and sign the record envelope
        keys = rc.derive_keys(passphrase, media_id)
        sealed_record = rc.seal(payload_bytes, keys, priv_pem, encrypt_body=False)

        # Step 5: start location resolution and embed. A manual slot bypasses
        # derivation; leaving it out derives the slot from the passphrase and
        # media ID (offset = HMAC(k_loc, capacity || depth) mod usable slots).
        start_slot = manual_slot if (mode == "manual" and manual_slot is not None) else None

        _out_path, meta = la.embed(
            audio_path=path,
            record_bytes=sealed_record,
            output_path=str(out_path),
            depth=depth,
            placement_key=keys.k_loc,
            start_slot=start_slot,
        )

        steps = [
            {"id": "select", "status": "done", "detail": Path(path).name},
            {"id": "hash", "status": "done", "detail": f"SHA-256: {cover_hash[:16]}..."},
            {"id": "payload", "status": "done", "detail": f"Built payload ({len(payload_bytes)} bytes)."},
            {"id": "sign", "status": "done",
             "detail": f"Signed with ECDSA P-256 {key_source} [{signer_fp}]. "
                       f"Verify with the matching public key."},
            {"id": "embed", "status": "done",
             "detail": f"Embedded from slot {meta['start_slot']} (sample {meta['start_unit']}, "
                       f"frame {meta['frame']} ch {meta['channel']}, plane {meta['start_plane']}) "
                       f"at {depth} LSB/sample."},
            {"id": "output", "status": "done", "detail": f"Stego WAV ready ({out_filename})."},
        ]

        return jsonify({
            "ok": True,
            "verdict": "authentic",
            "reason": "Audio successfully protected with digital signature and integrity hash.",
            "download_url": f"/download/{out_filename}",
            "steps": steps,
        })
    except Exception as exc:
        return error(f"Protection failed: {exc}")


@bp.post("/verify")
def verify():
    """Steps 7-10: steganographic audio extraction and verification."""
    path, err = save_upload(request.files.get("stego"), ALLOWED)
    if err:
        return error(err)

    media_id = request.form.get("media_id", "").strip()
    if not media_id:
        return error("Media ID is required.")

    mode = request.form.get("location_mode", "derived")
    manual_slot = request.form.get("start_offset", type=int)
    passphrase = request.form.get("passphrase", "").strip() or None

    try:
        public_pem = load_uploaded_public_key(request.files.get("public_key"))
    except ValueError as exc:
        return error(str(exc))

    if public_pem is None and request.form.get("public_pem", "").strip():
        public_pem = request.form.get("public_pem").strip().encode("utf-8")
    if public_pem is None:
        _, public_pem = get_server_keypair(current_app.instance_path)

    result = verify_audio(
        audio_path=path,
        media_id=media_id,
        passphrase=passphrase,
        public_pem=public_pem,
        location_mode=mode,
        start_slot=manual_slot if mode == "manual" else None,
    )

    if result.get("ok") and result.get("payload") and result["payload"].get("message"):
        result["reason"] = (
            f"Audio integrity verified and digital signature authenticated. "
            f"Extracted secret message: \"{result['payload']['message']}\""
        )

    return jsonify(result)
