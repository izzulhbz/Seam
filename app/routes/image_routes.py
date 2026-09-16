"""Image encoding workflow; final verification remains a team placeholder."""

import tempfile
from pathlib import Path

from flask import Blueprint, current_app, jsonify, render_template, request, url_for
from werkzeug.exceptions import RequestEntityTooLarge

from app.core.lsb_image import embed
from app.routes import VERIFY_STEPS, error, save_upload, todo

bp = Blueprint("image", __name__, url_prefix="/image")

ALLOWED = {".png"}


@bp.route("/")
def page():
    return render_template("image_mod.html", active="image")


@bp.post("/protect")
def protect():
    """Encode a typed UTF-8 test message and return a separate PNG download."""
    upload_path = None
    output_path = None
    stage = "select"
    try:
        upload = request.files.get("cover")
        if upload is None or not upload.filename:
            raise ValueError("Choose a PNG image.")
        if Path(upload.filename).suffix.lower() not in ALLOWED:
            raise ValueError("Choose a .png file containing an 8-bit RGB or RGBA image.")

        stage = "payload"
        if "message" not in request.form:
            raise ValueError("The message field is missing; an empty message is allowed.")
        data = request.form["message"].encode("utf-8")
        try:
            lsb_count = int(request.form.get("lsb_count", ""))
            x = int(request.form.get("x", ""))
            y = int(request.form.get("y", ""))
        except ValueError:
            raise ValueError("LSB count and starting coordinates must be integers.") from None
        passphrase = request.form.get("passphrase", "")
        if not passphrase:
            raise ValueError("Enter a placement passphrase.")

        stage = "select"
        # Unique names avoid the shared upload helper's timestamp collisions.
        with tempfile.NamedTemporaryFile(
            mode="w+b", prefix="image-", suffix=".png",
            dir=current_app.config["UPLOAD_DIR"], delete=False,
        ) as source:
            upload_path = Path(source.name)
            upload.save(source)

        stage = "embed"
        destination = Path(current_app.config["OUTPUT_DIR"]) / f"stego-{upload_path.name}"
        output_path = embed(upload_path, data, destination, lsb_count=lsb_count,
                            x=x, y=y, passphrase=passphrase)
        return jsonify({
            "ok": True,
            "verdict": "encoded",
            "reason": "Your message was encoded into a separate PNG. The original image is preserved.",
            "download_url": url_for("main.download", filename=output_path.name),
            "steps": [
                {"id": "select", "status": "done", "detail": "RGB/RGBA PNG validated."},
                {"id": "payload", "status": "done", "detail": f"{len(data)} bytes of UTF-8 text."},
                {"id": "embed", "status": "done",
                 "detail": f"Started at ({x}, {y}); {lsb_count} LSB(s) per RGB channel. Alpha preserved."},
                {"id": "output", "status": "done", "detail": "Separate PNG ready to download."},
            ],
        }), 200, {"Cache-Control": "no-store"}
    except RequestEntityTooLarge:
        reason, status = "The upload exceeds the server's request-size limit. Choose a smaller PNG.", 413
    except ValueError as exc:
        reason, status = str(exc), 400
    except OSError:
        reason, status = "The image could not be saved. Please try again.", 500
    finally:
        if upload_path is not None and output_path is None:
            upload_path.unlink(missing_ok=True)

    return jsonify({
        "ok": False,
        "verdict": "encoding-failed",
        "reason": reason,
        "steps": [{"id": stage, "status": "failed", "detail": reason}],
    }), status, {"Cache-Control": "no-store"}


@bp.post("/verify")
def verify():
    """Steps 7-10."""
    path, err = save_upload(request.files.get("stego"), ALLOWED)
    if err:
        return error(err)

    media_id = request.form.get("media_id", "").strip()
    mode = request.form.get("location_mode", "derived")
    offset = request.form.get("start_offset", type=int) or 0

    # TODO  7. recover the start location and extract the payload + signature,
    #           and say how the location was recovered in the step detail
    # TODO  8. check the signature with the public key
    # TODO  9. recompute the hash and compare it with the payload's
    # TODO 10. return a verdict and a one-sentence explanation
    return todo("Image verification", VERIFY_STEPS)
