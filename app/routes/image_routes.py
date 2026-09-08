"""Image workflow. Both handlers are placeholders - wire them to app.core."""

from flask import Blueprint, render_template, request

from app.routes import PROTECT_STEPS, VERIFY_STEPS, error, save_upload, todo

bp = Blueprint("image", __name__, url_prefix="/image")

ALLOWED = {".png"}


@bp.route("/")
def page():
    return render_template("image_mod.html", active="image")


@bp.post("/protect")
def protect():
    """Steps 1-6."""
    path, err = save_upload(request.files.get("cover"), ALLOWED)
    if err:
        return error(err)

    media_id = request.form.get("media_id", "").strip()
    metadata = request.form.get("metadata", "").strip()
    mode = request.form.get("location_mode", "derived")        # derived | manual
    offset = request.form.get("start_offset", type=int) or 0

    # TODO  2. hash the cover            -> step "hash"
    # TODO  3. build the payload         -> step "payload"
    # TODO  4. sign it                   -> step "sign"
    # TODO  5. resolve the start location and embed from it -> step "embed"
    # TODO  6. save the stego PNG and return its download_url -> step "output"
    return todo("Image protection", PROTECT_STEPS)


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
