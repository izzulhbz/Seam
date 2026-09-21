from flask import Blueprint, Response, current_app, render_template, send_from_directory

from app.core.verify_bridge import get_server_keypair

bp = Blueprint("main", __name__)


@bp.route("/")
def index():
    return render_template("index.html", active="overview")


@bp.route("/download/<path:filename>")
def download(filename):
    return send_from_directory(current_app.config["OUTPUT_DIR"], filename, as_attachment=True)


@bp.route("/keys/demo-public.pem")
def demo_public_key():
    """The demo keypair's PUBLIC half, so a file signed with it can be checked.

    Only ever the public half. The private key stays in the instance directory
    and is never served.
    """
    _, public_pem = get_server_keypair(current_app.instance_path)
    return Response(
        public_pem,
        mimetype="application/x-pem-file",
        headers={"Content-Disposition": "attachment; filename=demo-public.pem"},
    )
