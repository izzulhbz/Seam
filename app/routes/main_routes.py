from flask import Blueprint, current_app, render_template, send_from_directory

bp = Blueprint("main", __name__)


@bp.route("/")
def index():
    return render_template("index.html", active="overview")


@bp.route("/download/<path:filename>")
def download(filename):
    return send_from_directory(current_app.config["OUTPUT_DIR"], filename, as_attachment=True)
