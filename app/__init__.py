import os
from flask import Flask


def create_app():
    # Build the Flask app: config, upload and output directories, blueprints.
    app = Flask(__name__, instance_relative_config=True)

    app.config.from_mapping(
        SECRET_KEY="dev-only-change-me",
        MAX_CONTENT_LENGTH=32 * 1024 * 1024,
        UPLOAD_DIR=os.path.join(app.instance_path, "uploads"),
        OUTPUT_DIR=os.path.join(app.instance_path, "outputs"),
    )
    app.config.from_pyfile("config.py", silent=True)

    os.makedirs(app.config["UPLOAD_DIR"], exist_ok=True)
    os.makedirs(app.config["OUTPUT_DIR"], exist_ok=True)

    from app.routes.main_routes import bp as main_bp
    from app.routes.image_routes import bp as image_bp
    from app.routes.audio_routes import bp as audio_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(image_bp)
    app.register_blueprint(audio_bp)

    return app