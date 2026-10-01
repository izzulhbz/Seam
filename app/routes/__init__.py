# Flask blueprints. Call into app.core.
# Every handler returns the same shape:
#     {
#       "ok":           bool,
#       "verdict":      one of authentic | tampered | signature-invalid |
#                       payload-missing | wrong-start-location | cannot-verify,
#       "reason":       one sentence explaining the verdict,
#       "download_url": only on a successful protect,
#       "steps":        [{"id": ..., "status": "done|failed|todo", "detail": ...}]
#     }

import os
import secrets
import time

from flask import current_app, jsonify
from werkzeug.utils import secure_filename

#: Steps 1-6 on the Protect tab.
PROTECT_STEPS = ["select", "hash", "payload", "sign", "embed", "output"]

#: Steps 7-10 on the Verify tab.
VERIFY_STEPS = ["locate", "signature", "rehash", "verdict"]


def save_upload(file_storage, allowed_ext):
    # Validate an upload's extension and save it.
    if file_storage is None or file_storage.filename == "":
        return None, "Choose a file first."

    name = secure_filename(file_storage.filename)
    ext = os.path.splitext(name)[1].lower()
    if ext not in allowed_ext:
        return None, f"{ext or 'That file'} is not supported. Use {', '.join(allowed_ext)}."

    # Random suffix as well as the timestamp: two uploads of the same filename within one second would overwrite each other.
    path = os.path.join(
        current_app.config["UPLOAD_DIR"], f"{int(time.time())}-{secrets.token_hex(4)}-{name}"
    )
    file_storage.save(path)
    return path, None


def todo(feature, steps):
    # Placeholder 501 response for a feature that is not wired up yet.
    return jsonify({
        "ok": False,
        "verdict": "cannot-verify",
        "reason": f"{feature} is not implemented yet.",
        "steps": [{"id": s, "status": "todo", "detail": "Waiting on app.core."}
                  for s in steps if s != "select"],
    }), 501


def error(message):
    # A cannot-verify response carrying one explanatory sentence.
    return jsonify({"ok": False, "verdict": "cannot-verify", "reason": message})