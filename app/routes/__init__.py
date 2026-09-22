"""Flask blueprints. No crypto or bit-twiddling here - call into app.core.

Response contract, shared by all four handlers:

    {
      "ok":           bool,
      "verdict":      one of authentic | tampered | signature-invalid |
                      payload-missing | wrong-start-location | cannot-verify,
      "reason":       one sentence explaining the verdict (step 10),
      "download_url": only on a successful protect (step 6),
      "steps":        [{"id": ..., "status": "done|failed|todo", "detail": ...}]
    }

Each step id matches a data-step attribute in the flow list on the page, so
whatever you put in `detail` is what the marker reads next to that step. Use it
for the real values: the hash, the derived offset and how it was derived, the
signature check outcome.
"""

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
    """Validate and store an upload. Returns (path, error_message)."""
    if file_storage is None or file_storage.filename == "":
        return None, "Choose a file first."

    name = secure_filename(file_storage.filename)
    ext = os.path.splitext(name)[1].lower()
    if ext not in allowed_ext:
        return None, f"{ext or 'That file'} is not supported. Use {', '.join(allowed_ext)}."

    # Random suffix as well as the timestamp: two uploads of the same filename
    # within one second would otherwise overwrite each other.
    path = os.path.join(
        current_app.config["UPLOAD_DIR"], f"{int(time.time())}-{secrets.token_hex(4)}-{name}"
    )
    file_storage.save(path)
    return path, None


def todo(feature, steps):
    """Placeholder response while the core is stubbed. Delete once it's real."""
    return jsonify({
        "ok": False,
        "verdict": "cannot-verify",
        "reason": f"{feature} is not implemented yet.",
        "steps": [{"id": s, "status": "todo", "detail": "Waiting on app.core."}
                  for s in steps if s != "select"],
    }), 501


def error(message):
    return jsonify({"ok": False, "verdict": "cannot-verify", "reason": message})
