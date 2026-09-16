"""Image form, upload, encoding, and download integration tests."""

import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from flask import Flask
from PIL import Image

from app.core.lsb_image import extract_for_testing
from app.routes.audio_routes import bp as audio_bp
from app.routes.image_routes import bp as image_bp
from app.routes.main_routes import bp as main_bp


class ImageRoutesTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.uploads = self.root / "uploads"
        self.outputs = self.root / "outputs"
        self.uploads.mkdir()
        self.outputs.mkdir()
        self.app = Flask("app")
        self.app.config.update(TESTING=True, UPLOAD_DIR=str(self.uploads),
                               OUTPUT_DIR=str(self.outputs), MAX_CONTENT_LENGTH=32 * 1024 * 1024)
        for blueprint in (main_bp, image_bp, audio_bp):
            self.app.register_blueprint(blueprint)
        self.client = self.app.test_client()
        stream = io.BytesIO()
        with Image.new("RGBA", (20, 20)) as image:
            image.putdata([(index % 256, 123, 45, index % 256) for index in range(400)])
            image.save(stream, format="PNG")
        self.png = stream.getvalue()

    def post(self, **overrides):
        fields = {"cover": (io.BytesIO(self.png), "cover.png"), "message": "Hello, 世界 🙂",
                  "lsb_count": "1", "x": "19", "y": "19", "passphrase": " test-secret-🙂 "}
        fields.update(overrides)
        fields = {key: value for key, value in fields.items() if value is not None}
        return self.client.post("/image/protect", data=fields, content_type="multipart/form-data")

    def test_image_page_has_post_form_password_and_all_lsb_options(self):
        response = self.client.get("/image/")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('action="/image/protect" method="post"', html)
        self.assertIn('enctype="multipart/form-data"', html)
        self.assertIn('type="password" id="p-passphrase" name="passphrase"', html)
        for name in ("cover", "message", "lsb_count", "x", "y"):
            self.assertIn(f'name="{name}"', html)
        for count in range(1, 9):
            self.assertIn(f'<option value="{count}">', html)
        self.assertIn("Verification is awaiting integration", html)
        self.assertNotIn('data-step="sign"', html)
        self.assertNotIn("Visually identical", html)

    def test_upload_download_and_recovery_for_all_lsb_settings(self):
        message = "  Hello, 世界 🙂\nsecond line  "
        for lsb_count in range(1, 9):
            with self.subTest(lsb_count=lsb_count):
                response = self.post(message=message, lsb_count=str(lsb_count))
                self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
                result = response.get_json()
                self.assertTrue(result["ok"])
                self.assertEqual(result["verdict"], "encoded")
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                self.assertEqual([step["id"] for step in result["steps"]],
                                 ["select", "payload", "embed", "output"])
                self.assertTrue(all(step["status"] == "done" for step in result["steps"]))
                self.assertNotIn("?", result["download_url"])
                self.assertNotIn("test-secret", response.get_data(as_text=True))
                download = self.client.get(result["download_url"])
                self.assertEqual(download.status_code, 200)
                self.assertEqual(download.mimetype, "image/png")
                self.assertIn("attachment", download.headers["Content-Disposition"])
                contents = download.data
                download.close()
                self.assertEqual(contents[:8], b"\x89PNG\r\n\x1a\n")
                output = self.outputs / Path(result["download_url"]).name
                self.assertEqual(contents, output.read_bytes())
                self.assertEqual(extract_for_testing(output, " test-secret-🙂 "), message.encode("utf-8"))
        originals = list(self.uploads.iterdir())
        self.assertEqual(len(originals), 8)
        self.assertTrue(all(path.read_bytes() == self.png for path in originals))
        self.assertEqual(len(list(self.outputs.iterdir())), 8)

    def test_empty_message_is_supported(self):
        response = self.post(message="")
        self.assertEqual(response.status_code, 200)
        output = self.outputs / Path(response.get_json()["download_url"]).name
        self.assertEqual(extract_for_testing(output, " test-secret-🙂 "), b"")

    def test_repeated_and_traversal_filenames_cannot_overwrite_uploads(self):
        urls = []
        for filename in ("../../cover.png", "../../cover.png", "C:\\files\\cover.PNG"):
            response = self.post(cover=(io.BytesIO(self.png), filename))
            self.assertEqual(response.status_code, 200)
            urls.append(response.get_json()["download_url"])
        self.assertEqual(len(set(urls)), 3)
        self.assertEqual(len(list(self.uploads.iterdir())), 3)
        self.assertFalse((self.root / "cover.png").exists())
        self.assertTrue(all(path.read_bytes() == self.png for path in self.uploads.iterdir()))

    def test_missing_file_bad_extension_and_corrupt_png_return_json_errors(self):
        for upload in (None, (io.BytesIO(self.png), ""), (io.BytesIO(self.png), "cover.jpg"),
                       (io.BytesIO(b"not a PNG"), "cover.png")):
            with self.subTest(upload=upload):
                response = self.post(cover=upload)
                self.assertEqual(response.status_code, 400)
                self.assertFalse(response.get_json()["ok"])
                self.assertEqual(response.get_json()["verdict"], "encoding-failed")
                self.assertNotIn("download_url", response.get_json())
                self.assertEqual(list(self.uploads.iterdir()), [])
                self.assertEqual(list(self.outputs.iterdir()), [])

    def test_invalid_settings_and_oversized_payload_leave_no_files(self):
        for overrides in ({"x": "0", "y": "0"}, {"x": "20"}, {"y": "-1"},
                          {"x": "1.5"}, {"lsb_count": "9"}, {"lsb_count": ""},
                          {"lsb_count": "true"}, {"message": "x" * 118},
                          {"message": None}, {"passphrase": ""}, {"passphrase": None}):
            with self.subTest(overrides=overrides):
                response = self.post(**overrides)
                self.assertEqual(response.status_code, 400)
                self.assertFalse(response.get_json()["ok"])
                self.assertNotIn("test-secret", response.get_data(as_text=True))
                self.assertEqual(list(self.uploads.iterdir()), [])
                self.assertEqual(list(self.outputs.iterdir()), [])

    def test_pixel_limit_returns_json_error_and_cleans_upload(self):
        stream = io.BytesIO()
        with Image.new("RGB", (1001, 1000)) as image:
            image.save(stream, format="PNG")
        stream.seek(0)
        response = self.post(cover=(stream, "large.png"))
        self.assertEqual(response.status_code, 400)
        self.assertIn("at most 1000000", response.get_json()["reason"])
        self.assertEqual(list(self.uploads.iterdir()), [])
        self.assertEqual(list(self.outputs.iterdir()), [])

    def test_request_size_limit_returns_json_413(self):
        self.app.config["MAX_CONTENT_LENGTH"] = 64
        response = self.post()
        self.assertEqual(response.status_code, 413)
        self.assertFalse(response.get_json()["ok"])
        self.assertIn("request-size limit", response.get_json()["reason"])
        self.assertEqual(list(self.uploads.iterdir()), [])

    def test_storage_failure_is_reported_without_paths_or_passphrase(self):
        with patch("app.routes.image_routes.embed", side_effect=OSError("private-path-details")):
            response = self.post()
        self.assertEqual(response.status_code, 500)
        self.assertFalse(response.get_json()["ok"])
        self.assertNotIn("private-path-details", response.get_data(as_text=True))
        self.assertNotIn("test-secret", response.get_data(as_text=True))
        self.assertEqual(list(self.uploads.iterdir()), [])
        self.assertEqual(list(self.outputs.iterdir()), [])

    def test_missing_storage_directory_is_a_json_error(self):
        self.app.config["UPLOAD_DIR"] = str(self.root / "missing")
        response = self.post()
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.get_json()["verdict"], "encoding-failed")

    def test_get_requests_do_not_encode(self):
        response = self.client.get("/image/protect")
        self.assertEqual(response.status_code, 405)
        self.assertEqual(list(self.uploads.iterdir()), [])
        self.assertEqual(list(self.outputs.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
