"""Static UI contract tests for original-versus-stego previews."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MAIN_JS = (ROOT / "app/static/js/main.js").read_text(encoding="utf-8")
STYLE_CSS = (ROOT / "app/static/css/style.css").read_text(encoding="utf-8")


def test_image_protect_renders_original_and_stego_previews():
    assert 'endsWith("/image/protect")' in MAIN_JS
    assert 'class="playback playback--images"' in MAIN_JS
    assert 'input[name="cover"]' in MAIN_JS
    assert '<img src="${escapeHtml(originalUrl)}"' in MAIN_JS
    assert '<img src="${escapeHtml(data.download_url)}"' in MAIN_JS
    assert "Original cover image:" in MAIN_JS
    assert "Protected stego image generated from" in MAIN_JS


def test_audio_protect_comparison_is_preserved():
    assert 'endsWith("/audio/protect")' in MAIN_JS
    assert '<audio controls src="${escapeHtml(originalUrl)}"' in MAIN_JS
    assert '<audio controls src="${escapeHtml(data.download_url)}"' in MAIN_JS


def test_replaced_previews_release_their_object_urls():
    assert "URL.createObjectURL(file)" in MAIN_JS
    assert "URL.revokeObjectURL(url)" in MAIN_JS
    assert "releasePreviewUrl(form);" in MAIN_JS


def test_image_comparison_is_bounded_and_responsive():
    assert ".playback__frame img" in STYLE_CSS
    assert "max-height: 480px" in STYLE_CSS
    assert "object-fit: contain" in STYLE_CSS
    assert "@media (max-width: 600px)" in STYLE_CSS
    assert ".playback--images { flex-direction: column; }" in STYLE_CSS
