# Seam - LSB verification workbench

Steganography + hashing + digital signature project. Image encoding is implemented;
audio processing and final security verification remain team integration work.

## Run it

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

Open http://127.0.0.1:5000

## Repo Structure

```text
INF2005-Steganography-Program
│
├── app/                          # Application package
│   ├── __init__.py               # App factory - config, folders, blueprint registration
│   │
│   ├── core/                     # Security logic. No Flask imports, so it stays testable
│   │   ├── __init__.py           # Marks the package
│   │   ├── lsb_image.py          # PNG encoding + temporary extraction; final extract is a stub
│   │   ├── lsb_audio.py          # STUB - capacity_bits, embed, extract for WAV
│   │   ├── hashing.py            # PLACEHOLDER - SHA-256 integrity hashing (FR9)
│   │   └── cryptography.py       # PLACEHOLDER - sign and verify (FR4)
│   │
│   ├── routes/                   # Controller layer - validates uploads, calls core
│   │   ├── __init__.py           # save_upload, todo/error helpers, step id lists
│   │   ├── main_routes.py        # Overview page and the file download endpoint
│   │   ├── image_routes.py       # /image page, /image/protect, /image/verify
│   │   └── audio_routes.py       # /audio page, /audio/protect, /audio/verify
│   │
│   ├── static/
│   │   ├── css/style.css         # Whole stylesheet - tokens, layout, step and verdict states
│   │   └── js/main.js            # Tabs, drag-and-drop, form submit, step and verdict rendering
│   │
│   └── templates/
│       ├── base.html             # Shell - sidebar nav, fonts, script and style tags
│       ├── index.html            # Overview page with the two entry cards
│       ├── image_mod.html        # Image Encode form and verification placeholder
│       └── audio_mod.html        # Same for audio
│
├── instance/                     # Machine-local, git-ignored
│   ├── config.py                 # SECRET_KEY and any local path overrides
│   └── private_keys/.gitkeep     # Where generated keypairs land
│
├── .gitignore                    # Blocks venv, caches, key material, instance/
├── README.md                     # Setup, what's stubbed, the JSON step contract
├── requirements.txt              # Flask, Pillow, numpy, pycryptodome
└── run.py                        # Entry point - python run.py
```

## What's here

The Image page encodes typed UTF-8 messages and returns downloadable PNGs.
Audio and final image verification handlers remain placeholders.

```
app/core/lsb_image.py    encoding + extract_for_testing; final extract is a stub
app/core/lsb_audio.py    stubs: capacity_bits, embed, extract   (FR2, FR6, FR8)
app/core/hashing.py      empty - SHA-256 integrity              (FR9)
app/core/cryptography.py empty - sign / verify                  (FR4)
app/routes/              image encoding + other TODO handlers
app/templates/           Overview, Image, Audio pages
```

The image encoder takes opaque payload bytes. The current form supplies a typed
test message; signed payload construction belongs to the security module.

## Use image encoding

1. Open `/image/` and select an 8-bit RGB/RGBA PNG, at most 1,000,000 pixels.
   Palette, grayscale, 16-bit, animated, and RGB tRNS PNGs are rejected.
2. Enter a test message, select 1–8 LSBs, and choose zero-based `(x, y)` coordinates.
   The first 86 pixels in row-major order are reserved. `(86, 0)` is valid when
   the image is at least 87 pixels wide; a 10-pixel-wide image can start at `(6, 8)`.
3. Enter a nonempty placement passphrase and click **Encode image**.
4. Download the separate output PNG. Higher LSB counts can visibly change RGB values;
   alpha and unused channels are preserved. The original file is not overwritten.

Empty messages are allowed. Spaces and line breaks in submitted text are preserved.
The passphrase travels in the POST body, never in a generated URL, response, or PNG.
Placement does not encrypt the payload or prove authenticity. The Verify tab is a
placeholder for the team's final decoder/signature verification.

Uploads use unique names under `UPLOAD_DIR`; successful originals and encoded files
are retained in the configured instance directories. Failed uploads are cleaned up.
The default request limit is 32 MiB, including multipart fields. The core encoder
also refuses existing output paths and uses a temporary PNG plus a hard link to
publish completed output without replacement; the output filesystem must support
hard links.

Core API and temporary round-trip check:

```python
from app.core.lsb_image import embed, extract_for_testing

# passphrase is supplied by the caller, not hardcoded or logged.
output = embed("cover.png", "Hello, 世界 🙂".encode("utf-8"), "encoded.png",
               lsb_count=2, x=86, y=0, passphrase=passphrase)
assert extract_for_testing(output, passphrase) == "Hello, 世界 🙂".encode("utf-8")
```

Run the core and Flask integration tests in the activated environment:

```bash
python -m unittest discover -s tests
```

## Image format for decoder integration

Compatibility with the teammate's final decoder has not yet been verified. Both
sides must use this same contract; `extract_for_testing` is only a test helper.

The bootstrap is exactly 32 bytes, packed as `>4sBB16sII2s`:

| Field | Bytes | Value |
|---|---:|---|
| Marker | 4 | ASCII `STGI` |
| Version | 1 | `1` |
| Payload LSB count | 1 | `1`–`8` |
| Salt | 16 | Fresh random bytes per encoding |
| Starting pixel index | 4 | Unsigned big-endian; `y * width + x` |
| Payload byte length | 4 | Unsigned big-endian; zero is allowed |
| Reserved | 2 | Both zero; nonzero is rejected |

Embed bootstrap bytes MSB-first into the first 256 RGB channels at exactly one LSB
per channel, skipping alpha. Exclude all pixels `0..85` from payload placement;
pixel 85's G/B channels remain untouched by the header. Encoding needs at least
87 pixels so the selected starting pixel exists outside the reserved region.

Derive a 32-byte placement key with PBKDF2-HMAC-SHA256, 200,000 iterations, the header
salt, and the exact UTF-8 passphrase (no trimming or Unicode normalization). These
KDF parameters belong to version 1 and are not user-selectable.

Place the selected starting pixel first. Score every other eligible pixel with
`HMAC-SHA256(key, b"STGI-route-v1\x00" + index.to_bytes(4, "big"))`. Sort by the full
digest bytes ascending, with ascending pixel index breaking ties. The route includes
every eligible pixel exactly once and never depends on payload length or LSB count.
The one-million-pixel cap is an operational limit: locally the route required about
1.9 seconds and 186 MiB additional peak memory, excluding concurrent requests.

Within each routed pixel visit R, G, then B. Traverse payload bytes MSB-first and
replace the selected low bits, padding the final incomplete group with zeros on the
right. Stop at the payload end and preserve unused channels. Usable whole-byte
capacity is `((width * height - 86) * 3 * lsb_count) // 8`.

Before deriving a route or allocating payload storage, extraction must validate
marker/version, LSB count, reserved zeros, starting index, image size, and payload
length against capacity. Read exactly the stated byte length and discard final
padding. A wrong passphrase can still return readable text, especially when a short
payload fits entirely in the explicitly selected first pixel. Authenticity checks
belong to the security module.

## The flow the UI expects

The image Encode form uses `select`, `payload`, `embed`, and `output` step IDs,
with `encoded` / `encoding-failed` result labels. Errors return JSON with HTTP
400, 413, or 500 so the existing form renderer can show a useful message.

The remaining team workflows retain the ten-step Protect/Verify skeleton. Step 1
ticks off when a file is chosen; later steps come from the route's response:

```json
{
  "ok": true,
  "verdict": "authentic",
  "reason": "one sentence, shown in the banner (step 10)",
  "download_url": "/download/stego-cover.png",
  "steps": [
    {"id": "hash", "status": "done", "detail": "sha256 3f9a...c1"},
    {"id": "embed", "status": "done", "detail": "1,048 bits from channel 84,213"}
  ]
}
```

The remaining Protect/Verify step ids are listed in `app/routes/__init__.py` (`PROTECT_STEPS`, `VERIFY_STEPS`)
and match the `data-step` attributes in the templates. `status` is `done`,
`failed` or `todo`. Put real values in `detail` - the hash, the derived offset
and how it was derived, the signature outcome - since that is what the marker
reads next to each step, and it covers the "explain how the location was
recovered" part of step 7.

## Two things to settle before writing code

1. **What gets hashed.** You can't hash the whole file and then embed that hash
   into the same file - embedding changes the bytes, so the hash never matches
   again. One fix: hash the cover with its lowest bits masked to zero.
2. **RSA or ECDSA.** ECDSA P-256 signatures are ~64 bytes against RSA-2048's
   256. That matters when the cover is a short WAV clip.
