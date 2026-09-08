# Seam - LSB verification workbench

Skeleton for the steganography + hashing + digital signature project.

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
│   ├── __init__.py               # App factory — config, folders, blueprint registration
│   │
│   ├── core/                     # Security logic. No Flask imports, so it stays testable
│   │   ├── __init__.py           # Marks the package
│   │   ├── lsb_image.py          # STUB — capacity_bits, embed, extract for PNG
│   │   ├── lsb_audio.py          # STUB — capacity_bits, embed, extract for WAV
│   │   ├── hashing.py            # PLACEHOLDER — SHA-256 integrity hashing (FR9)
│   │   └── cryptography.py       # PLACEHOLDER — sign and verify (FR4)
│   │
│   ├── routes/                   # Controller layer — validates uploads, calls core
│   │   ├── __init__.py           # save_upload, todo/error helpers, step id lists
│   │   ├── main_routes.py        # Overview page and the file download endpoint
│   │   ├── image_routes.py       # /image page, /image/protect, /image/verify
│   │   └── audio_routes.py       # /audio page, /audio/protect, /audio/verify
│   │
│   ├── static/
│   │   ├── css/style.css         # Whole stylesheet — tokens, layout, step and verdict states
│   │   └── js/main.js            # Tabs, drag-and-drop, form submit, step and verdict rendering
│   │
│   └── templates/
│       ├── base.html             # Shell — sidebar nav, fonts, script and style tags
│       ├── index.html            # Overview page with the two entry cards
│       ├── image_mod.html        # Image Protect/Verify forms plus steps 1-6 and 7-10
│       └── audio_mod.html        # Same for audio
│
├── instance/                     # Machine-local, git-ignored
│   ├── config.py                 # SECRET_KEY and any local path overrides
│   └── private_keys/.gitkeep     # Where generated keypairs land
│
├── .gitignore                    # Blocks venv, caches, key material, instance/
├── README.md                     # Setup, what's stubbed, the JSON step contract
├── requirements.txt              # Flask, Pillow, numpy, pycryptodome
└── run.py                        # Entry point — python run.py
```

## What's here

The UI, routing and file handling work. The backend does not - every route
returns "not implemented yet", which the page displays as a verdict banner. So
you can click through the whole flow today and fill in the logic underneath.

```
app/core/lsb_image.py    stubs: capacity_bits, embed, extract   (FR1, FR5, FR8)
app/core/lsb_audio.py    stubs: capacity_bits, embed, extract   (FR2, FR6, FR8)
app/core/hashing.py      empty - SHA-256 integrity              (FR9)
app/core/cryptography.py empty - sign / verify                  (FR4)
app/routes/              upload validation + TODO handlers
app/templates/           Overview, Image, Audio pages
```

Payload generation (FR3) and start-location derivation (FR7) don't have files
yet - add them under `app/core/` once you've decided on the design.

## The flow the UI expects

Each media page shows the ten workflow steps beside the form: 1-6 on the Protect
tab, 7-10 on Verify. Step 1 ticks off as soon as a file is chosen; the rest are
filled in from whatever the route returns:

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

Step ids are listed in `app/routes/__init__.py` (`PROTECT_STEPS`, `VERIFY_STEPS`)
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