# Seam - LSB verification workbench

A web application that hides a signed, encrypted message inside a PNG image or a WAV audio file using LSB replacement, then verifies the result: 
it proves who produced the file, proves the media has not been edited since, and recovers the hidden message.

Every security step is shown in the interface as it happens, so the chain from passphrase to final verdict can be read without opening the source.


## Requirements

| | |
|---|---|
| Python | 3.10 or newer (developed on 3.13) |
| OS | Windows, macOS or Linux |
| Browser | Any modern browser |

Dependencies, all installed from `requirements.txt`:

| Package | Version | Used for |
|---|---|---|
| Flask | 3.0.3 | Web server and routing |
| Pillow | 10.4.0 | PNG decoding and pixel access |
| numpy | 2.1.1 | Bit-plane masking for the canonical hash |
| pycryptodome | 3.20.0 | ECDSA P-256 signatures, AES-256-CTR |

The standard library covers the rest: `hashlib` for PBKDF2 and SHA-256, `hmac` for the subkeys 
and placement, `wave` for WAV parsing, `json` and `struct` for the payload and record formats.


## Setup

Cloning from github:
```bash
git clone https://github.com/izzulhbz/INF2005-Steganography-Program
cd INF2005-Steganography-Program
python -m venv venv
```

Activate the virtual environment - on Windows:

```bash
venv\Scripts\activate
```

on macOS or Linux:

```bash
source venv/bin/activate
```

Then install the dependencies:

```bash
pip install -r requirements.txt
```

## Run the application

```bash
python run.py
```

Expected output:

```text
 * Serving Flask app 'app'
 * Debug mode: on
 * Running on http://127.0.0.1:5000
 * Restarting with stat
 * Debugger is active!
```

Open <http://127.0.0.1:5000>. There are three pages: an overview, **Image**, and **Audio**. Each media page has a **Protect** tab and a **Verify** tab.


## Sample Files

sample_files contain the image and audio files used for demo, including tamper cases with values to input for verify.


## Repo structure

```text
INF2005-Steganography-Program
│
├── app/                          # Application package
│   ├── __init__.py               # App factory - config, folders, blueprint registration
│   │
│   ├── core/                     # Security logic. No Flask imports, so it stays testable
│   │   ├── __init__.py           # Marks the package
│   │   ├── cryptography.py       # ECDSA P-256 sign/verify, AES-256-CTR encrypt/decrypt
│   │   ├── hashing.py            # Canonical hash - zero the embedding planes, then SHA-256
│   │   ├── placement.py          # PBKDF2 seed, the three subkeys, both placement routes
│   │   ├── payload.py            # The eight payload fields, canonical JSON, validation
│   │   ├── record.py             # Keys, the 10-byte header, seal/open, verdict exceptions
│   │   ├── lsb_image.py          # PNG bootstrap, embed/extract along the sorted pixel route
│   │   ├── lsb_audio.py          # WAV bootstrap, embed/extract along the permuted slot route
│   │   └── verify_bridge.py      # The four-step verify ladder and the six verdicts
│   │
│   ├── routes/                   # Controller layer - validates uploads, calls core
│   │   ├── __init__.py           # save_upload, error helper, step id lists
│   │   ├── main_routes.py        # Overview page, file download, demo public key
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
│       ├── image_mod.html        # Image Protect/Verify forms plus steps 1-6 and 7-10
│       └── audio_mod.html        # Same for audio
│
├── keys/                         # Public & private keys folder
│   ├── private_keys/
│   └── public_keys/
│
├── sample_files/                 # Image & audio files used for demo
│   ├── audio/
│   └── image/
|
├── tests/                        # Generated test scripts
│
├── .gitignore                    # Blocks venv, caches, key material, instance/
├── README.md                     # This file
├── requirements.txt              # Flask, Pillow, numpy, pycryptodome
└── run.py                        # Entry point. python run.py
```

------

# Extra Materials

## Walkthrough: Protect

On **Image → Protect**, supply:

| Field | Notes |
|---|---|
| Original image | 8-bit RGB or RGBA PNG. JPEG is rejected, since re-encoding destroys the LSBs |
| Media ID | Any text. Must be unique per file, and the verifier needs the same value |
| Secret message | The text to hide |
| Metadata | Free text stored alongside the message. Pre-filled with the team name |
| Passphrase | Needed again at verification |
| Signing key | Optional ECDSA P-256 private key PEM. Omit it to use the demo key |
| LSB depth | 1 to 8. Higher hides more but distorts more |
| Start location | **Derived** from the passphrase, or **Manual** with a typed pixel index |

Press **Protect**. Expected result - six steps tick green:

```text
1  Select    cover.png
2  Hash      SHA-256: 3f9ac41b2e8d5a07...
3  Payload   Built payload (284 bytes).
4  Sign      Signed with ECDSA P-256 built-in demo key [e3:1f:88:be:10:31:ba:3a].
             Verify with the matching public key.
5  Embed     Embedded from pixel (412, 7) [index 2812, derived from passphrase
             and media ID] at 2 LSB/channel; 119910 bytes of capacity.
6  Output    Stego PNG ready (stego-1759276800-a1b2c3d4-cover.png).
```

A download link appears, along with a side-by-side comparison of the original and
the stego file. The two should be indistinguishable by eye.

**Audio → Protect** works identically with a 16-bit PCM WAV, mono or stereo. The
embed step reports a slot and sample rather than a pixel:

```text
5  Embed     Embedded from slot 48213 (sample 24138, frame 12069, channel 0,
             plane 1), depth 2 LSB; 10984 bytes of capacity.
```

### Capacity

| Carrier | Usable bits |
|---|---|
| PNG | `(pixels − 86) × 3 channels × depth` |
| WAV | `(samples − 32) × depth` |

The reserved units at the front hold the bootstrap. If the message does not fit,
the step fails with the exact byte figures rather than truncating.

## Walkthrough: Verify

On **Image → Verify**, supply the stego file, the **same Media ID and
passphrase** used to protect it, and the sender's public key. Omit the key to use
the demo one.

Expected result for an untouched file:

```text
7   Locate      Located at pixel (412, 7) [index 2812], depth 2 LSB,
                recovered 358 raw record bytes.
8   Signature   ECDSA P-256 digital signature verified with key
                [e3:1f:88:be:10:31:ba:3a].
9   Rehash      Carrier canonical hash matched SHA-256: 3f9ac41b2e8d5a07...
10  Verdict     Authentic: Signature and image integrity verified.
```

The banner reads **Authentic** and the recovered message is displayed.

---

## The six verdicts

Every outcome maps to exactly one verdict. To demonstrate each:

| Verdict | How to produce it | What it means |
|---|---|---|
| **Authentic** | Verify an untouched stego file with the right passphrase, media ID and public key | Signature valid, carrier unedited |
| **Tampered** | Open the stego PNG in an editor, change the brightness, save, then verify | Signature valid, but the carrier hash no longer matches - the media was edited after signing |
| **Signature invalid** | Verify with a *different* public key | The record is intact but was not signed by that key |
| **Wrong start location** | Verify with a wrong passphrase or wrong media ID | The derived location holds no record. A cropped image gives this too |
| **Payload missing** | Verify an ordinary PNG that was never protected | No bootstrap marker, so nothing was ever embedded |
| **Cannot verify** | Upload a `.txt`, a corrupt PNG, an image under 87 pixels, or a malformed public key | The file could not be read far enough to judge it |

The verdict is decided in `app/core/verify_bridge.py`, and all six are covered by
`tests/test_verify_bridge.py`.

---

## Generating your own keys

The app ships with a demo keypair, but an operator can upload their own. ECDSA
P-256, PEM encoded:

```bash
openssl ecparam -name prime256v1 -genkey -noout -out private_key.pem
```

```bash
openssl ec -in private_key.pem -pubout -out public_key.pem
```

Upload `private_key.pem` on **Protect**, and hand `public_key.pem` to whoever
verifies. The private key is read from the request in memory and never written to
disk.

---

## How it works

**Key derivation.** The passphrase is stretched by PBKDF2-HMAC-SHA256, 200,000
iterations, salted with the media ID, into a 32-byte seed. Three subkeys come off
it by HMAC with different labels:

| Key | Label | Purpose |
|---|---|---|
| `k_loc` | `"location"` | Where the record goes |
| `k_enc` | `"encryption"` | AES-256-CTR key for the payload |
| `k_mag` | `"magic"` | First 4 bytes become the marker confirming the read landed in the right place |

Separate labels mean recovering one key reveals nothing about the others.

**The canonical hash.** Hashing the cover and then embedding that hash into the
same cover would break the hash immediately. Instead the carrier is hashed with
bit planes `0..depth-1` zeroed - exactly the planes embedding writes to. The
cover and the stego file then hash identically, while brightness, crop, splice or
re-encode all break it.

**What gets embedded.**

```text
Bootstrap  |  Header  |  Payload  |  Signature
```

The bootstrap sits in the reserved units at the front and carries only the LSB
depth, so a verifier is never asked for it. The record that follows is a 10-byte
header (magic, body length, signature length), the AES-encrypted payload, and a
64-byte ECDSA signature over `header || encrypted payload`.

The payload is canonical JSON with eight fields: `hash`, `lsbDepth`, `mediaId`,
`mediaType`, `message`, `metadata`, `nonce`, `timestamp`.

**Placement.** Nothing in the file records where the record starts. The verifier
re-derives it:

```text
start = HMAC(k_loc, capacity || depth) mod usable
```

From there the two carriers scatter differently:

- **Image** - every eligible pixel is HMACed with `k_loc`, and the pixels are ordered by digest. Cost scales with the size of the cover.
- **Audio** - the counter `start, start+1, …` is pushed through a 4-round Feistel permutation keyed by `k_loc`. Feistel is bijective, so two bits can never land in the same slot. Cost scales with the length of the message, which matters here: a 30-second stereo clip has over 10 million slots, where sorting takes about 48 seconds against 68 ms for this.

Both routes are prefix-stable - index *i* always maps to the same slot - which is
what lets the verifier read the 10-byte record header first to learn the record
length, then read the whole record from the same start.

**Check order.** Locate, then authenticate, then decrypt. Nothing is decrypted
before the signature has passed, because AES-256-CTR carries no authentication
tag of its own.

---

## The JSON contract

Every route returns the same shape, which the page renders into the step list:

```json
{
  "ok": true,
  "verdict": "authentic",
  "reason": "one sentence, shown in the banner",
  "download_url": "/download/stego-cover.png",
  "steps": [
    {"id": "hash", "status": "done", "detail": "SHA-256: 3f9ac41b..."},
    {"id": "embed", "status": "done", "detail": "Embedded from pixel (412, 7)..."}
  ]
}
```

`verdict` is one of `authentic`, `tampered`, `signature-invalid`,
`payload-missing`, `wrong-start-location`, `cannot-verify`. `status` is `done`,
`failed` or `todo`. Step ids are listed in `app/routes/__init__.py` and match the
`data-step` attributes in the templates.

---

## Known limitations

These are deliberate design decisions, stated rather than hidden:

1. **No IV on the encryption.** AES-256-CTR runs with a zero counter block, so
   the keystream depends only on `k_enc`. Two records encrypted under the same
   passphrase *and* the same media ID can be XORed to reveal the XOR of their
   plaintexts. The mitigation is discipline: one media ID per media object.

2. **The hash does not cover the lowest bit planes.** An attacker who edits only
   planes `0..depth-1` leaves the canonical hash intact - but destroys the
   payload and signature in doing so, and verification still fails, under a
   different verdict.

3. **The media ID is low-entropy.** It is the PBKDF2 salt, which is why it never
   has to be stored in the file, but an attacker who knows it can mount an
   offline dictionary attack against the passphrase. The 200,000 iterations are
   what make that expensive.

4. **JPEG and MP3 are rejected.** Lossy re-encoding destroys the LSBs, so only
   PNG and uncompressed WAV are accepted.
