# Key derivation and the two placement routes: sorted pixels for images, a keyed permutation for audio.

import hashlib
import hmac
import unicodedata


PLACEMENT_KDF_ITERATIONS = 200_000
PLACEMENT_KEY_BYTES = 32
PLACEMENT_DOMAIN = b"STGI-route-v1\x00"
PLACEMENT_SALT_DOMAIN = b"STGI-media-v1\x00"
# Subkey labels. record.py imports these so the two modules doesnt drift apart.
LABEL_LOCATION = b"location"
LABEL_ENCRYPTION = b"encryption"
LABEL_MAGIC = b"magic"
MAX_ROUTE_PIXELS = 2_000_000


def media_salt(media_id):
    # Build the PBKDF2 salt from a media ID. NFC-normalised, so an ID that
    # looks identical derives identically whatever encoded it.
    if not isinstance(media_id, str) or not media_id.strip():
        raise ValueError("Media ID must be a nonempty string.")
    try:
        normalised = unicodedata.normalize("NFC", media_id.strip()).encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("Media ID must contain valid UTF-8 text.") from None
    return PLACEMENT_SALT_DOMAIN + normalised


def derive_seed(passphrase, media_id):
    # Stretch the passphrase into the 32-byte seed, salted with the media ID.
    # The expensive step, roughly 70ms, and the only place it happens.
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("Passphrase must be a nonempty string.")
    try:
        passphrase_bytes = passphrase.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("Passphrase must contain valid UTF-8 text.") from None

    return hashlib.pbkdf2_hmac(
        "sha256", passphrase_bytes, media_salt(media_id), PLACEMENT_KDF_ITERATIONS,
        dklen=PLACEMENT_KEY_BYTES,
    )


def subkey(seed, label):
    # Derive one labelled 32-byte subkey. Different labels give unrelated keys.
    return hmac.digest(seed, label, "sha256")


def derive_placement_key(passphrase, media_id):
    # Derive k_loc, the route key, from the passphrase and media ID.
    # Callers needing k_enc or k_mag as well should use record.derive_keys()
    # instead, because each call here pays the full PBKDF2 cost.
    return subkey(derive_seed(passphrase, media_id), LABEL_LOCATION)


def derive_start_slot(placement_key, capacity, depth, usable_slots):
    # Derive where the record starts: offset = HMAC(k_loc, capacity || depth) mod usable_slots
    # Mixing in capacity and depth lands the record somewhere different in every file, and
    # somewhere different again at a different depth.
    for name, value in (("Capacity", capacity), ("Usable slot count", usable_slots)):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{name} must be a positive integer.")
    if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 8:
        raise ValueError("Depth must be an integer from 1 through 8.")
    if not isinstance(placement_key, bytes) or len(placement_key) != PLACEMENT_KEY_BYTES:
        raise ValueError("Placement key must be exactly 32 bytes.")

    material = capacity.to_bytes(8, "big") + depth.to_bytes(1, "big")
    digest = hmac.digest(placement_key, PLACEMENT_DOMAIN + material, "sha256")
    return int.from_bytes(digest, "big") % usable_slots


FEISTEL_ROUNDS = 4


def _permute_slot(index, usable_slots, placement_key):
    # Map one index in [0, usable_slots) to another, bijectively.
    # A 4-round Feistel network keyed by k_loc. Feistel is bijective whatever the round function does,
    # so no two indices collide and no two payload bits land in the same slot.
    # The domain is rounded up to a power of two so the halves line up.
    # Anything landing outside the range is fed back through until it lands inside,
    # which preserves bijectivity because those values form their own closed cycles.
    half = max(1, ((usable_slots - 1).bit_length() + 1) >> 1)
    mask = (1 << half) - 1
    while True:
        left, right = index >> half, index & mask
        for rnd in range(FEISTEL_ROUNDS):
            digest = hmac.digest(
                placement_key, bytes([rnd]) + right.to_bytes(4, "big"), "sha256"
            )
            left, right = right, (left ^ (int.from_bytes(digest[:4], "big") & mask)) & mask
        index = (left << half) | right
        if index < usable_slots:
            return index


def generate_slot_route(usable_slots, start_slot, needed_bits, placement_key):
    # Build the audio route: walk start_slot, start_slot+1, ... through a keyed
    # permutation, so consecutive payload bits land far apart.
    # Prefix-stable. Index i always maps to the same slot, so the first m slots of an n-bit request are exactly the slots of an m-bit request.
    # Extraction relies on this to read the record header, learn the real length, then read the whole record from the same start.
    # Costs a few HMACs per bit needed and does not touch every slot in the carrier. 
    # generate_pixel_route() sorts the whole domain, which suits an image but not audio:
    # a 30-second stereo clip at depth 4 has over 10 million slots, where sorting takes about 48 seconds against 68 ms here.
    for name, value in (
        ("Usable slot count", usable_slots),
        ("Bits needed", needed_bits),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer.")
    if usable_slots == 0:
        raise ValueError("Usable slot count must be a positive integer.")
    if isinstance(start_slot, bool) or not isinstance(start_slot, int):
        raise ValueError("Starting slot must be an integer.")
    if not 0 <= start_slot < usable_slots:
        raise ValueError(f"Starting slot must be from 0 through {usable_slots - 1}.")
    if needed_bits > usable_slots:
        raise ValueError("Bits needed exceeds the usable slot count.")
    if not isinstance(placement_key, bytes) or len(placement_key) != PLACEMENT_KEY_BYTES:
        raise ValueError("Placement key must be exactly 32 bytes.")

    return [
        _permute_slot((start_slot + i) % usable_slots, usable_slots, placement_key)
        for i in range(needed_bits)
    ]


def generate_pixel_route(pixel_count, start_index, placement_key, reserved):
    # Build the image route: HMAC every eligible pixel, then order them by digest. start_index comes first, the rest follow in sorted order.
    if isinstance(pixel_count, bool) or not isinstance(pixel_count, int):
        raise ValueError("Pixel count must be an integer.")
    if isinstance(reserved, bool) or not isinstance(reserved, int) or reserved < 0:
        raise ValueError("Reserved count must be a non-negative integer.")
    if not reserved < pixel_count <= MAX_ROUTE_PIXELS:
        raise ValueError(f"Pixel count must be from {reserved + 1} through {MAX_ROUTE_PIXELS}.")
    if isinstance(start_index, bool) or not isinstance(start_index, int):
        raise ValueError("Starting pixel index must be an integer.")
    if not reserved <= start_index < pixel_count:
        raise ValueError(f"Starting pixel must be within the cover and at or above index {reserved}.")
    if not isinstance(placement_key, bytes) or len(placement_key) != PLACEMENT_KEY_BYTES:
        raise ValueError("Placement key must be exactly 32 bytes.")

    scored_pixels = [
        (hmac.digest(placement_key, PLACEMENT_DOMAIN + index.to_bytes(4, "big"), "sha256"), index)
        for index in range(reserved, pixel_count)
        if index != start_index
    ]
    # Tuple ordering compares the full digest first, then the index on ties.
    scored_pixels.sort()
    route = [start_index]
    route.extend(index for _, index in scored_pixels)
    return route