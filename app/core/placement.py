import hashlib
import hmac
import unicodedata


PLACEMENT_KDF_ITERATIONS = 200_000
PLACEMENT_KEY_BYTES = 32
PLACEMENT_DOMAIN = b"STGI-route-v1\x00"
PLACEMENT_SALT_DOMAIN = b"STGI-media-v1\x00"
# Subkey labels. record.py imports these so the two modules cannot drift apart.
LABEL_LOCATION = b"location"
LABEL_ENCRYPTION = b"encryption"
LABEL_MAGIC = b"magic"
# Operational limit, not a header field. One-million-pixel route benchmark:
MAX_ROUTE_PIXELS = 2_000_000


def media_salt(media_id):
    """PBKDF2 salt for a media ID.

    The salt is the media ID, not a random value, so it is never stored in the
    file: a verifier who does not know the media ID cannot derive anything. The
    cost is that a media ID is low-entropy and predictable, so an attacker who
    knows it can precompute a passphrase dictionary offline. The 200,000
    PBKDF2 iterations are what make that expensive.

    NFC normalisation means an ID that looks identical derives identically
    regardless of how the caller's keyboard or filesystem encoded it.
    """
    if not isinstance(media_id, str) or not media_id.strip():
        raise ValueError("Media ID must be a nonempty string.")
    try:
        normalised = unicodedata.normalize("NFC", media_id.strip()).encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("Media ID must contain valid UTF-8 text.") from None
    return PLACEMENT_SALT_DOMAIN + normalised


def derive_seed(passphrase, media_id):
    """Stretch passphrase into the 32-byte seed, salted with the media ID.

    This is the expensive step - 200,000 PBKDF2 iterations, roughly 70ms - and
    it is the only place it happens. The seed is never used as a key directly;
    everything else is an HMAC subkey derived from it.
    """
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
    """One labelled subkey. Different labels give unrelated keys."""
    return hmac.digest(seed, label, "sha256")


def derive_placement_key(passphrase, media_id):
    """The route key: k_loc, the location subkey of the seed.

    Same passphrase plus same media ID always gives the same key, which is what
    lets the verifier rebuild the route. Either one differing gives an
    unrelated key and therefore an unrelated route.

    This is k_loc, not the raw seed. Using the seed itself would mean the route
    key and the encryption key were the same value, so recovering one would
    hand over the other.

    Callers that also need k_enc or k_mag should call record.derive_keys()
    once and take .k_loc from it rather than calling this as well - each call
    pays the full PBKDF2 cost.
    """
    return subkey(derive_seed(passphrase, media_id), LABEL_LOCATION)


def generate_pixel_route(pixel_count, start_index, placement_key, reserved):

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