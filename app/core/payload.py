# The payload: the fields we hide, and the exact bytes we sign.

# Serialised as JSON with sorted keys and no spaces, so the same fields always
# produce the same bytes. Those bytes are what gets encrypted, signed and embedded.

# The hash field is the canonical hash of the carrier, not of this payload, so
# lifting a valid record from file A into file B leaves the signature intact but
# breaks the hash. lsbDepth is signed here as well as carried in the unauthenticated
# bootstrap, and cross-checking the two catches an edited bootstrap.

import json
import secrets
from datetime import datetime, timezone

# Every field a verifier is entitled to expect. A payload with a missing or an
# unexpected key is rejected rather than half-read.
REQUIRED_FIELDS = frozenset({
    "message", "mediaId", "mediaType", "timestamp",
    "hash", "nonce", "lsbDepth", "metadata",
})
MEDIA_TYPES = frozenset({"image", "audio"})
NONCE_BYTES = 16          # 32 hex characters
HASH_HEX_LEN = 64         # SHA-256


class PayloadError(ValueError):
    # The payload is not a well-formed payload.
    pass


def _utc_now():
    # Current UTC time to the second.
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def build(
    message,
    media_id,
    media_type,
    carrier_hash,
    lsb_depth,
    metadata=None,
    timestamp=None,
    nonce=None,
):
    # Assemble a payload dict, validating before returning.
    # The nonce makes two otherwise identical payloads produce different bytes.
    # Copy metadata rather than aliasing the caller's dict, but type-check
    # first: dict("string") raises ValueError and dict([1, 2]) raises
    # TypeError, neither of which a caller catching PayloadError expects.
    if metadata is None:
        metadata = {}
    elif not isinstance(metadata, dict):
        raise PayloadError("metadata must be an object.")

    payload = {
        "message": message,
        "mediaId": media_id,
        "mediaType": media_type,
        "timestamp": timestamp if timestamp is not None else _utc_now(),
        "hash": carrier_hash,
        "nonce": nonce if nonce is not None else secrets.token_hex(NONCE_BYTES),
        "lsbDepth": lsb_depth,
        "metadata": dict(metadata),
    }
    validate(payload)
    return payload


def validate(payload):
    # Return the payload, or raise PayloadError unless every field is present and well-typed.
    if not isinstance(payload, dict):
        raise PayloadError("Payload must be a JSON object.")

    present = set(payload)
    missing = REQUIRED_FIELDS - present
    if missing:
        raise PayloadError(f"Payload is missing required field(s): {', '.join(sorted(missing))}.")
    unexpected = present - REQUIRED_FIELDS
    if unexpected:
        raise PayloadError(f"Payload carries unexpected field(s): {', '.join(sorted(unexpected))}.")

    if not isinstance(payload["message"], str):
        raise PayloadError("message must be a string.")
    if not isinstance(payload["mediaId"], str) or not payload["mediaId"].strip():
        raise PayloadError("mediaId must be a nonempty string.")
    if payload["mediaType"] not in MEDIA_TYPES:
        raise PayloadError(f"mediaType must be one of {', '.join(sorted(MEDIA_TYPES))}.")
    if not isinstance(payload["timestamp"], str) or not payload["timestamp"]:
        raise PayloadError("timestamp must be a nonempty ISO-8601 string.")
    try:
        datetime.fromisoformat(payload["timestamp"])
    except (TypeError, ValueError):
        raise PayloadError("timestamp must be an ISO-8601 datetime.") from None

    digest = payload["hash"]
    if not isinstance(digest, str) or len(digest) != HASH_HEX_LEN:
        raise PayloadError(f"hash must be {HASH_HEX_LEN} hex characters.")
    _require_lower_hex(digest, "hash")

    nonce = payload["nonce"]
    if not isinstance(nonce, str) or len(nonce) != NONCE_BYTES * 2:
        raise PayloadError(f"nonce must be {NONCE_BYTES * 2} hex characters.")
    _require_lower_hex(nonce, "nonce")

    depth = payload["lsbDepth"]
    if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 8:
        raise PayloadError("lsbDepth must be an integer from 1 through 8.")

    metadata = payload["metadata"]
    if not isinstance(metadata, dict):
        raise PayloadError("metadata must be an object.")
    for key, value in metadata.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise PayloadError("metadata keys and values must both be strings.")
    return payload


def _require_lower_hex(value, field):
    # Raise PayloadError unless value is lowercase hexadecimal.
    if value != value.lower():
        raise PayloadError(f"{field} must be lowercase hex.")
    try:
        bytes.fromhex(value)
    except ValueError:
        raise PayloadError(f"{field} must be hex.") from None


def serialise(payload):
    # Serialise to canonical bytes: sorted keys, no spaces, UTF-8. 
    # They are the bytes that get encrypted, signed and embedded.
    validate(payload)
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def parse(body):
    # Turn canonical bytes back into a validated payload dict.
    # The signature is checked against the raw bytes before this is called.
    # A failure here means a signed record is still malformed.
    if not isinstance(body, (bytes, bytearray)):
        raise PayloadError("Payload body must be bytes.")
    try:
        decoded = json.loads(bytes(body).decode("utf-8"))
    except UnicodeDecodeError:
        raise PayloadError("Payload body is not valid UTF-8.") from None
    except json.JSONDecodeError as exc:
        raise PayloadError(f"Payload body is not valid JSON: {exc.msg}.") from None
    return validate(decoded)


def matches_carrier(payload, carrier_hash, bootstrap_depth=None):
    # True when this payload belongs to the carrier it was found in: the
    # carrier hash matches the signed one, and the bootstrap depth matches the
    # signed depth. A mismatch on either is the Tampered verdict.
    if payload["hash"] != carrier_hash:
        return False
    if bootstrap_depth is not None and payload["lsbDepth"] != bootstrap_depth:
        return False
    return True