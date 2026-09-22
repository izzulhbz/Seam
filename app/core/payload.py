"""The payload: what we actually hide, and the exact bytes we sign.

The payload is a JSON object. It is serialised with sorted keys and no spaces
so that the same fields always produce the same bytes - the report calls this
the canonical form. Those bytes are what gets encrypted (optionally), signed
and embedded.

WHAT THE HASH PROTECTS
----------------------
The `hash` field is the canonical hash of the *carrier* (see hashing.py), not
of this payload. It is computed over the cover with bit planes 0..lsbDepth-1
forced to zero, so it is unchanged by the embedding itself but broken by any
real edit to the media. Putting it inside the signed payload is what ties one
specific message to one specific image or audio file: lifting a valid record
out of file A and dropping it into file B leaves the signature intact but the
hash no longer matches, which is the Tampered verdict.

`lsbDepth` is carried here as well as in the bootstrap header. The bootstrap
copy is unauthenticated and can be edited; this copy is signed. Cross-checking
the two is what catches an edited bootstrap.
"""

import json
import secrets
from datetime import datetime, timezone

# Every field a verifier is entitled to expect. A payload with a missing or an
# unexpected key is rejected rather than half-read, so a signed record cannot
# smuggle extra fields past a verifier that does not know to look for them.
REQUIRED_FIELDS = frozenset({
    "message", "mediaId", "mediaType", "timestamp",
    "hash", "nonce", "lsbDepth", "metadata",
})
MEDIA_TYPES = frozenset({"image", "audio"})
NONCE_BYTES = 16          # 32 hex characters
HASH_HEX_LEN = 64         # SHA-256


class PayloadError(ValueError):
    """The payload is not a well-formed payload of ours."""


def _utc_now():
    # Seconds resolution: a payload is not a log line, and the extra digits
    # only cost capacity.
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
    """Assemble a payload dict. Validates before returning, never after.

    `timestamp` and `nonce` are injectable so tests can pin them; leave them
    as None in real use. The nonce makes two otherwise identical payloads
    produce different bytes, so an observer cannot tell that the same message
    was embedded twice.
    """
    # Copy metadata rather than aliasing the caller's dict, but do the type
    # check first: dict("string") raises ValueError and dict([1, 2]) raises
    # TypeError, neither of which a caller catching PayloadError would expect.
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
    """Raise PayloadError unless every field is present and well-typed."""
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
    if value != value.lower():
        raise PayloadError(f"{field} must be lowercase hex.")
    try:
        bytes.fromhex(value)
    except ValueError:
        raise PayloadError(f"{field} must be hex.") from None


def serialise(payload):
    """Canonical bytes: sorted keys, no spaces, UTF-8.

    These are the bytes that get encrypted, signed and embedded. Two payloads
    with the same fields always serialise identically.
    """
    validate(payload)
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def parse(body):
    """Turn canonical bytes back into a validated payload dict.

    The signature is checked against the raw bytes before this is ever called,
    so a parse failure here means a record that passed signature checking is
    still malformed - report it, do not paper over it.
    """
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
    """True when this payload belongs to the carrier it was found in.

    Two checks, both needed:
      - the carrier hash equals the one signed into the payload
      - the depth in the unauthenticated bootstrap equals the signed depth

    A mismatch on either is the Tampered verdict: the signature proved the
    record is genuine, so something about the file changed after signing.
    """
    if payload["hash"] != carrier_hash:
        return False
    if bootstrap_depth is not None and payload["lsbDepth"] != bootstrap_depth:
        return False
    return True
