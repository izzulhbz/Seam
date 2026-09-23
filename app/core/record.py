"""Key derivation and the on-carrier record format.

A record is a fixed 10-byte header, then the body, then a 64-byte signature:

    offset  size  field
    0       4     MAGIC        first 4 bytes of k_mag
    4       4     BODY_LEN     length of stored_body
    8       2     SIG_LEN      64
    10      N     stored_body  ciphertext
    10+N    64    signature

Ten bytes, three fields. The body is ALWAYS encrypted, so there is no flag
saying whether it is, and no IV, because encryption is deterministic - see
cryptography.encrypt() for the limitation that accepts.

NO VERSION FIELD
----------------
Removed for simplicity. The cost is that a future change to this layout cannot
be detected: an old record read by new code would be parsed with the wrong
field offsets and produce nonsense rather than a clean "unsupported version"
error. In practice MAGIC catches most of it - a layout change usually shifts
the body enough to fail the signature - but the failure is confusing rather
than informative. If this format ever changes again, put a version byte back
before shipping.

WHAT THE SIGNATURE COVERS
-------------------------
The signature is over `header || stored_body`, not over the body alone. This
deviates from the original written spec, deliberately. With only the body
signed, BODY_LEN and SIG_LEN would be unauthenticated and an attacker could
change how much of the record a verifier reads. Adding the 10 header bytes to
the signed input costs nothing and closes that.

SIG_LEN is written before signing and is always 64, so including it in the
signed bytes is not circular - the value never depends on the signature.

MAGIC is derived from the passphrase, so it identifies a record only to
someone who already holds the key. A wrong passphrase yields both a wrong
derived location and a wrong expected magic. Four bytes means a 1-in-2^32
chance of a random read looking like a valid header, which is why the
signature check still has to run afterwards.
"""

import hmac
import struct

from . import payload as payload_module
from .cryptography import SIGNATURE_LEN, decrypt, encrypt, sign, verify
from .placement import (
    LABEL_ENCRYPTION,
    LABEL_LOCATION,
    LABEL_MAGIC,
    derive_seed,
    subkey,
)

HEADER_STRUCT = struct.Struct(">4sIH")
HEADER_LEN = HEADER_STRUCT.size          # 10
MAGIC_LEN = 4

SEED_BYTES = 32


# verdicts
#
# Each failure the verifier can reach has its own type, and each carries the
# wording the GUI shows. Members 3 and 5 catch RecordError and display
# exc.verdict rather than reproducing this ladder themselves.

class RecordError(Exception):
    verdict = "Cannot verify"


class WrongStartLocation(RecordError):
    verdict = "Wrong start location"


class SignatureInvalid(RecordError):
    verdict = "Signature invalid"


class Tampered(RecordError):
    verdict = "Tampered"


# key derivation

class Keys:
    """seed, plus the three keys derived from it.

    One passphrase and one media ID always give the same four values, which is
    what lets a verifier reproduce them. Separate labels mean the location key
    never doubles as the encryption key: recovering one tells an attacker
    nothing about the others.
    """

    __slots__ = ("seed", "k_loc", "k_enc", "k_mag")

    def __init__(self, seed):
        self.seed = seed
        self.k_loc = subkey(seed, LABEL_LOCATION)
        self.k_enc = subkey(seed, LABEL_ENCRYPTION)
        self.k_mag = subkey(seed, LABEL_MAGIC)

    @property
    def magic(self):
        """The 4-byte marker a record built with these keys must start with."""
        return self.k_mag[:MAGIC_LEN]


def derive_keys(passphrase, media_id):
    """PBKDF2 the passphrase into a seed, then split it three ways.

    The salt is the media ID (see placement.media_salt), so it is never stored
    in the file and a verifier who does not know the ID derives nothing usable.

    This is the one call an integrator should make per embed or verify: it pays
    the PBKDF2 cost once and hands back all three subkeys. Pass .k_loc to
    placement.generate_pixel_route() rather than calling
    placement.derive_placement_key(), which would repeat the PBKDF2.
    """
    return Keys(derive_seed(passphrase, media_id))


# framing

def build_header(keys, *, body_len):
    if not 0 <= body_len <= 0xFFFFFFFF:
        raise ValueError("Body length exceeds the 32-bit header field.")
    return HEADER_STRUCT.pack(keys.magic, body_len, SIGNATURE_LEN)


def parse_header(header_bytes, keys):
    """First of two passes: read the 10-byte header to learn the record's size.

    Raises WrongStartLocation when the magic does not match, which is what a
    wrong passphrase, a wrong media ID or a wrong derived offset all look like
    from here - the bytes read are effectively random.
    """
    if not isinstance(header_bytes, (bytes, bytearray)) or len(header_bytes) != HEADER_LEN:
        raise RecordError(f"Header must be exactly {HEADER_LEN} bytes.")

    magic, body_len, sig_len = HEADER_STRUCT.unpack(bytes(header_bytes))
    if not hmac.compare_digest(magic, keys.magic):
        raise WrongStartLocation("No record found at the derived location.")
    if sig_len != SIGNATURE_LEN:
        raise RecordError(f"Signature length must be {SIGNATURE_LEN}, got {sig_len}.")

    return {
        "encrypted": True,          # always, since there is no flag to say otherwise
        "body_len": body_len,
        "sig_len": sig_len,
        "total_len": HEADER_LEN + body_len + sig_len,
    }


def record_length(header_info):
    """Total bytes to read in the second pass."""
    return header_info["total_len"]


# sealing and opening

def seal(body, keys, private_pem):
    """Encrypt, frame and sign. Returns the bytes to embed.

    The body is always encrypted - there is no option and no flag.
    Encrypt-then-sign: the signature covers the ciphertext, so a verifier
    rejects a forged record without ever attempting to decrypt it.
    """
    if not isinstance(body, (bytes, bytearray)):
        raise ValueError("Body must be bytes; serialise the payload first.")

    stored_body = encrypt(keys.k_enc, bytes(body))
    header = build_header(keys, body_len=len(stored_body))
    signature = sign(private_pem, header + stored_body)
    return header + stored_body + signature


def open_record(record_bytes, keys, public_pem):
    """Inverse of seal(). Returns (body, info) or raises a verdict.

    Order matters and follows the verdict table: locate, then authenticate,
    then decrypt. Nothing is decrypted before the signature has passed.
    """
    if not isinstance(record_bytes, (bytes, bytearray)):
        raise RecordError("Record must be bytes.")
    record_bytes = bytes(record_bytes)
    if len(record_bytes) < HEADER_LEN:
        raise WrongStartLocation("Too few bytes at the derived location to hold a header.")

    info = parse_header(record_bytes[:HEADER_LEN], keys)
    if len(record_bytes) < info["total_len"]:
        raise RecordError("Record is truncated; the carrier does not hold a complete record.")

    header = record_bytes[:HEADER_LEN]
    stored_body = record_bytes[HEADER_LEN:HEADER_LEN + info["body_len"]]
    signature = record_bytes[HEADER_LEN + info["body_len"]:info["total_len"]]

    if not verify(public_pem, header + stored_body, signature):
        raise SignatureInvalid("Signature does not match this record and key.")

    # The signature above is what guarantees this ciphertext is unmodified.
    # AES-256-CTR carries no tag, so decrypt() cannot detect tampering itself -
    # which is exactly why the signature check must stay ahead of this line.
    # A modified body never reaches here; it fails as SignatureInvalid.
    return decrypt(keys.k_enc, stored_body), info


def open_payload(record_bytes, keys, public_pem):
    """open_record() plus JSON parsing. What a verifier normally calls."""
    body, info = open_record(record_bytes, keys, public_pem)
    try:
        return payload_module.parse(body), info
    except payload_module.PayloadError as exc:
        raise Tampered(f"Record is signed but its payload is malformed: {exc}") from exc
