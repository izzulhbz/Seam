# Key derivation and the on-carrier record format.
#     offset  size  field
#     0       4     MAGIC        first 4 bytes of k_mag
#     4       4     BODY_LEN     length of stored_body
#     8       2     SIG_LEN      64
#     10      N     stored_body  ciphertext
#     10+N    64    signature
# The body is always encrypted.
# The signature covers header || stored_body, not the body alone, so
# BODY_LEN and SIG_LEN cannot be changed to alter how much a verifier reads.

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
HEADER_LEN = HEADER_STRUCT.size
MAGIC_LEN = 4

SEED_BYTES = 32


# verdicts

# One exception type per failure the verifier can reach.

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
    # Holds the seed and the three subkeys derived from it.
    # One passphrase and one media ID always give the same four values, which is what lets a verifier reproduce them.

    __slots__ = ("seed", "k_loc", "k_enc", "k_mag")

    def __init__(self, seed):
        self.seed = seed
        self.k_loc = subkey(seed, LABEL_LOCATION)
        self.k_enc = subkey(seed, LABEL_ENCRYPTION)
        self.k_mag = subkey(seed, LABEL_MAGIC)

    @property
    def magic(self):
        # The 4-byte marker a record built with these keys must start with.
        return self.k_mag[:MAGIC_LEN]


def derive_keys(passphrase, media_id):
    # Stretch the passphrase into a seed, then split it into k_loc, k_enc and k_mag.
    # Call this once per embed or verify and pass k_loc on to placement, rather than calling derive_placement_key(), which repeats the PBKDF2.
    return Keys(derive_seed(passphrase, media_id))


# framing

def build_header(keys, *, body_len):
    # Pack the 10-byte header for a body of the given length.
    if not 0 <= body_len <= 0xFFFFFFFF:
        raise ValueError("Body length exceeds the 32-bit header field.")
    return HEADER_STRUCT.pack(keys.magic, body_len, SIGNATURE_LEN)


def parse_header(header_bytes, keys):
    # Read the 10-byte header to learn the record's size. First of two passes.
    # Raises WrongStartLocation when the magic does not match, which is how a wrong passphrase, wrong media ID or wrong derived offset all appear here.
    if not isinstance(header_bytes, (bytes, bytearray)) or len(header_bytes) != HEADER_LEN:
        raise RecordError(f"Header must be exactly {HEADER_LEN} bytes.")

    magic, body_len, sig_len = HEADER_STRUCT.unpack(bytes(header_bytes))
    if not hmac.compare_digest(magic, keys.magic):
        raise WrongStartLocation("No record found at the derived location.")
    if sig_len != SIGNATURE_LEN:
        raise RecordError(f"Signature length must be {SIGNATURE_LEN}, got {sig_len}.")

    return {
        "encrypted": True,          # encryption always true
        "body_len": body_len,
        "sig_len": sig_len,
        "total_len": HEADER_LEN + body_len + sig_len,
    }


def record_length(header_info):
    # Total bytes to read in the second pass.
    return header_info["total_len"]


# sealing and opening

def seal(body, keys, private_pem):
    # Encrypt the body, frame it and sign. Returns the bytes to embed.
    # Encrypt-then-sign, so the signature covers the ciphertext and a verifier rejects a forged record without attempting to decrypt it.
    if not isinstance(body, (bytes, bytearray)):
        raise ValueError("Body must be bytes; serialise the payload first.")

    stored_body = encrypt(keys.k_enc, bytes(body))
    header = build_header(keys, body_len=len(stored_body))
    signature = sign(private_pem, header + stored_body)
    return header + stored_body + signature


def open_record(record_bytes, keys, public_pem):
    # Inverse of seal(). Returns (body, info) or raises a verdict.
    # Locate, then authenticate, then decrypt. Nothing is decrypted before the signature has passed.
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

    # AES-256-CTR carries no tag, so decrypt() cannot detect tampering itself.
    # The signature check above must stay ahead of this line.
    return decrypt(keys.k_enc, stored_body), info


def open_payload(record_bytes, keys, public_pem):
    # open_record() plus JSON parsing. What a verifier normally calls.
    body, info = open_record(record_bytes, keys, public_pem)
    try:
        return payload_module.parse(body), info
    except payload_module.PayloadError as exc:
        raise Tampered(f"Record is signed but its payload is malformed: {exc}") from exc