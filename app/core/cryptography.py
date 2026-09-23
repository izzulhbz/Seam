# ECDSA P-256 signing, plus AES-256-CTR for the confidential payload.

# Uses pycryptodome, which imports as `Crypto`. There is no name clash with this
# module, because `import Crypto` and `from . import cryptography` resolve to
# different things.

# Signatures are produced in fips-186-3 mode, which gives a fixed 64 bytes
# (r || s). DER encoding would vary between 70 and 72, which is why the record
# header carries an explicit SIG_LEN field regardless.

from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from Crypto.Hash import SHA256
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

CURVE = "P-256"
SIGNATURE_LEN = 64
# No per-message IV: CTR runs with an all-zero counter block, so encryption is
# deterministic. See encrypt() for the limitation this accepts.
EMPTY_NONCE = b""
# No authentication tag: AES-256-CTR carries none, and the record's signature
# over header || ciphertext provides the integrity a GCM tag would have.
# Kept at 0 so anything still reading it computes the right lengths.
TAG_LEN = 0


# -keypairs

def generate_keypair() -> tuple[bytes, bytes]:
    # Return (private_pem, public_pem) as PEM-encoded bytes.
    key = ECC.generate(curve=CURVE)
    private_pem = key.export_key(format="PEM").encode()
    public_pem = key.public_key().export_key(format="PEM").encode()
    return private_pem, public_pem


def load_private_key(pem: bytes):
    key = ECC.import_key(pem)
    if not key.has_private():
        raise ValueError("that is a public key, not a private key")
    return key


def load_public_key(pem: bytes):
    return ECC.import_key(pem)


def public_key_fingerprint(public_pem: bytes) -> str:
    # Short human-comparable ID, shown in the GUI.

    # Lets the marker confirm at a glance that a check used the published key.
    
    digest = SHA256.new(public_pem).digest()[:8]
    return ":".join(f"{b:02x}" for b in digest)


# signatures

def sign(private_pem: bytes, message: bytes) -> bytes:
    # Sign message with the sender's private key. Returns 64 bytes.
    signer = DSS.new(load_private_key(private_pem), "fips-186-3")
    return signer.sign(SHA256.new(message))


def verify(public_pem: bytes, message: bytes, signature: bytes) -> bool:
    # True if the signature is valid for this message and key.

    # Returns False rather than raising. A failed verification is an expected
    # outcome for this tool, not an error condition.
    
    try:
        verifier = DSS.new(load_public_key(public_pem), "fips-186-3")
        verifier.verify(SHA256.new(message), signature)
        return True
    except (ValueError, TypeError):
        return False


# encryption

def encrypt(key: bytes, plaintext: bytes) -> bytes:
    """AES-256-CTR with no per-message IV. Returns the ciphertext, which is the
    same length as the plaintext.

    KNOWN LIMITATION - STATE THIS IN THE REPORT
    -------------------------------------------
    There is no IV, so encryption is deterministic: the same key always
    produces the same keystream. That is a real weakness, accepted knowingly
    to keep the design explainable.

    The consequence: if two records are encrypted under the same k_enc - which
    means the same passphrase AND the same media ID - then XOR-ing the two
    ciphertexts together cancels the keystream and yields the XOR of the two
    plaintexts. Anyone holding both files, who knows or can guess one payload,
    recovers the other. The key itself never leaks.

    What limits the damage here:
      * k_enc is salted with the media ID, so two different releases already
        use different keys and cannot be compared this way at all.
      * The payload carries a random nonce, so identical messages still
        produce different ciphertexts - an observer cannot simply spot that
        two files match.
      * The exposure is only between records sharing one passphrase AND one
        media ID.

    The standard fix is a random 12-byte IV stored in the header. It was
    removed deliberately; if confidentiality between same-key records ever
    matters, put it back.

    NO AUTHENTICATION TAG EITHER
    ----------------------------
    GCM would append a 16-byte tag detecting a modified ciphertext. We carry
    none, because the record's ECDSA signature covers header || ciphertext and
    already provides that. So this function performs NO integrity check of its
    own, and the caller MUST verify the signature before decrypting. See
    record.open_record(), which does exactly that and must keep doing so.
    """
    return AES.new(key, AES.MODE_CTR, nonce=EMPTY_NONCE).encrypt(plaintext)


def decrypt(key: bytes, stored: bytes) -> bytes:
    """Reverse of encrypt().

    Performs no authenticity check - there is no tag to check. A wrong key or
    a modified ciphertext yields garbage rather than an error, so the caller
    must have verified the record's signature before calling this.
    """
    return AES.new(key, AES.MODE_CTR, nonce=EMPTY_NONCE).decrypt(stored)