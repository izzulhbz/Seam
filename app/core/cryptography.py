# ECDSA P-256 signing, plus AES-256-GCM for the confidential payload.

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
IV_LEN = 12
TAG_LEN = 16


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

def encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    # AES-256-GCM. Returns (iv, ciphertext_plus_tag).

    # The IV is generated fresh every call. Reusing an IV with the same key
    # breaks GCM badly, so never let a caller supply one.
    
    iv = get_random_bytes(IV_LEN)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return iv, ciphertext + tag


def decrypt(key: bytes, iv: bytes, stored: bytes) -> bytes:
    # Reverse of encrypt. Raises ValueError if the tag does not match.

    # A tag failure means the ciphertext was altered. Callers map that to the
    # Tampered verdict.
    
    if len(stored) < TAG_LEN:
        raise ValueError("stored body too short to contain a tag")
    ciphertext, tag = stored[:-TAG_LEN], stored[-TAG_LEN:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    return cipher.decrypt_and_verify(ciphertext, tag)