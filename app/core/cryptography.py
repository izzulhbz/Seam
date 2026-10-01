# ECDSA P-256 signing and AES-256-CTR encryption.

from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from Crypto.Hash import SHA256
from Crypto.Cipher import AES

CURVE = "P-256"
SIGNATURE_LEN = 64
EMPTY_NONCE = b""
TAG_LEN = 0


# keypairs

def generate_keypair() -> tuple[bytes, bytes]:
    # Generate a new ECDSA P-256 keypair as (private_pem, public_pem).
    key = ECC.generate(curve=CURVE)
    private_pem = key.export_key(format="PEM").encode()
    public_pem = key.public_key().export_key(format="PEM").encode()
    return private_pem, public_pem


def load_private_key(pem: bytes):
    # Import a private key PEM. Raises ValueError if the PEM is a public key.
    key = ECC.import_key(pem)
    if not key.has_private():
        raise ValueError("that is a public key, not a private key")
    return key


def load_public_key(pem: bytes):
    # Import a public key PEM.
    return ECC.import_key(pem)


def public_key_fingerprint(public_pem: bytes) -> str:
    # Shorten a public key to eight colon-separated hex bytes for display.
    digest = SHA256.new(public_pem).digest()[:8]
    return ":".join(f"{b:02x}" for b in digest)


# signatures

def sign(private_pem: bytes, message: bytes) -> bytes:
    # Sign message with the private key. Returns 64 bytes.
    signer = DSS.new(load_private_key(private_pem), "fips-186-3")
    return signer.sign(SHA256.new(message))


def verify(public_pem: bytes, message: bytes, signature: bytes) -> bool:
    # True if the signature is valid for this message and key, False otherwise.
    try:
        verifier = DSS.new(load_public_key(public_pem), "fips-186-3")
        verifier.verify(SHA256.new(message), signature)
        return True
    except (ValueError, TypeError):
        return False


# encryption

def encrypt(key: bytes, plaintext: bytes) -> bytes:
    # Encrypt plaintext. Returns ciphertext of the same length. Two records
    # encrypted under 1 k_enc can be XORed to reveal the XOR of their
    # plaintexts, thats why each media object needs its own media ID.
    return AES.new(key, AES.MODE_CTR, nonce=EMPTY_NONCE).encrypt(plaintext)


def decrypt(key: bytes, stored: bytes) -> bytes:
    # Decrypt ciphertext produced by encrypt().
    # A wrong key or edited ciphertext yields garbage rather
    # than an error. Callers must verify the record signature first.
    return AES.new(key, AES.MODE_CTR, nonce=EMPTY_NONCE).decrypt(stored)