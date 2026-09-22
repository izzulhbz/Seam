# We hash the cover object, put that hash in the payload, then embed the payload
# into the cover object. Embedding changes the file, so hashing the stego file
# later gives a different answer and every genuine file reads as tampered.

# THE RULE
# --------
# Hash the carrier with the d bit planes we embed into forced to zero.

#     mask      = ~((1 << d) - 1)
#     canonical = SHA-256((units & mask).tobytes())

# Embedding only writes into planes 0..d-1, so canonical(cover) is byte-for-byte
# identical to canonical(stego). Real edits (brightness, crop, splice, re-encode)
# move higher bits and break it.

# KNOWN LIMITATION
# ----------------
# An attacker who changes only planes 0..d-1 will not break this hash. They will
# destroy the payload and signature instead, so the tool still reports a failure,
# under a different verdict. State this in the report rather than hiding it.


import hashlib
import numpy as np

# Signed dtypes have to be masked through their unsigned twin. Masking a
# negative int16 directly trips numpy's out-of-range checks.
_UNSIGNED_TWIN = {
    np.dtype("int8"): np.dtype("uint8"),
    np.dtype("int16"): np.dtype("uint16"),
    np.dtype("int32"): np.dtype("uint32"),
    np.dtype("uint8"): np.dtype("uint8"),
    np.dtype("uint16"): np.dtype("uint16"),
    np.dtype("uint32"): np.dtype("uint32"),
}


def sha256(data: bytes) -> bytes:
    # Raw 32-byte digest.
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    # Lowercase hex digest. This is what goes into the payload.
    return hashlib.sha256(data).hexdigest()


def strip_planes(units: np.ndarray, depth: int) -> np.ndarray:
    # Return a copy of units with bit planes 0..depth-1 cleared.
    # Dtype is preserved. Changing it would change the bytes and therefore
    # the hash.
    
    if not 1 <= depth <= 8:
        raise ValueError(f"depth must be 1..8, got {depth}")

    dtype = units.dtype
    if dtype not in _UNSIGNED_TWIN:
        raise TypeError(f"unsupported carrier dtype {dtype}")

    utype = _UNSIGNED_TWIN[dtype]
    bits = np.iinfo(utype).bits
    mask = ((1 << bits) - 1) ^ ((1 << depth) - 1)

    return (units.view(utype) & utype.type(mask)).view(dtype)


def canonical_hash(units: np.ndarray, depth: int) -> str:
    # Hex digest of the carrier with the embedding planes zeroed.
    return sha256_hex(strip_planes(units, depth).tobytes())

