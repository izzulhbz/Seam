"""Verification bridge connecting image LSB extraction to cryptographic verification (FR7, FR8, FR9).

Implements the official 4-step verification ladder:
1. locate: Recover start location and extract raw record bytes.
2. signature: Authenticate digital signature using ECDSA P-256 public key.
3. rehash: Compute canonical image hash and verify carrier integrity.
4. verdict: Map findings to one of the six project verdicts.
"""

from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union

import numpy as np
from PIL import Image

from . import cryptography as cg
from . import hashing as hs
from . import lsb_audio as la
from . import lsb_image as li
from . import placement as pm
from . import record as rc


# Default demo passphrase from conftest
DEFAULT_PASSPHRASE = "correct horse battery staple"


def load_uploaded_private_key(file_storage) -> Optional[bytes]:
    """Read an uploaded ECDSA private key straight from the request stream.

    Deliberately never touches disk. save_upload() would write it into
    instance/uploads, where it would sit around in cleartext long after the
    request; a signing key has no business being persisted server-side at all.

    Returns None when no file was supplied, so the caller can fall back to the
    demo key. Raises ValueError when a file was supplied but is not a usable
    private key, because silently falling back would sign with the wrong key
    and still report success.
    """
    if file_storage is None or not file_storage.filename:
        return None

    pem = file_storage.read()
    if not pem.strip():
        raise ValueError("The signing key file is empty.")
    try:
        cg.load_private_key(pem)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError(f"Not a usable ECDSA private key: {exc}") from exc
    return pem


def load_uploaded_public_key(file_storage) -> Optional[bytes]:
    """Read an uploaded public key. Returns None when none was supplied."""
    if file_storage is None or not file_storage.filename:
        return None

    pem = file_storage.read()
    if not pem.strip():
        raise ValueError("The public key file is empty.")
    try:
        cg.load_public_key(pem)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError(f"Not a usable public key: {exc}") from exc
    return pem


def get_server_keypair(instance_path: Optional[str] = None) -> Tuple[bytes, bytes]:
    """Retrieve or generate persistent demo keypair in instance directory."""
    if instance_path:
        keys_dir = Path(instance_path) / "keys"
    else:
        keys_dir = Path("instance") / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_file = keys_dir / "private_key.pem"
    pub_file = keys_dir / "public_key.pem"

    if priv_file.exists() and pub_file.exists():
        return priv_file.read_bytes(), pub_file.read_bytes()

    priv, pub = cg.generate_keypair()
    priv_file.write_bytes(priv)
    pub_file.write_bytes(pub)
    return priv, pub


def rgb_planes(image_or_path: Union[str, Path, Image.Image]) -> np.ndarray:
    """Extract flattened 1D array of RGB channels for canonical hashing."""
    if isinstance(image_or_path, (str, Path)):
        with Image.open(image_or_path) as img:
            return np.array(img)[..., :3].ravel()
    return np.array(image_or_path)[..., :3].ravel()



def verify_image(
    image_path: Union[str, Path],
    media_id: str,
    passphrase: Optional[str] = None,
    public_pem: Optional[bytes] = None,
    *,
    location_mode: str = "derived",
    start_offset: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute the full steganographic verification ladder for a PNG image.

    Returns the standard UI response dictionary containing:
        ok (bool)
        verdict (str)
        reason (str)
        steps (list of dicts with id, status, detail)
        payload (dict, if recovered)
        metadata (dict, if recovered)
    """
    image_path = Path(image_path)
    effective_passphrase = passphrase if (passphrase is not None and passphrase != "") else DEFAULT_PASSPHRASE
    if public_pem is None:
        _, public_pem = get_server_keypair()


    steps = [
        {"id": "locate", "status": "todo", "detail": "Waiting to locate payload."},
        {"id": "signature", "status": "todo", "detail": "Waiting for signature verification."},
        {"id": "rehash", "status": "todo", "detail": "Waiting for carrier hash check."},
        {"id": "verdict", "status": "todo", "detail": "Waiting for final verdict."},
    ]

    # Guard: file presence
    if not image_path.exists() or not image_path.is_file():
        steps[0]["status"] = "failed"
        steps[0]["detail"] = "Image file not found."
        return {
            "ok": False,
            "verdict": "cannot-verify",
            "reason": "Specified image file does not exist.",
            "steps": steps,
        }

    # Step 1 (locate): read bootstrap header and extract raw record bytes
    try:
        with li.load_png(image_path) as img:
            pixel_count = img.width * img.height
            if pixel_count <= li.RESERVED_PIXELS:
                steps[0]["status"] = "failed"
                steps[0]["detail"] = "Image too small to contain bootstrap header."
                return {
                    "ok": False,
                    "verdict": "cannot-verify",
                    "reason": "Image does not have enough pixels for the header.",
                    "steps": steps,
                }

            header_bytes = li.read_bootstrap_header(img)
            try:
                bootstrap = li.parse_bootstrap_header(header_bytes)
            except ValueError as exc:
                steps[0]["status"] = "failed"
                steps[0]["detail"] = f"Bootstrap header invalid: {exc}"
                return {
                    "ok": False,
                    "verdict": "payload-missing",
                    "reason": "No valid steganographic payload marker found in image.",
                    "steps": steps,
                }

            lsb_count = bootstrap["lsb_count"]
            keys = rc.derive_keys(effective_passphrase, media_id)

            # The bootstrap carries only the depth. A manual start is supplied by
            # the operator; otherwise it is re-derived from k_loc exactly as
            # embed() derived it. Nothing about the location is stored in the file.
            if location_mode == "manual" and start_offset is not None:
                target_start = start_offset
            else:
                usable = pixel_count - li.RESERVED_PIXELS
                capacity = li.capacity_bits(img, lsb_count)
                target_start = li.RESERVED_PIXELS + pm.derive_start_slot(
                    keys.k_loc, capacity, lsb_count, usable
                )

            # Two passes over one route. generate_pixel_route() is prefix-stable,
            # so the 10-byte header read and the full record read walk the same
            # pixels - which is what lets the length live in the record rather
            # than the bootstrap.
            route = li.generate_pixel_route(pixel_count, target_start, keys.k_loc, li.RESERVED_PIXELS)
            header_bytes_rec = li.extract_payload_bytes(img, rc.HEADER_LEN, lsb_count, route)

            # A wrong passphrase, media ID or manual offset makes these 10 bytes
            # effectively random. parse_header() catches that on the magic, and
            # a garbage BODY_LEN can also exceed the carrier - both mean the same
            # thing, so both surface as wrong-start-location rather than leaking
            # out through the generic handler below as cannot-verify.
            try:
                info = rc.parse_header(header_bytes_rec, keys)
                payload_length = rc.record_length(info)
                if payload_length * 8 > li.capacity_bits(img, lsb_count):
                    raise rc.WrongStartLocation(
                        "Record length at the derived location exceeds the carrier."
                    )
                raw_record = li.extract_payload_bytes(img, payload_length, lsb_count, route)
            except rc.RecordError:
                raise
            except ValueError as exc:
                raise rc.WrongStartLocation(
                    f"No readable record at the derived location: {exc}"
                ) from exc

            x = target_start % img.width
            y = target_start // img.width
            steps[0]["status"] = "done"
            steps[0]["detail"] = (
                f"Located at pixel ({x}, {y}) [index {target_start}], depth {lsb_count} LSB, "
                f"recovered {len(raw_record)} raw record bytes."
            )

    except rc.WrongStartLocation as exc:
        steps[0]["status"] = "failed"
        steps[0]["detail"] = "No record at the derived location (wrong passphrase or media ID)."
        steps[1]["detail"] = "Skipped due to location mismatch."
        steps[3]["status"] = "failed"
        steps[3]["detail"] = rc.WrongStartLocation.verdict
        return {
            "ok": False,
            "verdict": "wrong-start-location",
            "reason": str(exc),
            "steps": steps,
        }

    except Exception as exc:
        steps[0]["status"] = "failed"
        steps[0]["detail"] = f"Extraction failure: {exc}"
        return {
            "ok": False,
            "verdict": "cannot-verify",
            "reason": f"Failed to extract payload: {exc}",
            "steps": steps,
        }

    # Step 2 (signature & envelope): open record, check magic, authenticate signature
    payload = None
    info = None
    try:
        payload, info = rc.open_payload(raw_record, keys, public_pem)
        fp = cg.public_key_fingerprint(public_pem) if public_pem else "standard"
        steps[1]["status"] = "done"
        steps[1]["detail"] = f"ECDSA P-256 digital signature verified with key [{fp}]."

    except rc.WrongStartLocation as exc:
        steps[0]["status"] = "failed"
        steps[0]["detail"] = "Magic bytes mismatch at extracted route (wrong passphrase or media ID)."
        steps[1]["status"] = "todo"
        steps[1]["detail"] = "Skipped due to location mismatch."
        steps[2]["status"] = "todo"
        steps[3]["status"] = "failed"
        steps[3]["detail"] = rc.WrongStartLocation.verdict
        return {
            "ok": False,
            "verdict": "wrong-start-location",
            "reason": str(exc),
            "steps": steps,
        }

    except rc.SignatureInvalid as exc:
        steps[1]["status"] = "failed"
        steps[1]["detail"] = "Signature does not match record envelope and public key."
        steps[2]["status"] = "todo"
        steps[3]["status"] = "failed"
        steps[3]["detail"] = rc.SignatureInvalid.verdict
        return {
            "ok": False,
            "verdict": "signature-invalid",
            "reason": str(exc),
            "steps": steps,
        }

    except rc.Tampered as exc:
        steps[1]["status"] = "done"
        steps[2]["status"] = "failed"
        steps[2]["detail"] = f"Payload tampering detected: {exc}"
        steps[3]["status"] = "failed"
        steps[3]["detail"] = rc.Tampered.verdict
        return {
            "ok": False,
            "verdict": "tampered",
            "reason": str(exc),
            "steps": steps,
        }

    except rc.RecordError as exc:
        steps[1]["status"] = "failed"
        steps[1]["detail"] = f"Record parsing error: {exc}"
        steps[3]["status"] = "failed"
        steps[3]["detail"] = rc.RecordError.verdict
        return {
            "ok": False,
            "verdict": "cannot-verify",
            "reason": str(exc),
            "steps": steps,
        }

    # Step 3 (rehash): cross-checks and carrier SHA-256 hash comparison
    # Cross-check 1: Media ID match
    if payload.get("mediaId") != media_id:
        steps[2]["status"] = "failed"
        steps[2]["detail"] = f"Payload mediaId '{payload.get('mediaId')}' does not match expected '{media_id}'."
        steps[3]["status"] = "failed"
        steps[3]["detail"] = "Tampered"
        return {
            "ok": False,
            "verdict": "tampered",
            "reason": "Payload media ID does not match the verified carrier ID.",
            "steps": steps,
            "payload": payload,
        }

    # Cross-check 2: Depth match (guarding against unauthenticated bootstrap edits)
    if payload.get("lsbDepth") != lsb_count:
        steps[2]["status"] = "failed"
        steps[2]["detail"] = (
            f"Carrier bootstrap depth ({lsb_count}) differs from signed depth ({payload.get('lsbDepth')})."
        )
        steps[3]["status"] = "failed"
        steps[3]["detail"] = "Tampered"
        return {
            "ok": False,
            "verdict": "tampered",
            "reason": "Carrier embedding depth differs from signed payload depth.",
            "steps": steps,
            "payload": payload,
        }

    # Cross-check 3: Canonical carrier hash
    units = rgb_planes(image_path)
    computed_hash = hs.canonical_hash(units, lsb_count)
    expected_hash = payload.get("hash")

    if computed_hash != expected_hash:
        steps[2]["status"] = "failed"
        steps[2]["detail"] = f"Carrier hash mismatch: computed {computed_hash[:16]}... vs expected {expected_hash[:16]}..."
        steps[3]["status"] = "failed"
        steps[3]["detail"] = "Tampered"
        return {
            "ok": False,
            "verdict": "tampered",
            "reason": "Carrier image content was altered or tampered after protection.",
            "steps": steps,
            "payload": payload,
        }

    steps[2]["status"] = "done"
    steps[2]["detail"] = f"Carrier canonical hash matched SHA-256: {computed_hash[:16]}..."

    # Step 4 (verdict): Authentic
    steps[3]["status"] = "done"
    steps[3]["detail"] = "Authentic: Signature and image integrity verified."

    return {
        "ok": True,
        "verdict": "authentic",
        "reason": "Image integrity verified and digital signature authenticated.",
        "steps": steps,
        "payload": payload,
        "metadata": {
            "start_index": target_start,
            "x": x,
            "y": y,
            "lsb_count": lsb_count,
            "payload_length": payload_length,
            "media_id": media_id,
            "timestamp": payload.get("timestamp"),
            "nonce": payload.get("nonce"),
        },
    }


def verify_audio(
    audio_path: Union[str, Path],
    media_id: str,
    passphrase: Optional[str] = None,
    public_pem: Optional[bytes] = None,
    *,
    location_mode: str = "derived",
    start_slot: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute the full steganographic verification ladder for a WAV file.

    Unlike lsb_image's bootstrap (which stores start_index and payload_length),
    the audio bootstrap only ever carries the LSB depth - the location is
    derived, never stored, and the record length is not known until the
    24-byte record header has been read. So this does the genuine two-pass
    extraction the workflow spec describes: read the header at the derived
    slots, learn the real length from it, then read the whole record from the
    same start. generate_slot_route() is prefix-stable, so both reads agree on
    where the header bytes live.

    Returns the same response shape as verify_image().
    """
    audio_path = Path(audio_path)
    effective_passphrase = passphrase if (passphrase is not None and passphrase != "") else DEFAULT_PASSPHRASE
    if public_pem is None:
        _, public_pem = get_server_keypair()

    steps = [
        {"id": "locate", "status": "todo", "detail": "Waiting to locate payload."},
        {"id": "signature", "status": "todo", "detail": "Waiting for signature verification."},
        {"id": "rehash", "status": "todo", "detail": "Waiting for carrier hash check."},
        {"id": "verdict", "status": "todo", "detail": "Waiting for final verdict."},
    ]

    if not audio_path.exists() or not audio_path.is_file():
        steps[0]["status"] = "failed"
        steps[0]["detail"] = "Audio file not found."
        return {
            "ok": False,
            "verdict": "cannot-verify",
            "reason": "Specified audio file does not exist.",
            "steps": steps,
        }

    # Step 1 (locate): bootstrap depth, derived location, two-pass record read
    try:
        samples, params = la.load_wav(audio_path)
        keys = rc.derive_keys(effective_passphrase, media_id)

        try:
            depth = la.parse_bootstrap(la.read_bootstrap(samples))
        except la.BootstrapMissing:
            steps[0]["status"] = "failed"
            steps[0]["detail"] = "No bootstrap beacon found."
            return {
                "ok": False,
                "verdict": "payload-missing",
                "reason": "No valid steganographic payload marker found in audio.",
                "steps": steps,
            }

        usable = la.capacity_bits(samples, depth)
        capacity = len(samples) * depth

        if location_mode == "manual" and start_slot is not None:
            target_start_slot = start_slot
        else:
            target_start_slot = pm.derive_start_slot(keys.k_loc, capacity, depth, usable)

        # Pass 1: the 24-byte record header, to learn the real record length.
        header_route = pm.generate_slot_route(usable, target_start_slot, rc.HEADER_LEN * 8, keys.k_loc)
        header_bytes = la.read_slots(samples, rc.HEADER_LEN, depth, header_route)
        info = rc.parse_header(header_bytes, keys)  # raises WrongStartLocation

        # Pass 2: the whole record, from the same start - the route is
        # prefix-stable, so this re-reads the same header bytes plus the rest.
        total_len = rc.record_length(info)
        full_route = pm.generate_slot_route(usable, target_start_slot, total_len * 8, keys.k_loc)
        raw_record = la.read_slots(samples, total_len, depth, full_route)

        unit, plane = la.RESERVED_UNITS + target_start_slot // depth, target_start_slot % depth
        steps[0]["status"] = "done"
        steps[0]["detail"] = (
            f"Located at slot {target_start_slot} (sample {unit}, frame {unit // params.nchannels}, "
            f"channel {unit % params.nchannels}, plane {plane}), depth {depth} LSB, "
            f"recovered {len(raw_record)} raw record bytes."
        )

    except rc.WrongStartLocation as exc:
        steps[0]["status"] = "failed"
        steps[0]["detail"] = "No record magic found at the derived location (wrong passphrase or media ID)."
        steps[3]["status"] = "failed"
        steps[3]["detail"] = rc.WrongStartLocation.verdict
        return {
            "ok": False,
            "verdict": "wrong-start-location",
            "reason": str(exc),
            "steps": steps,
        }
    except Exception as exc:
        steps[0]["status"] = "failed"
        steps[0]["detail"] = f"Extraction failure: {exc}"
        return {
            "ok": False,
            "verdict": "cannot-verify",
            "reason": f"Failed to extract payload: {exc}",
            "steps": steps,
        }

    # Step 2 (signature & envelope): open record, check magic, authenticate signature
    payload = None
    try:
        payload, info2 = rc.open_payload(raw_record, keys, public_pem)
        fp = cg.public_key_fingerprint(public_pem) if public_pem else "standard"
        steps[1]["status"] = "done"
        steps[1]["detail"] = f"ECDSA P-256 digital signature verified with key [{fp}]."

    except rc.WrongStartLocation as exc:
        steps[0]["status"] = "failed"
        steps[0]["detail"] = "Magic bytes mismatch at extracted route (wrong passphrase or media ID)."
        steps[1]["status"] = "todo"
        steps[1]["detail"] = "Skipped due to location mismatch."
        steps[2]["status"] = "todo"
        steps[3]["status"] = "failed"
        steps[3]["detail"] = rc.WrongStartLocation.verdict
        return {
            "ok": False,
            "verdict": "wrong-start-location",
            "reason": str(exc),
            "steps": steps,
        }

    except rc.SignatureInvalid as exc:
        steps[1]["status"] = "failed"
        steps[1]["detail"] = "Signature does not match record envelope and public key."
        steps[2]["status"] = "todo"
        steps[3]["status"] = "failed"
        steps[3]["detail"] = rc.SignatureInvalid.verdict
        return {
            "ok": False,
            "verdict": "signature-invalid",
            "reason": str(exc),
            "steps": steps,
        }

    except rc.Tampered as exc:
        steps[1]["status"] = "done"
        steps[2]["status"] = "failed"
        steps[2]["detail"] = f"Payload tampering detected: {exc}"
        steps[3]["status"] = "failed"
        steps[3]["detail"] = rc.Tampered.verdict
        return {
            "ok": False,
            "verdict": "tampered",
            "reason": str(exc),
            "steps": steps,
        }

    except rc.RecordError as exc:
        steps[1]["status"] = "failed"
        steps[1]["detail"] = f"Record parsing error: {exc}"
        steps[3]["status"] = "failed"
        steps[3]["detail"] = rc.RecordError.verdict
        return {
            "ok": False,
            "verdict": "cannot-verify",
            "reason": str(exc),
            "steps": steps,
        }

    # Step 3 (rehash): cross-checks and carrier SHA-256 hash comparison
    if payload.get("mediaId") != media_id:
        steps[2]["status"] = "failed"
        steps[2]["detail"] = f"Payload mediaId '{payload.get('mediaId')}' does not match expected '{media_id}'."
        steps[3]["status"] = "failed"
        steps[3]["detail"] = "Tampered"
        return {
            "ok": False,
            "verdict": "tampered",
            "reason": "Payload media ID does not match the verified carrier ID.",
            "steps": steps,
            "payload": payload,
        }

    if payload.get("lsbDepth") != depth:
        steps[2]["status"] = "failed"
        steps[2]["detail"] = (
            f"Carrier bootstrap depth ({depth}) differs from signed depth ({payload.get('lsbDepth')})."
        )
        steps[3]["status"] = "failed"
        steps[3]["detail"] = "Tampered"
        return {
            "ok": False,
            "verdict": "tampered",
            "reason": "Carrier embedding depth differs from signed payload depth.",
            "steps": steps,
            "payload": payload,
        }

    computed_hash = hs.canonical_hash(samples, depth)
    expected_hash = payload.get("hash")

    if computed_hash != expected_hash:
        steps[2]["status"] = "failed"
        steps[2]["detail"] = f"Carrier hash mismatch: computed {computed_hash[:16]}... vs expected {expected_hash[:16]}..."
        steps[3]["status"] = "failed"
        steps[3]["detail"] = "Tampered"
        return {
            "ok": False,
            "verdict": "tampered",
            "reason": "Carrier audio content was altered or tampered after protection.",
            "steps": steps,
            "payload": payload,
        }

    steps[2]["status"] = "done"
    steps[2]["detail"] = f"Carrier canonical hash matched SHA-256: {computed_hash[:16]}..."

    # Step 4 (verdict): Authentic
    steps[3]["status"] = "done"
    steps[3]["detail"] = "Authentic: Signature and audio integrity verified."

    return {
        "ok": True,
        "verdict": "authentic",
        "reason": "Audio integrity verified and digital signature authenticated.",
        "steps": steps,
        "payload": payload,
        "metadata": {
            "start_slot": target_start_slot,
            "start_unit": unit,
            "start_plane": plane,
            "lsb_count": depth,
            "record_length": total_len,
            "media_id": media_id,
            "timestamp": payload.get("timestamp"),
            "nonce": payload.get("nonce"),
        },
    }
