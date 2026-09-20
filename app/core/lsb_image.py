"""LSB replacement for images (FR1, FR5, FR8). PNG only - JPEG re-encoding
destroys the LSBs.

start_index counts PIXELS, not channel values: it is y * width + x, so on a
40-wide image x=10, y=3 is index 130. Each pixel on the route carries bits in
all three of R, G and B, so one pixel holds 3 * lsb_count bits. Alpha is never
written to. Pixels 0..RESERVED_PIXELS-1 are reserved for the bootstrap header
and are excluded from the payload route.
"""


import os
import struct
import tempfile
import warnings
from pathlib import Path

from PIL import Image

from .placement import derive_placement_key, generate_pixel_route, MAX_ROUTE_PIXELS


# The bootstrap needs BOOTSTRAP_STRUCT.size * 8 channel values, which is 43
# pixels at 16 bytes. The reserved block stays at 86 so the header can grow
# without moving the payload route, and so members 2, 3 and 5 keep one constant.
RESERVED_PIXELS = 86
UINT32_MAX = 2**32 - 1
FORMAT_MARKER = b"STGI"
FORMAT_VERSION = 1
# No salt field: the PBKDF2 salt is the media ID, which the verifier supplies.
BOOTSTRAP_STRUCT = struct.Struct(">4sBBII2s")


def load_png(image_path):
    
    with open(image_path, "rb") as source:
        # Inspect IHDR before Pillow can reduce a 16-bit RGB/RGBA source to 8 bits.
        header = source.read(33)
        if (
            len(header) != 33
            or header[:8] != b"\x89PNG\r\n\x1a\n"
            or header[8:16] != b"\x00\x00\x00\x0dIHDR"
        ):
            raise ValueError("Expected a PNG file with a valid IHDR header.")
        if header[24] != 8 or header[25] not in (2, 6):
            raise ValueError("Only 8-bit RGB or RGBA PNG images are supported.")

        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                source.seek(0)
                with Image.open(source, formats=["PNG"]) as image:
                    if image.get_format_mimetype() == "image/apng":
                        raise ValueError("Animated PNG images are not supported.")
                    if image.mode not in ("RGB", "RGBA"):
                        raise ValueError("Only RGB or RGBA PNG images are supported.")
                    if image.mode == "RGB" and "transparency" in image.info:
                        raise ValueError("RGB PNG images with tRNS transparency are not supported.")
                    image.verify()

                # verify() checks file integrity but does not decode the pixels.
                # Reopen the same file handle, decode fully, and detach the image.
                source.seek(0)
                with Image.open(source, formats=["PNG"]) as image:
                    image.load()
                    return image.copy()
        except (Image.DecompressionBombWarning, Image.DecompressionBombError) as exc:
            raise ValueError("PNG dimensions exceed Pillow's safe loading limit.") from exc
        except (OSError, SyntaxError, EOFError, struct.error) as exc:
            raise ValueError("PNG image data is corrupt or incomplete.") from exc


def capacity_bits(image, lsb_count):
    
    if not isinstance(image, Image.Image) or image.mode not in ("RGB", "RGBA"):
        raise ValueError("Expected a loaded RGB or RGBA Pillow image.")
    if isinstance(lsb_count, bool) or not isinstance(lsb_count, int):
        raise ValueError("LSB count must be an integer from 1 through 8.")
    if not 1 <= lsb_count <= 8:
        raise ValueError("LSB count must be an integer from 1 through 8.")

    payload_pixels = max(0, image.width * image.height - RESERVED_PIXELS)
    return payload_pixels * 3 * lsb_count


def validate_encoding_settings(image, data, lsb_count, x, y):
    
    available_bits = capacity_bits(image, lsb_count)
    if not isinstance(data, bytes):
        raise ValueError("Payload must be bytes; encode text as UTF-8 first.")
    if len(data) > UINT32_MAX:
        raise ValueError("Payload byte length exceeds the unsigned 32-bit format limit.")

    pixel_count = image.width * image.height
    if pixel_count <= RESERVED_PIXELS:
        raise ValueError("Image must contain at least 87 pixels for a payload start.")
    if pixel_count > UINT32_MAX + 1:
        raise ValueError("Image pixel indices exceed the unsigned 32-bit format limit.")

    for name, value in (("x", x), ("y", y)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"Starting coordinate {name} must be an integer.")
    if not (0 <= x < image.width and 0 <= y < image.height):
        raise ValueError("Starting coordinates must be within the image bounds.")

    start_index = y * image.width + x
    if start_index < RESERVED_PIXELS:
        raise ValueError("Starting pixel must be outside reserved indices 0 through 85.")
    if len(data) * 8 > available_bits:
        raise ValueError(f"Payload exceeds image capacity of {available_bits // 8} bytes.")
    return start_index


def build_bootstrap_header(lsb_count, start_index, payload_length):

    for name, value, minimum, maximum in (
        ("LSB count", lsb_count, 1, 8),
        ("Starting pixel index", start_index, RESERVED_PIXELS, UINT32_MAX),
        ("Payload byte length", payload_length, 0, UINT32_MAX),
    ):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{name} must be an integer.")
        if not minimum <= value <= maximum:
            raise ValueError(f"{name} must be from {minimum} through {maximum}.")

    return BOOTSTRAP_STRUCT.pack(
        FORMAT_MARKER,
        FORMAT_VERSION,
        lsb_count,
        start_index,
        payload_length,
        b"\x00\x00",
    )


def parse_bootstrap_header(header_bytes):
    
    if not isinstance(header_bytes, bytes) or len(header_bytes) != BOOTSTRAP_STRUCT.size:
        raise ValueError(f"Bootstrap header must be exactly {BOOTSTRAP_STRUCT.size} bytes.")

    marker, version, lsb_count, start_index, payload_length, reserved = (
        BOOTSTRAP_STRUCT.unpack(header_bytes)
    )
    if marker != FORMAT_MARKER:
        raise ValueError("Unrecognized bootstrap format marker.")
    if version != FORMAT_VERSION:
        raise ValueError("Unsupported bootstrap format version.")
    if not 1 <= lsb_count <= 8:
        raise ValueError("Header LSB count must be from 1 through 8.")
    if start_index < RESERVED_PIXELS:
        raise ValueError("Header starting pixel must be outside reserved indices 0 through 85.")
    if reserved != b"\x00\x00":
        raise ValueError("Reserved header bytes must be zero.")

    return {
        "lsb_count": lsb_count,
        "start_index": start_index,
        "payload_length": payload_length,
    }


def embed_bootstrap_header(image, header_bytes):

    if not isinstance(image, Image.Image) or image.mode not in ("RGB", "RGBA"):
        raise ValueError("Expected a loaded RGB or RGBA Pillow image.")
    if image.width * image.height < RESERVED_PIXELS:
        raise ValueError("Image must contain at least 86 pixels for the bootstrap header.")
    parse_bootstrap_header(header_bytes)

    result = image.copy()
    pixels = result.load()
    for channel_index in range(BOOTSTRAP_STRUCT.size * 8):
        pixel_index, rgb_channel = divmod(channel_index, 3)
        x = pixel_index % result.width
        y = pixel_index // result.width
        byte_index, bit_offset = divmod(channel_index, 8)
        bit = (header_bytes[byte_index] >> (7 - bit_offset)) & 1

        pixel = list(pixels[x, y])
        pixel[rgb_channel] = (pixel[rgb_channel] & 0xFE) | bit
        pixels[x, y] = tuple(pixel)
    return result


def read_bootstrap_header(image):
    """Read 32 raw header bytes without changing pixels; parse separately."""
    if not isinstance(image, Image.Image) or image.mode not in ("RGB", "RGBA"):
        raise ValueError("Expected a loaded RGB or RGBA Pillow image.")
    if image.width * image.height < RESERVED_PIXELS:
        raise ValueError("Image must contain at least 86 pixels for the bootstrap header.")

    pixels = image.load()
    header = bytearray(BOOTSTRAP_STRUCT.size)
    for channel_index in range(BOOTSTRAP_STRUCT.size * 8):
        pixel_index, rgb_channel = divmod(channel_index, 3)
        x = pixel_index % image.width
        y = pixel_index // image.width
        bit = pixels[x, y][rgb_channel] & 1
        byte_index = channel_index // 8
        header[byte_index] = (header[byte_index] << 1) | bit
    return bytes(header)


def embed_payload_bytes(image, data, lsb_count, route):
    
    available_bits = capacity_bits(image, lsb_count)
    if not isinstance(data, bytes):
        raise ValueError("Payload must be bytes; encode text as UTF-8 first.")
    pixel_count = image.width * image.height
    if not RESERVED_PIXELS < pixel_count <= MAX_ROUTE_PIXELS:
        raise ValueError(f"Image must contain from 87 through {MAX_ROUTE_PIXELS} pixels.")
    if len(data) * 8 > available_bits:
        raise ValueError(f"Payload exceeds image capacity of {available_bits // 8} bytes.")
    if not isinstance(route, (list, tuple)) or len(route) != pixel_count - RESERVED_PIXELS:
        raise ValueError("Route must be a complete list or tuple of eligible pixel indices.")

    seen = set()
    for index in route:
        if isinstance(index, bool) or not isinstance(index, int):
            raise ValueError("Route pixel indices must be integers.")
        if not RESERVED_PIXELS <= index < pixel_count:
            raise ValueError("Route pixels must be within the image and outside reserved indices 0 through 85.")
        if index in seen:
            raise ValueError("Route must not contain repeated pixel indices.")
        seen.add(index)
    del seen

    result = image.copy()
    pixels = result.load()
    upper_mask = 0xFF ^ ((1 << lsb_count) - 1)
    payload_bits = len(data) * 8
    bit_position = 0
    for index in route:
        if bit_position == payload_bits:
            break
        x, y = index % result.width, index // result.width
        pixel = list(pixels[x, y])
        for channel in range(3):
            if bit_position == payload_bits:
                break
            group = 0
            for _ in range(lsb_count):
                group <<= 1
                if bit_position < payload_bits:
                    byte_index, bit_offset = divmod(bit_position, 8)
                    group |= (data[byte_index] >> (7 - bit_offset)) & 1
                    bit_position += 1
            pixel[channel] = (pixel[channel] & upper_mask) | group
        pixels[x, y] = tuple(pixel)
    return result


def extract_payload_bytes(image, payload_length, lsb_count, route):
    """Recover raw bytes for testing; discard final padding, not unused channels.

    Require a complete list/tuple route. Validate length and route before
    allocating the result or reading pixels. This does not verify authenticity.
    """
    available_bits = capacity_bits(image, lsb_count)
    if isinstance(payload_length, bool) or not isinstance(payload_length, int):
        raise ValueError("Payload byte length must be an integer.")
    if not 0 <= payload_length <= UINT32_MAX:
        raise ValueError(f"Payload byte length must be from 0 through {UINT32_MAX}.")
    pixel_count = image.width * image.height
    if not RESERVED_PIXELS < pixel_count <= MAX_ROUTE_PIXELS:
        raise ValueError(f"Image must contain from 87 through {MAX_ROUTE_PIXELS} pixels.")
    if payload_length * 8 > available_bits:
        raise ValueError(f"Payload exceeds image capacity of {available_bits // 8} bytes.")
    if not isinstance(route, (list, tuple)) or len(route) != pixel_count - RESERVED_PIXELS:
        raise ValueError("Route must be a complete list or tuple of eligible pixel indices.")

    seen = set()
    for index in route:
        if isinstance(index, bool) or not isinstance(index, int):
            raise ValueError("Route pixel indices must be integers.")
        if not RESERVED_PIXELS <= index < pixel_count:
            raise ValueError("Route pixels must be within the image and outside reserved indices 0 through 85.")
        if index in seen:
            raise ValueError("Route must not contain repeated pixel indices.")
        seen.add(index)
    del seen
    if payload_length == 0:
        return b""

    payload = bytearray(payload_length)
    pixels = image.load()
    low_mask = (1 << lsb_count) - 1
    payload_bits = payload_length * 8
    bit_position = 0
    for index in route:
        if bit_position == payload_bits:
            break
        pixel = pixels[index % image.width, index // image.width]
        for channel in range(3):
            if bit_position == payload_bits:
                break
            group = pixel[channel] & low_mask
            for shift in range(lsb_count - 1, -1, -1):
                if bit_position == payload_bits:
                    break
                byte_index = bit_position // 8
                payload[byte_index] = (payload[byte_index] << 1) | ((group >> shift) & 1)
                bit_position += 1
    return bytes(payload)


def embed(image_path, data, output_path, *, lsb_count, x, y, passphrase, media_id):

    source_path = Path(image_path)
    destination = Path(output_path)
    if destination.suffix.lower() != ".png":
        raise ValueError("Output path must have a .png extension.")
    if destination.resolve() == source_path.resolve():
        raise ValueError("Output path must differ from the original image path.")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("Output path already exists; choose a new PNG filename.")
    if not destination.parent.is_dir():
        raise FileNotFoundError("Output directory does not exist.")

    # Read only PNG dimensions first, before load_png() decodes pixel data.
    # load_png() remains responsible for validating the complete source file.
    with source_path.open("rb") as source:
        prefix = source.read(24)
    if len(prefix) == 24 and prefix[:16] == b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR":
        width, height = struct.unpack(">II", prefix[16:24])
        if width * height > MAX_ROUTE_PIXELS:
            raise ValueError(f"Image must contain at most {MAX_ROUTE_PIXELS} pixels.")

    with load_png(source_path) as image:
        if image.width * image.height > MAX_ROUTE_PIXELS:
            raise ValueError(f"Image must contain at most {MAX_ROUTE_PIXELS} pixels.")
        start_index = validate_encoding_settings(image, data, lsb_count, x, y)
        header = build_bootstrap_header(lsb_count, start_index, len(data))
        placement_key = derive_placement_key(passphrase, media_id)
        route = generate_pixel_route(image.width * image.height, start_index, placement_key, RESERVED_PIXELS)

        with embed_bootstrap_header(image, header) as with_header:
            with embed_payload_bytes(with_header, data, lsb_count, route) as encoded:
                temporary_path = None
                try:
                    with tempfile.NamedTemporaryFile(
                        mode="w+b", prefix=".stego-", suffix=".png",
                        dir=destination.parent, delete=False,
                    ) as output:
                        temporary_path = Path(output.name)
                        encoded.save(output, format="PNG")
                    # Unlike replace/rename, link fails if another file appeared
                    # at the destination while encoding was in progress.
                    os.link(temporary_path, destination)
                finally:
                    if temporary_path is not None:
                        temporary_path.unlink(missing_ok=True)
    return destination


def extract(image_path, passphrase=None, media_id=None, *, start_index=None, length=None):
    """Recover payload bytes and start-location metadata from a stego PNG image.

    Workflow (FR1, FR7, FR8):
    1. Validates PNG signature and dimensions before loading pixel data.
    2. Loads PNG and reads the 16-byte bootstrap header from reserved pixels 0..85.
    3. Parses header: validates magic marker b'STGI', version, lsb_count (1..8),
       start_index, and payload_length.
    4. Derives the 32-byte placement key from the passphrase and media_id via PBKDF2.
    5. Reconstructs the deterministic pseudo-random pixel route using HMAC-SHA256.
    6. Extracts payload_length bytes along that route from the RGB channels.

    Returns:
        tuple[bytes, dict]: (payload_bytes, metadata)
    """
    # Support backward-compatible positional call extract(image_path, start_index, length)
    if isinstance(passphrase, int) and isinstance(media_id, int):
        start_index = passphrase
        length = media_id
        passphrase = None
        media_id = None

    source_path = Path(image_path)
    with source_path.open("rb") as source:
        prefix = source.read(24)
    if len(prefix) == 24 and prefix[:16] == b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR":
        width, height = struct.unpack(">II", prefix[16:24])
        if width * height > MAX_ROUTE_PIXELS:
            raise ValueError(f"Image must contain at most {MAX_ROUTE_PIXELS} pixels.")

    with load_png(source_path) as image:
        pixel_count = image.width * image.height
        if not RESERVED_PIXELS < pixel_count <= MAX_ROUTE_PIXELS:
            raise ValueError(f"Image must contain from 87 through {MAX_ROUTE_PIXELS} pixels.")

        header = parse_bootstrap_header(read_bootstrap_header(image))
        if header["start_index"] >= pixel_count:
            raise ValueError("Header starting pixel lies outside this image.")

        actual_start_index = start_index if start_index is not None else header["start_index"]
        actual_payload_length = length if length is not None else header["payload_length"]
        lsb_count = header["lsb_count"]

        if passphrase is not None and media_id is not None:
            placement_key = derive_placement_key(passphrase, media_id)
            route = generate_pixel_route(
                pixel_count, actual_start_index, placement_key, RESERVED_PIXELS
            )
        else:
            route = [actual_start_index] + [
                idx for idx in range(RESERVED_PIXELS, pixel_count) if idx != actual_start_index
            ]

        payload = extract_payload_bytes(
            image, actual_payload_length, lsb_count, route
        )

        metadata = {
            "start_index": actual_start_index,
            "x": actual_start_index % image.width,
            "y": actual_start_index // image.width,
            "lsb_count": lsb_count,
            "payload_length": actual_payload_length,
            "pixel_count": pixel_count,
            "width": image.width,
            "height": image.height,
        }
        return payload, metadata


def extract_for_testing(image_path, passphrase, media_id):
    """Recover payload bytes for round-trip tests, without authenticity checks.

    Inverse of embed(). Reads the bootstrap header to recover depth, start
    pixel and length, rebuilds the route from the passphrase and media ID, and
    reads the payload back. Says nothing about whether the payload is genuine -
    the signature and hash checks live above this layer.
    """
    payload, _ = extract(image_path, passphrase, media_id)
    return payload

