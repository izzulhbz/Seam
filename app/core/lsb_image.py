
import hashlib
import hmac
import os
import secrets
import struct
import tempfile
import warnings
from pathlib import Path

from PIL import Image

RESERVED_PIXELS = 86
UINT32_MAX = 2**32 - 1
FORMAT_MARKER = b"STGI"
FORMAT_VERSION = 1
BOOTSTRAP_STRUCT = struct.Struct(">4sBB16sII2s")
PLACEMENT_KDF_ITERATIONS = 200_000
PLACEMENT_KEY_BYTES = 32
PLACEMENT_DOMAIN = b"STGI-route-v1\x00"
# Operational limit, not a header field. One-million-pixel route benchmark:
MAX_ROUTE_PIXELS = 1_000_000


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


def build_bootstrap_header(lsb_count, salt, start_index, payload_length):
    
    for name, value, minimum, maximum in (
        ("LSB count", lsb_count, 1, 8),
        ("Starting pixel index", start_index, RESERVED_PIXELS, UINT32_MAX),
        ("Payload byte length", payload_length, 0, UINT32_MAX),
    ):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{name} must be an integer.")
        if not minimum <= value <= maximum:
            raise ValueError(f"{name} must be from {minimum} through {maximum}.")
    if not isinstance(salt, bytes) or len(salt) != 16:
        raise ValueError("Salt must be exactly 16 bytes.")

    return BOOTSTRAP_STRUCT.pack(
        FORMAT_MARKER,
        FORMAT_VERSION,
        lsb_count,
        salt,
        start_index,
        payload_length,
        b"\x00\x00",
    )


def parse_bootstrap_header(header_bytes):
    
    if not isinstance(header_bytes, bytes) or len(header_bytes) != BOOTSTRAP_STRUCT.size:
        raise ValueError("Bootstrap header must be exactly 32 bytes.")

    marker, version, lsb_count, salt, start_index, payload_length, reserved = (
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
        "salt": salt,
        "start_index": start_index,
        "payload_length": payload_length,
    }


def derive_placement_key(passphrase, salt):
    
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("Passphrase must be a nonempty string.")
    if not isinstance(salt, bytes) or len(salt) != 16:
        raise ValueError("Salt must be exactly 16 bytes.")
    try:
        passphrase_bytes = passphrase.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("Passphrase must contain valid UTF-8 text.") from None

    return hashlib.pbkdf2_hmac(
        "sha256", passphrase_bytes, salt, PLACEMENT_KDF_ITERATIONS,
        dklen=PLACEMENT_KEY_BYTES,
    )


def generate_pixel_route(pixel_count, start_index, placement_key):
    
    if isinstance(pixel_count, bool) or not isinstance(pixel_count, int):
        raise ValueError("Pixel count must be an integer.")
    if not RESERVED_PIXELS < pixel_count <= MAX_ROUTE_PIXELS:
        raise ValueError(f"Pixel count must be from 87 through {MAX_ROUTE_PIXELS}.")
    if isinstance(start_index, bool) or not isinstance(start_index, int):
        raise ValueError("Starting pixel index must be an integer.")
    if not RESERVED_PIXELS <= start_index < pixel_count:
        raise ValueError("Starting pixel must be within the image and outside reserved indices 0 through 85.")
    if not isinstance(placement_key, bytes) or len(placement_key) != PLACEMENT_KEY_BYTES:
        raise ValueError("Placement key must be exactly 32 bytes.")

    scored_pixels = [
        (hmac.digest(placement_key, PLACEMENT_DOMAIN + index.to_bytes(4, "big"), "sha256"), index)
        for index in range(RESERVED_PIXELS, pixel_count)
        if index != start_index
    ]
    # Tuple ordering compares the full digest first, then the index on ties.
    scored_pixels.sort()
    route = [start_index]
    route.extend(index for _, index in scored_pixels)
    return route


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


def embed(image_path, data, output_path, *, lsb_count, x, y, passphrase):
    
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
        salt = secrets.token_bytes(16)
        header = build_bootstrap_header(lsb_count, salt, start_index, len(data))
        placement_key = derive_placement_key(passphrase, salt)
        route = generate_pixel_route(image.width * image.height, start_index, placement_key)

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


def extract_for_testing(image_path, passphrase):
    """Recover payload bytes for round-trip tests, without authenticity checks."""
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
        fields = parse_bootstrap_header(read_bootstrap_header(image))
        if fields["start_index"] >= pixel_count:
            raise ValueError("Header starting pixel is outside image bounds.")
        if fields["payload_length"] * 8 > capacity_bits(image, fields["lsb_count"]):
            raise ValueError("Header payload length exceeds image capacity.")

        placement_key = derive_placement_key(passphrase, fields["salt"])
        route = generate_pixel_route(pixel_count, fields["start_index"], placement_key)
        return extract_payload_bytes(image, fields["payload_length"], fields["lsb_count"], route)


def extract(image_path, start_index, length):
    """Read `length` bytes back out of the LSBs from `start_index` on."""
    raise NotImplementedError
