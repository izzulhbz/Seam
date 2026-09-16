"""Focused tests for image encoding functions as they are implemented."""

import os
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import Mock, patch

from PIL import Image

from app.core.lsb_image import (
    build_bootstrap_header,
    capacity_bits,
    derive_placement_key,
    embed,
    embed_bootstrap_header,
    embed_payload_bytes,
    extract_for_testing,
    extract_payload_bytes,
    generate_pixel_route,
    load_png,
    parse_bootstrap_header,
    read_bootstrap_header,
    validate_encoding_settings,
)


def png_chunk(kind, data):
    """Build a checksummed chunk for small, explicit test fixtures."""
    return (
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", zlib.crc32(kind + data))
    )


def png_bytes(bit_depth=8, color_type=2, compressed_data=None, extra_chunks=b""):
    """Build a one-pixel PNG, including genuine 16-bit RGB/RGBA fixtures."""
    channels = {2: 3, 6: 4}[color_type]
    row = b"\x00" + b"\x12" * (channels * (bit_depth // 8))
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, bit_depth, color_type, 0, 0, 0))
        + extra_chunks
        + png_chunk(b"IDAT", zlib.compress(row) if compressed_data is None else compressed_data)
        + png_chunk(b"IEND", b"")
    )


class LoadPngTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "cover.png"

    def test_rgb_pixels_preserved_and_source_not_modified(self):
        pixels = [(0, 1, 255), (17, 128, 32), (254, 253, 252), (50, 60, 70)]
        with Image.new("RGB", (2, 2)) as original:
            original.putdata(pixels)
            original.save(self.path)
        original_bytes = self.path.read_bytes()

        with load_png(str(self.path)) as loaded:
            self.assertEqual(loaded.mode, "RGB")
            self.assertEqual(loaded.size, (2, 2))
            self.assertEqual(list(loaded.getdata()), pixels)
            loaded.putpixel((0, 0), (100, 100, 100))

        self.assertEqual(self.path.read_bytes(), original_bytes)

    def test_rgba_preserves_every_alpha_value_and_hidden_rgb(self):
        pixels = [(alpha, 255 - alpha, 123, alpha) for alpha in range(256)]
        with Image.new("RGBA", (16, 16)) as original:
            original.putdata(pixels)
            original.save(self.path)
        with load_png(self.path) as loaded:
            self.assertEqual(loaded.mode, "RGBA")
            self.assertEqual(loaded.size, (16, 16))
            self.assertEqual(list(loaded.getdata()), pixels)

    def test_source_closed_and_returned_image_remains_usable(self):
        self.path.write_bytes(png_bytes())
        with self.path.open("rb") as source:
            with patch("app.core.lsb_image.open", return_value=source, create=True):
                loaded = load_png(self.path)
            self.addCleanup(loaded.close)
            self.assertTrue(source.closed)
        self.path.unlink()
        self.assertEqual(loaded.getpixel((0, 0)), (18, 18, 18))

    def test_actual_format_matters_not_extension(self):
        with Image.new("RGB", (2, 2)) as original:
            original.save(self.path, format="JPEG")
        with self.assertRaisesRegex(ValueError, "PNG"):
            load_png(self.path)
        renamed = self.path.with_suffix(".dat")
        renamed.write_bytes(png_bytes())
        with load_png(renamed) as loaded:
            self.assertEqual(loaded.mode, "RGB")

    def test_rejects_grayscale_and_palette_modes(self):
        for mode in ("1", "L", "LA", "P", "I;16"):
            with self.subTest(mode=mode):
                with Image.new(mode, (2, 2)) as original:
                    original.save(self.path)
                with self.assertRaisesRegex(ValueError, "8-bit RGB or RGBA"):
                    load_png(self.path)

    def test_rejects_original_16_bit_rgb_and_rgba(self):
        for color_type in (2, 6):
            with self.subTest(color_type=color_type):
                self.path.write_bytes(png_bytes(bit_depth=16, color_type=color_type))
                with self.assertRaisesRegex(ValueError, "8-bit RGB or RGBA"):
                    load_png(self.path)

    def test_rejects_rgb_transparency(self):
        with Image.new("RGB", (2, 2)) as original:
            original.save(self.path, transparency=(0, 0, 0))
        with self.assertRaisesRegex(ValueError, "tRNS"):
            load_png(self.path)

    def test_rejects_animated_png(self):
        with Image.new("RGBA", (2, 2), "red") as first:
            with Image.new("RGBA", (2, 2), "blue") as second:
                first.save(self.path, save_all=True, append_images=[second], duration=100, loop=0)
        with self.assertRaisesRegex(ValueError, "Animated"):
            load_png(self.path)

    def test_rejects_single_frame_apng(self):
        animation = png_chunk(b"acTL", struct.pack(">II", 1, 0))
        animation += png_chunk(b"fcTL", struct.pack(">IIIIIHHBB", 0, 1, 1, 0, 0, 1, 10, 0, 0))
        self.path.write_bytes(png_bytes(extra_chunks=animation))
        with self.assertRaisesRegex(ValueError, "Animated"):
            load_png(self.path)

    def test_rejects_truncated_files(self):
        valid = png_bytes()
        for content in (b"", valid[:8], valid[:30], valid[:-12]):
            with self.subTest(length=len(content)):
                self.path.write_bytes(content)
                with self.assertRaises(ValueError):
                    load_png(self.path)

    def test_rejects_bad_header_and_data_checksums(self):
        valid = png_bytes()
        for offset in (32, len(valid) - 13):
            with self.subTest(offset=offset):
                broken = bytearray(valid)
                broken[offset] ^= 1
                self.path.write_bytes(broken)
                with self.assertRaises(ValueError):
                    load_png(self.path)

    def test_rejects_invalid_pixel_stream_even_with_valid_checksums(self):
        self.path.write_bytes(png_bytes(compressed_data=b"not a zlib stream"))
        with self.assertRaisesRegex(ValueError, "corrupt or incomplete"):
            load_png(self.path)

    def test_missing_file_keeps_filesystem_error(self):
        with self.assertRaises(FileNotFoundError):
            load_png(self.path)

    def test_rejects_pillow_decompression_bomb_warning_and_error(self):
        with Image.new("RGB", (3, 2)) as original:
            original.save(self.path)
        for limit in (4, 2):
            with self.subTest(limit=limit):
                with patch.object(Image, "MAX_IMAGE_PIXELS", limit):
                    with self.assertRaisesRegex(ValueError, "safe loading limit"):
                        load_png(self.path)


class CapacityBitsTests(unittest.TestCase):
    def test_all_eight_lsb_counts_for_rgb_and_rgba(self):
        # 100 pixels leave 14 payload pixels, or 42 RGB channels.
        expected_bits = (42, 84, 126, 168, 210, 252, 294, 336)
        for mode in ("RGB", "RGBA"):
            with Image.new(mode, (10, 10)) as image:
                for lsb_count, expected in enumerate(expected_bits, start=1):
                    with self.subTest(mode=mode, lsb_count=lsb_count):
                        self.assertEqual(capacity_bits(image, lsb_count), expected)

    def test_images_with_no_payload_pixels_have_zero_capacity(self):
        for pixels in (1, 85, 86):
            with Image.new("RGB", (pixels, 1)) as image:
                for lsb_count in range(1, 9):
                    with self.subTest(pixels=pixels, lsb_count=lsb_count):
                        self.assertEqual(capacity_bits(image, lsb_count), 0)

    def test_reserved_pixel_and_complete_byte_boundaries(self):
        # Spare channels in pixel 85 remain reserved, even at eight LSBs.
        cases = ((87, 1, 3, 0), (87, 3, 9, 1), (87, 8, 24, 3),
                 (88, 1, 6, 0), (89, 1, 9, 1))
        for pixels, lsb_count, expected_bits, expected_bytes in cases:
            with self.subTest(pixels=pixels, lsb_count=lsb_count):
                with Image.new("RGBA", (pixels, 1)) as image:
                    bits = capacity_bits(image, lsb_count)
                    self.assertEqual(bits, expected_bits)
                    self.assertEqual(bits // 8, expected_bytes)

    def test_rejects_invalid_lsb_counts(self):
        with Image.new("RGB", (10, 10)) as image:
            for value in (0, -1, 9, 256, True, False, 1.0, 1.5, "2", None):
                with self.subTest(value=value):
                    with self.assertRaisesRegex(ValueError, "LSB count"):
                        capacity_bits(image, value)

    def test_rejects_unsupported_image_modes_and_non_images(self):
        for mode in ("L", "LA", "P", "CMYK"):
            with self.subTest(mode=mode):
                with Image.new(mode, (10, 10)) as image:
                    with self.assertRaisesRegex(ValueError, "RGB or RGBA"):
                        capacity_bits(image, 1)
        for value in (None, "cover.png", b"PNG", (10, 10)):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "RGB or RGBA"):
                    capacity_bits(value, 1)

    def test_does_not_modify_rgba_pixels(self):
        pixels = [(alpha, 255 - alpha, 42, alpha) for alpha in range(256)]
        with Image.new("RGBA", (16, 16)) as image:
            image.putdata(pixels)
            for lsb_count in range(1, 9):
                capacity_bits(image, lsb_count)
            self.assertEqual(list(image.getdata()), pixels)


class ValidateEncodingSettingsTests(unittest.TestCase):
    def test_returns_row_major_pixel_index(self):
        with Image.new("RGB", (10, 10)) as image:
            self.assertEqual(validate_encoding_settings(image, b"hi", 1, 3, 9), 93)
            self.assertEqual(validate_encoding_settings(image, b"hi", 1, 6, 8), 86)
            self.assertEqual(validate_encoding_settings(image, b"hi", 1, 9, 9), 99)

    def test_rejects_reserved_pixels_including_last_one(self):
        with Image.new("RGB", (10, 10)) as image:
            for x, y in ((0, 0), (4, 8), (5, 8)):
                with self.subTest(x=x, y=y):
                    with self.assertRaisesRegex(ValueError, "reserved"):
                        validate_encoding_settings(image, b"", 1, x, y)

    def test_rejects_out_of_bounds_coordinates(self):
        with Image.new("RGB", (10, 10)) as image:
            for x, y in ((-1, 9), (9, -1), (10, 9), (9, 10), (100, 0)):
                with self.subTest(x=x, y=y):
                    with self.assertRaisesRegex(ValueError, "bounds"):
                        validate_encoding_settings(image, b"", 1, x, y)

    def test_rejects_non_integer_and_boolean_coordinates(self):
        with Image.new("RGB", (10, 10)) as image:
            for value in (True, False, 9.0, 9.5, "9", None):
                for x, y in ((value, 9), (9, value)):
                    with self.subTest(x=x, y=y):
                        with self.assertRaisesRegex(ValueError, "must be an integer"):
                            validate_encoding_settings(image, b"", 1, x, y)

    def test_exact_byte_capacity_and_one_byte_over_for_all_lsb_counts(self):
        # Starting at the last pixel still permits use of all 14 eligible pixels.
        for mode in ("RGB", "RGBA"):
            with Image.new(mode, (10, 10)) as image:
                for lsb_count, max_bytes in enumerate((5, 10, 15, 21, 26, 31, 36, 42), 1):
                    with self.subTest(mode=mode, lsb_count=lsb_count):
                        self.assertEqual(
                            validate_encoding_settings(image, b"x" * max_bytes, lsb_count, 9, 9),
                            99,
                        )
                        with self.assertRaisesRegex(ValueError, "capacity"):
                            validate_encoding_settings(image, b"x" * (max_bytes + 1), lsb_count, 9, 9)

    def test_empty_payload_requires_an_eligible_start(self):
        with Image.new("RGB", (87, 1)) as image:
            self.assertEqual(validate_encoding_settings(image, b"", 1, 86, 0), 86)
            with self.assertRaisesRegex(ValueError, "capacity"):
                validate_encoding_settings(image, b"x", 1, 86, 0)
        for pixels in (1, 85, 86):
            with self.subTest(pixels=pixels):
                with Image.new("RGB", (pixels, 1)) as image:
                    with self.assertRaisesRegex(ValueError, "at least 87"):
                        validate_encoding_settings(image, b"", 8, 0, 0)

    def test_final_group_padding_fits_within_capacity(self):
        # One eligible pixel at three LSBs holds nine bits: one byte plus padding.
        with Image.new("RGB", (87, 1)) as image:
            self.assertEqual(validate_encoding_settings(image, b"x", 3, 86, 0), 86)
            with self.assertRaisesRegex(ValueError, "capacity"):
                validate_encoding_settings(image, b"xx", 3, 86, 0)

    def test_utf8_payload_uses_byte_length_not_character_count(self):
        payload = "猫🙂".encode("utf-8")  # Two characters, seven bytes.
        with Image.new("RGB", (10, 10)) as image:
            with self.assertRaisesRegex(ValueError, "capacity"):
                validate_encoding_settings(image, payload, 1, 6, 8)
            self.assertEqual(validate_encoding_settings(image, payload, 2, 6, 8), 86)

    def test_rejects_non_bytes_payloads(self):
        with Image.new("RGB", (10, 10)) as image:
            for data in ("hello", bytearray(b"hello"), memoryview(b"hello"), None, 5):
                with self.subTest(data=data):
                    with self.assertRaisesRegex(ValueError, "Payload must be bytes"):
                        validate_encoding_settings(image, data, 1, 6, 8)

    def test_rejects_invalid_lsb_counts_and_image_modes(self):
        with Image.new("RGB", (10, 10)) as image:
            for lsb_count in (0, 9, True, 1.0, "1"):
                with self.subTest(lsb_count=lsb_count):
                    with self.assertRaisesRegex(ValueError, "LSB count"):
                        validate_encoding_settings(image, b"", lsb_count, 6, 8)
        with Image.new("L", (10, 10)) as image:
            with self.assertRaisesRegex(ValueError, "RGB or RGBA"):
                validate_encoding_settings(image, b"", 1, 6, 8)

    def test_unsigned_32_bit_index_boundaries_without_allocating_large_images(self):
        # Only dimension metadata is needed; avoid allocating a 16 GiB image.
        image = Mock(spec=Image.Image, mode="RGB", width=65536, height=65536)
        self.assertEqual(validate_encoding_settings(image, b"", 1, 65535, 65535), 2**32 - 1)
        image.height = 65537
        with self.assertRaisesRegex(ValueError, "pixel indices.*32-bit"):
            validate_encoding_settings(image, b"", 1, 86, 0)

    def test_unsigned_32_bit_payload_length_boundaries_without_large_allocation(self):
        image = Mock(spec=Image.Image, mode="RGB", width=65536, height=65536)
        # Simulate the byte length without allocating a multi-gigabyte payload.
        with patch("app.core.lsb_image.len", return_value=2**32 - 1, create=True):
            self.assertEqual(validate_encoding_settings(image, b"", 8, 86, 0), 86)
        with patch("app.core.lsb_image.len", return_value=2**32, create=True):
            with self.assertRaisesRegex(ValueError, "byte length.*32-bit"):
                validate_encoding_settings(image, b"", 8, 86, 0)

    def test_does_not_modify_image_or_payload(self):
        payload = b"hello"
        pixels = [(alpha, 255 - alpha, 42, alpha) for alpha in range(256)]
        with Image.new("RGBA", (16, 16)) as image:
            image.putdata(pixels)
            self.assertEqual(validate_encoding_settings(image, payload, 1, 6, 5), 86)
            self.assertEqual(list(image.getdata()), pixels)
            self.assertEqual(payload, b"hello")


class BuildBootstrapHeaderTests(unittest.TestCase):
    def test_exact_header_matches_independent_byte_vector(self):
        header = build_bootstrap_header(3, bytes(range(16)), 0x01020304, 0x05060708)
        # Literal expected bytes ensure field order/endian bugs cannot hide in
        # a round-trip through a parser using the same incorrect struct format.
        expected = bytes.fromhex(
            "53 54 47 49"  # STGI
            " 01 03"  # version, payload LSB count
            " 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f"  # salt
            " 01 02 03 04"  # starting pixel index
            " 05 06 07 08"  # payload byte length
            " 00 00"  # reserved zeros
        )
        self.assertIsInstance(header, bytes)
        self.assertEqual(len(header), 32)
        self.assertEqual(header, expected)

    def test_all_lsb_counts_with_empty_payload(self):
        salt = b"\xff" * 16
        for lsb_count in range(1, 9):
            with self.subTest(lsb_count=lsb_count):
                header = build_bootstrap_header(lsb_count, salt, 86, 0)
                self.assertEqual(header[:5], b"STGI\x01")
                self.assertEqual(header[5], lsb_count)
                self.assertEqual(header[6:22], salt)
                self.assertEqual(header[22:], b"\x00\x00\x00\x56" + b"\x00" * 6)

    def test_unsigned_32_bit_maximum_fields(self):
        header = build_bootstrap_header(8, b"\x00" * 16, 2**32 - 1, 2**32 - 1)
        self.assertEqual(len(header), 32)
        self.assertEqual(header[22:30], b"\xff" * 8)
        self.assertEqual(header[30:], b"\x00\x00")

    def test_rejects_invalid_lsb_counts(self):
        for value in (0, -1, 9, 256, True, False, 1.0, "1", None):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "LSB count"):
                    build_bootstrap_header(value, b"\x00" * 16, 86, 0)

    def test_rejects_wrong_salt_types_and_lengths(self):
        for salt in (b"", b"x" * 15, b"x" * 17, "x" * 16,
                     bytearray(16), memoryview(bytes(16)), None, 16):
            with self.subTest(salt=salt):
                with self.assertRaisesRegex(ValueError, "Salt must be exactly 16 bytes"):
                    build_bootstrap_header(1, salt, 86, 0)

    def test_rejects_reserved_overflow_and_non_integer_start_indices(self):
        for value in (-1, 0, 85, 2**32, True, False, 86.0, "86", None):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "Starting pixel index"):
                    build_bootstrap_header(1, b"\x00" * 16, value, 0)

    def test_rejects_invalid_payload_lengths(self):
        for value in (-1, 2**32, True, False, 0.0, "0", None):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "Payload byte length"):
                    build_bootstrap_header(1, b"\x00" * 16, 86, value)


class ParseBootstrapHeaderTests(unittest.TestCase):
    # Independent fixture: no dependency on the builder or its struct format.
    HEADER = bytes.fromhex(
        "53 54 47 49 01 03"
        " 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f"
        " 01 02 03 04 05 06 07 08 00 00"
    )

    def test_parses_independent_byte_vector(self):
        self.assertEqual(parse_bootstrap_header(self.HEADER), {
            "lsb_count": 3,
            "salt": bytes(range(16)),
            "start_index": 0x01020304,
            "payload_length": 0x05060708,
        })

    def test_builder_round_trip_for_all_lsb_counts_and_field_boundaries(self):
        for lsb_count in range(1, 9):
            for start_index, payload_length, salt in (
                (86, 0, b"\x00" * 16),
                (2**32 - 1, 2**32 - 1, b"\xff" * 16),
            ):
                with self.subTest(lsb_count=lsb_count, start_index=start_index):
                    fields = {
                        "lsb_count": lsb_count,
                        "salt": salt,
                        "start_index": start_index,
                        "payload_length": payload_length,
                    }
                    self.assertEqual(parse_bootstrap_header(build_bootstrap_header(**fields)), fields)

    def test_rejects_truncated_and_overlong_headers(self):
        for length in range(32):
            with self.subTest(length=length):
                with self.assertRaisesRegex(ValueError, "exactly 32 bytes"):
                    parse_bootstrap_header(self.HEADER[:length])
        for extra in (b"\x00", self.HEADER):
            with self.subTest(extra_length=len(extra)):
                with self.assertRaisesRegex(ValueError, "exactly 32 bytes"):
                    parse_bootstrap_header(self.HEADER + extra)

    def test_rejects_non_bytes_inputs(self):
        for value in (None, 32, "x" * 32, bytearray(self.HEADER), memoryview(self.HEADER)):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "exactly 32 bytes"):
                    parse_bootstrap_header(value)

    def test_rejects_wrong_marker(self):
        for marker in (b"stgi", b"\x00" * 4, b"STGJ"):
            with self.subTest(marker=marker):
                with self.assertRaisesRegex(ValueError, "format marker"):
                    parse_bootstrap_header(marker + self.HEADER[4:])

    def test_rejects_unsupported_versions(self):
        for version in (0, 2, 255):
            with self.subTest(version=version):
                header = self.HEADER[:4] + bytes([version]) + self.HEADER[5:]
                with self.assertRaisesRegex(ValueError, "format version"):
                    parse_bootstrap_header(header)

    def test_rejects_invalid_lsb_counts(self):
        for lsb_count in (0, 9, 255):
            with self.subTest(lsb_count=lsb_count):
                header = self.HEADER[:5] + bytes([lsb_count]) + self.HEADER[6:]
                with self.assertRaisesRegex(ValueError, "LSB count"):
                    parse_bootstrap_header(header)

    def test_rejects_every_reserved_start_index(self):
        for start_index in range(86):
            with self.subTest(start_index=start_index):
                header = self.HEADER[:22] + start_index.to_bytes(4, "big") + self.HEADER[26:]
                with self.assertRaisesRegex(ValueError, "starting pixel.*reserved"):
                    parse_bootstrap_header(header)

    def test_rejects_nonzero_reserved_bytes(self):
        for reserved in (b"\x01\x00", b"\x00\x01", b"\xff\xff"):
            with self.subTest(reserved=reserved):
                with self.assertRaisesRegex(ValueError, "Reserved header bytes"):
                    parse_bootstrap_header(self.HEADER[:30] + reserved)


class DerivePlacementKeyTests(unittest.TestCase):
    def test_ascii_reference_vector(self):
        # Synthetic fixtures independently calculated with the PBKDF2 HMAC
        # recurrence (200,000 iterations), then cross-checked against hashlib.
        expected = bytes.fromhex(
            "78c250765d329b36e5bcbf133bf840b491e23d8d0de1c32865d355282e8ab12b"
        )
        key = derive_placement_key("test-passphrase", bytes(range(16)))
        self.assertIsInstance(key, bytes)
        self.assertEqual(len(key), 32)
        self.assertEqual(key, expected)

    def test_utf8_reference_vector_with_surrounding_spaces(self):
        # UTF-8 bytes: 20 e7 8c ab f0 9f 99 82 20.
        expected = bytes.fromhex(
            "fbe9a94ddd6299340a78754d3ec81611ba1c43d5dc117cc7635a6da323a30b3a"
        )
        self.assertEqual(derive_placement_key(" 猫🙂 ", bytes(range(16))), expected)

    def test_same_inputs_repeat_and_different_salt_changes_key(self):
        salt = bytes(range(16))
        key = derive_placement_key("test-passphrase", salt)
        self.assertEqual(derive_placement_key("test-passphrase", salt), key)
        self.assertNotEqual(derive_placement_key("test-passphrase", b"\xff" * 16), key)

    def test_preserves_whitespace_and_passphrase_case(self):
        salt = b"\x00" * 16
        keys = [derive_placement_key(value, salt)
                for value in ("test", " test ", "Test", " ")]
        self.assertEqual(len(set(keys)), 4)
        self.assertTrue(all(len(key) == 32 for key in keys))

    def test_does_not_normalize_unicode(self):
        salt = b"\x00" * 16
        self.assertNotEqual(
            derive_placement_key("caf\u00e9", salt),
            derive_placement_key("cafe\u0301", salt),
        )

    def test_rejects_empty_or_non_string_passphrases(self):
        for value in ("", b"test", bytearray(b"test"), None, 123, True):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "Passphrase must be a nonempty string"):
                    derive_placement_key(value, b"\x00" * 16)

    def test_rejects_invalid_salt_types_and_lengths(self):
        for salt in (b"", b"x" * 15, b"x" * 17, "x" * 16,
                     bytearray(16), memoryview(bytes(16)), None, 16):
            with self.subTest(salt=salt):
                with self.assertRaisesRegex(ValueError, "Salt must be exactly 16 bytes"):
                    derive_placement_key("test-passphrase", salt)

    def test_rejects_unpaired_surrogates_without_exposing_passphrase_in_error(self):
        for passphrase in ("test-secret\ud800", "test-secret\udfff"):
            with self.subTest(surrogate=ord(passphrase[-1])):
                with self.assertRaises(ValueError) as raised:
                    derive_placement_key(passphrase, b"\x00" * 16)
                self.assertEqual(str(raised.exception), "Passphrase must contain valid UTF-8 text.")
                self.assertTrue(raised.exception.__suppress_context__)


class GeneratePixelRouteTests(unittest.TestCase):
    def test_matches_independent_route_vector(self):
        # Fixture calculated with SHA-256's HMAC inner/outer pad construction,
        # then cross-checked with hmac.digest using the agreed domain/index bytes.
        self.assertEqual(
            generate_pixel_route(100, 93, bytes(range(32))),
            [93, 87, 88, 90, 97, 86, 98, 95, 94, 92, 89, 91, 96, 99],
        )

    def test_smallest_image_has_only_the_selected_start(self):
        with patch("app.core.lsb_image.hmac.digest") as score:
            self.assertEqual(generate_pixel_route(87, 86, bytes(32)), [86])
            score.assert_not_called()

    def test_deterministic_complete_route_without_duplicates_or_reserved_pixels(self):
        key = bytes(range(32))
        route = generate_pixel_route(300, 299, key)
        self.assertEqual(route, generate_pixel_route(300, 299, key))
        self.assertEqual(route[0], 299)
        self.assertEqual(len(route), 214)
        self.assertEqual(len(set(route)), len(route))
        self.assertEqual(set(route), set(range(86, 300)))

    def test_changing_key_changes_the_sorted_remainder(self):
        first = generate_pixel_route(100, 93, bytes(range(32)))
        second = generate_pixel_route(100, 93, b"\xff" * 32)
        self.assertEqual(first[0], second[0])
        self.assertNotEqual(first[1:], second[1:])
        self.assertEqual(set(first), set(second))

    def test_changing_start_preserves_relative_order_of_other_pixels(self):
        key = bytes(range(32))
        first = generate_pixel_route(100, 86, key)
        second = generate_pixel_route(100, 99, key)
        self.assertEqual(first[0], 86)
        self.assertEqual(second[0], 99)
        self.assertEqual(
            [index for index in first if index not in (86, 99)],
            [index for index in second if index not in (86, 99)],
        )

    def test_equal_scores_are_ordered_by_pixel_index(self):
        with patch("app.core.lsb_image.hmac.digest", return_value=bytes(32)):
            self.assertEqual(
                generate_pixel_route(100, 93, bytes(32)),
                [93, 86, 87, 88, 89, 90, 91, 92, 94, 95, 96, 97, 98, 99],
            )

    def test_hmac_input_has_exact_domain_and_four_big_endian_index_bytes(self):
        key = bytes(range(32))
        with patch("app.core.lsb_image.hmac.digest", return_value=bytes(32)) as score:
            generate_pixel_route(258, 256, key)
        messages = [call.args[1] for call in score.call_args_list]
        self.assertEqual(len(messages), 171)
        self.assertEqual(messages[0], b"STGI-route-v1\x00\x00\x00\x00\x56")
        self.assertEqual(messages[-1], b"STGI-route-v1\x00\x00\x00\x01\x01")
        self.assertNotIn(b"STGI-route-v1\x00\x00\x00\x01\x00", messages)
        for call in score.call_args_list:
            self.assertEqual(call.args[0], key)
            self.assertEqual(call.args[2], "sha256")

    def test_rejects_invalid_or_oversized_pixel_counts_before_scoring(self):
        with patch("app.core.lsb_image.hmac.digest") as score:
            for value in (-1, 0, 85, 86, 1_000_001, 2**32 + 1, True, False, 100.0, "100", None):
                with self.subTest(value=value):
                    with self.assertRaisesRegex(ValueError, "Pixel count"):
                        generate_pixel_route(value, 86, bytes(32))
            score.assert_not_called()

    def test_rejects_reserved_out_of_bounds_or_non_integer_start(self):
        with patch("app.core.lsb_image.hmac.digest") as score:
            for value in (-1, 0, 85, 100, 2**32, True, False, 86.0, "86", None):
                with self.subTest(value=value):
                    with self.assertRaisesRegex(ValueError, "Starting pixel"):
                        generate_pixel_route(100, value, bytes(32))
            score.assert_not_called()

    def test_rejects_invalid_key_types_and_lengths(self):
        with patch("app.core.lsb_image.hmac.digest") as score:
            for key in (b"", b"x" * 31, b"x" * 33, "x" * 32,
                        bytearray(32), memoryview(bytes(32)), None, 32):
                with self.subTest(key=key):
                    with self.assertRaisesRegex(ValueError, "Placement key must be exactly 32 bytes"):
                        generate_pixel_route(100, 86, key)
            score.assert_not_called()


class EmbedBootstrapHeaderTests(unittest.TestCase):
    HEADER = bytes.fromhex(
        "53 54 47 49 01 03"
        " 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f"
        " 00 00 00 56 00 00 00 00 00 00"
    )

    def test_known_first_pixels_prove_rgb_and_msb_first_order(self):
        with Image.new("RGB", (10, 10), (171, 84, 255)) as image:
            with embed_bootstrap_header(image, self.HEADER) as result:
                # 'S' is 01010011; the next bit is the leading 0 of 'T'.
                self.assertEqual(result.getpixel((0, 0)), (170, 85, 254))  # 010
                self.assertEqual(result.getpixel((1, 0)), (171, 84, 254))  # 100
                self.assertEqual(result.getpixel((2, 0)), (171, 85, 254))  # 110

    def test_exact_bitstream_and_preservation_for_rgb_and_rgba(self):
        expected_bits = "".join(f"{byte:08b}" for byte in self.HEADER)
        for mode in ("RGB", "RGBA"):
            with self.subTest(mode=mode):
                with Image.new(mode, (16, 16)) as image:
                    original = [(index, 255 - index, (index * 7) % 256, index)[:len(mode)]
                                for index in range(256)]
                    image.putdata(original)
                    with embed_bootstrap_header(image, self.HEADER) as result:
                        self.assertIsNot(result, image)
                        self.assertEqual(result.mode, mode)
                        self.assertEqual(result.size, image.size)
                        changed = list(result.getdata())
                        rgb = [value for pixel in changed for value in pixel[:3]]
                        self.assertEqual("".join(str(value % 2) for value in rgb[:256]), expected_bits)
                        for before, after in zip(original, changed):
                            self.assertEqual(tuple(value // 2 for value in before[:3]),
                                             tuple(value // 2 for value in after[:3]))
                            if mode == "RGBA":
                                self.assertEqual(before[3], after[3])
                        self.assertEqual(changed[85][1:], original[85][1:])
                        self.assertEqual(changed[86:], original[86:])
                    self.assertEqual(list(image.getdata()), original)

    def test_header_always_uses_one_lsb_for_all_payload_lsb_counts(self):
        with Image.new("RGB", (10, 10), (240, 240, 240)) as image:
            for lsb_count in range(1, 9):
                with self.subTest(lsb_count=lsb_count):
                    header = self.HEADER[:5] + bytes([lsb_count]) + self.HEADER[6:]
                    with embed_bootstrap_header(image, header) as result:
                        channels = [value for pixel in result.getdata() for value in pixel]
                        self.assertTrue(all(value in (240, 241) for value in channels))
                        self.assertEqual(
                            "".join(str(value % 2) for value in channels[:256]),
                            "".join(f"{byte:08b}" for byte in header),
                        )
                        self.assertEqual(channels[256:], [240] * 44)

    def test_narrow_images_and_exact_header_capacity(self):
        expected_bits = "".join(f"{byte:08b}" for byte in self.HEADER)
        for size in ((1, 86), (86, 1), (2, 43), (7, 13)):
            with self.subTest(size=size):
                with Image.new("RGB", size, (255, 255, 255)) as image:
                    with embed_bootstrap_header(image, self.HEADER) as result:
                        channels = [value for pixel in result.getdata() for value in pixel]
                        self.assertEqual("".join(str(value % 2) for value in channels[:256]), expected_bits)
                        self.assertTrue(all(value == 255 for value in channels[256:]))

    def test_saved_and_reopened_png_preserves_header_and_original_file(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "original.png"
            output = Path(directory) / "header.png"
            with Image.new("RGBA", (10, 10), (101, 202, 255, 37)) as image:
                image.save(source)
            original_bytes = source.read_bytes()
            with load_png(source) as image:
                with embed_bootstrap_header(image, self.HEADER) as result:
                    result.save(output, format="PNG")
            with load_png(output) as reopened:
                pixels = list(reopened.getdata())
                bits = "".join(str(value % 2) for pixel in pixels for value in pixel[:3])[:256]
                self.assertEqual(int(bits, 2).to_bytes(32, "big"), self.HEADER)
                self.assertTrue(all(pixel[3] == 37 for pixel in pixels))
            self.assertEqual(source.read_bytes(), original_bytes)

    def test_rejects_too_small_images_before_copying(self):
        for size in ((0, 0), (1, 1), (5, 17)):
            with self.subTest(size=size):
                with Image.new("RGB", size) as image:
                    with patch.object(image, "copy") as copy:
                        with self.assertRaisesRegex(ValueError, "at least 86 pixels"):
                            embed_bootstrap_header(image, self.HEADER)
                        copy.assert_not_called()

    def test_rejects_unsupported_modes_and_non_images(self):
        for mode in ("L", "LA", "P", "CMYK"):
            with self.subTest(mode=mode):
                with Image.new(mode, (10, 10)) as image:
                    with self.assertRaisesRegex(ValueError, "RGB or RGBA"):
                        embed_bootstrap_header(image, self.HEADER)
        for value in (None, "cover.png", (10, 10)):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "RGB or RGBA"):
                    embed_bootstrap_header(value, self.HEADER)

    def test_rejects_invalid_headers_before_copying_or_modifying_image(self):
        invalid_headers = (
            self.HEADER[:-1], self.HEADER + b"\x00", bytearray(self.HEADER),
            b"BAD!" + self.HEADER[4:], self.HEADER[:4] + b"\x02" + self.HEADER[5:],
            self.HEADER[:5] + b"\x00" + self.HEADER[6:],
            self.HEADER[:22] + b"\x00\x00\x00\x55" + self.HEADER[26:],
            self.HEADER[:-1] + b"\x01",
        )
        with Image.new("RGB", (10, 10), (123, 45, 67)) as image:
            before = image.tobytes()
            with patch.object(image, "copy") as copy:
                for header in invalid_headers:
                    with self.subTest(header=header):
                        with self.assertRaises(ValueError):
                            embed_bootstrap_header(image, header)
                copy.assert_not_called()
            self.assertEqual(image.tobytes(), before)


class ReadBootstrapHeaderTests(unittest.TestCase):
    def test_independent_pixel_fixtures_cover_all_byte_values_and_row_boundaries(self):
        # Construct the image directly, without the production header writer.
        for mode in ("RGB", "RGBA"):
            for size in ((1, 86), (86, 1), (7, 13), (16, 16)):
                for first_byte in range(0, 256, 32):
                    with self.subTest(mode=mode, size=size, first_byte=first_byte):
                        expected = bytes(range(first_byte, first_byte + 32))
                        bit_string = "".join(f"{value:08b}" for value in expected)
                        channels = [240 + int(bit) for bit in bit_string]
                        channels.extend([255] * (size[0] * size[1] * 3 - 256))
                        pixels = [tuple(channels[offset:offset + 3])
                                  for offset in range(0, len(channels), 3)]
                        if mode == "RGBA":
                            pixels = [pixel + (index % 256,) for index, pixel in enumerate(pixels)]
                        with Image.new(mode, size) as image:
                            image.putdata(pixels)
                            before = image.tobytes()
                            actual = read_bootstrap_header(image)
                            self.assertIsInstance(actual, bytes)
                            self.assertEqual(actual, expected)
                            self.assertEqual(image.tobytes(), before)

    def test_writer_reader_round_trip_for_all_payload_lsb_counts(self):
        for mode in ("RGB", "RGBA"):
            with Image.new(mode, (10, 10)) as image:
                for lsb_count in range(1, 9):
                    with self.subTest(mode=mode, lsb_count=lsb_count):
                        expected = build_bootstrap_header(lsb_count, bytes(range(16)), 93, 1)
                        with embed_bootstrap_header(image, expected) as encoded:
                            recovered = read_bootstrap_header(encoded)
                            self.assertEqual(recovered, expected)
                            self.assertEqual(parse_bootstrap_header(recovered), {
                                "lsb_count": lsb_count,
                                "salt": bytes(range(16)),
                                "start_index": 93,
                                "payload_length": 1,
                            })

    def test_read_after_saving_and_reopening_png(self):
        expected = build_bootstrap_header(8, bytes(range(16)), 86, 3)
        with tempfile.TemporaryDirectory() as directory:
            for mode in ("RGB", "RGBA"):
                with self.subTest(mode=mode):
                    path = Path(directory) / f"header-{mode}.png"
                    with Image.new(mode, (10, 10)) as image:
                        with embed_bootstrap_header(image, expected) as encoded:
                            encoded.save(path, format="PNG")
                    before = path.read_bytes()
                    with load_png(path) as reopened:
                        self.assertEqual(read_bootstrap_header(reopened), expected)
                    self.assertEqual(path.read_bytes(), before)

    def test_ignores_alpha_unused_channels_and_rgb_upper_bits(self):
        expected = build_bootstrap_header(1, bytes(range(16)), 86, 0)
        with Image.new("RGBA", (10, 10)) as image:
            with embed_bootstrap_header(image, expected) as encoded:
                changed = []
                for index, pixel in enumerate(encoded.getdata()):
                    # Change all RGB upper bits and every alpha value.
                    rgb = tuple(value ^ 0xFE for value in pixel[:3])
                    if index == 85:
                        rgb = (rgb[0], 123, 45)
                    elif index >= 86:
                        rgb = (255, 123, 77)
                    changed.append(rgb + (255 - pixel[3],))
                encoded.putdata(changed)
                self.assertEqual(read_bootstrap_header(encoded), expected)
                self.assertEqual(list(encoded.getdata()), changed)

    def test_returns_malformed_header_bytes_for_separate_validation(self):
        with Image.new("RGB", (10, 10), (0, 0, 0)) as image:
            recovered = read_bootstrap_header(image)
            self.assertEqual(recovered, bytes(32))
            with self.assertRaisesRegex(ValueError, "format marker"):
                parse_bootstrap_header(recovered)

    def test_rejects_too_small_images_before_reading_pixels(self):
        for size in ((0, 0), (1, 1), (5, 17)):
            with self.subTest(size=size):
                with Image.new("RGB", size) as image:
                    with patch.object(image, "load") as load:
                        with self.assertRaisesRegex(ValueError, "at least 86 pixels"):
                            read_bootstrap_header(image)
                        load.assert_not_called()

    def test_rejects_unsupported_modes_and_non_images(self):
        for mode in ("1", "L", "LA", "P", "CMYK"):
            with self.subTest(mode=mode):
                with Image.new(mode, (10, 10)) as image:
                    with self.assertRaisesRegex(ValueError, "RGB or RGBA"):
                        read_bootstrap_header(image)
        for value in (None, "cover.png", bytes(32), (10, 10)):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "RGB or RGBA"):
                    read_bootstrap_header(value)


class EmbedPayloadBytesTests(unittest.TestCase):
    ROUTE = [99, 86, 98, 87, 97, 88, 96, 89, 95, 90, 94, 91, 93, 92]

    def test_exact_pixels_for_all_lsb_counts_and_modes(self):
        data = b"\x96\x3d\xa5\x00\xff"
        bits = "".join(f"{value:08b}" for value in data)
        for mode in ("RGB", "RGBA"):
            for lsb_count in range(1, 9):
                with self.subTest(mode=mode, lsb_count=lsb_count):
                    original = [(index, 255 - index, (index * 7) % 256, (index * 17) % 256)[:len(mode)]
                                for index in range(100)]
                    expected = [list(pixel) for pixel in original]
                    groups = [bits[offset:offset + lsb_count].ljust(lsb_count, "0")
                              for offset in range(0, len(bits), lsb_count)]
                    # Independent reference uses strings and arithmetic, rather
                    # than the production bit-buffer and mask operations.
                    for position, group in enumerate(groups):
                        index = self.ROUTE[position // 3]
                        channel = position % 3
                        old = original[index][channel]
                        expected[index][channel] = (old // 2**lsb_count) * 2**lsb_count + int(group, 2)
                    with Image.new(mode, (10, 10)) as image:
                        image.putdata(original)
                        route = self.ROUTE.copy()
                        with embed_payload_bytes(image, data, lsb_count, route) as result:
                            self.assertIsNot(result, image)
                            self.assertEqual(result.mode, mode)
                            self.assertEqual(result.size, image.size)
                            self.assertEqual(list(result.getdata()), [tuple(pixel) for pixel in expected])
                        self.assertEqual(list(image.getdata()), original)
                        self.assertEqual(route, self.ROUTE)

    def test_three_lsb_known_groups_and_right_padding(self):
        with Image.new("RGBA", (10, 10), (0xF9, 0x92, 0xAF, 0)) as image:
            with embed_payload_bytes(image, b"\xb2", 3, self.ROUTE) as result:
                # 10110010 becomes 101, 100, 100 (last group padded on right).
                self.assertEqual(result.getpixel((9, 9)), (0xFD, 0x94, 0xAC, 0))
                self.assertEqual(result.getpixel((6, 8)), image.getpixel((6, 8)))

    def test_stops_mid_pixel_and_preserves_unused_channels(self):
        with Image.new("RGBA", (10, 10), (255, 255, 255, 123)) as image:
            for lsb_count, expected in ((8, (0xB2, 255, 255, 123)),
                                        (4, (0xFB, 0xF2, 255, 123))):
                with self.subTest(lsb_count=lsb_count):
                    with embed_payload_bytes(image, b"\xb2", lsb_count, self.ROUTE) as result:
                        self.assertEqual(result.getpixel((9, 9)), expected)
                        self.assertEqual(list(result.getdata())[:99], list(image.getdata())[:99])

    def test_preserves_existing_header_and_all_alpha_values(self):
        route = generate_pixel_route(256, 255, bytes(range(32)))
        with Image.new("RGBA", (16, 16)) as image:
            image.putdata([(index, 42, 253, index) for index in range(256)])
            for lsb_count in range(1, 9):
                with self.subTest(lsb_count=lsb_count):
                    header = build_bootstrap_header(lsb_count, bytes(16), 255, 5)
                    with embed_bootstrap_header(image, header) as with_header:
                        before = list(with_header.getdata())
                        with embed_payload_bytes(with_header, b"hello", lsb_count, route) as result:
                            self.assertEqual(read_bootstrap_header(result), header)
                            self.assertEqual(list(result.getdata())[:86], before[:86])
                            self.assertEqual(list(result.getchannel("A").getdata()), list(range(256)))

    def test_utf8_and_binary_payload_survive_png_save_and_reopen(self):
        data = "你好, 🙂".encode("utf-8") + b"\x00\xff"
        route = generate_pixel_route(400, 399, bytes(range(32)))
        with tempfile.TemporaryDirectory() as directory:
            for mode in ("RGB", "RGBA"):
                for lsb_count in range(1, 9):
                    with self.subTest(mode=mode, lsb_count=lsb_count):
                        path = Path(directory) / f"payload-{mode}-{lsb_count}.png"
                        with Image.new(mode, (20, 20)) as image:
                            with embed_payload_bytes(image, data, lsb_count, route) as result:
                                result.save(path, format="PNG")
                        with load_png(path) as reopened:
                            # Test-only inspection, not the production extractor.
                            pixels = list(reopened.getdata())
                            bits = "".join(f"{value % 2**lsb_count:0{lsb_count}b}"
                                           for index in route for value in pixels[index][:3])
                            recovered = bytes(int(bits[offset:offset + 8], 2)
                                              for offset in range(0, len(data) * 8, 8))
                            self.assertEqual(recovered, data)

    def test_exact_capacity_and_one_byte_over_for_all_lsb_counts(self):
        with Image.new("RGB", (10, 10)) as image:
            for lsb_count, limit in enumerate((5, 10, 15, 21, 26, 31, 36, 42), 1):
                with self.subTest(lsb_count=lsb_count):
                    with embed_payload_bytes(image, b"\xff" * limit, lsb_count, self.ROUTE) as result:
                        self.assertEqual(result.size, image.size)
                    with patch.object(image, "copy") as copy:
                        with self.assertRaisesRegex(ValueError, "capacity"):
                            embed_payload_bytes(image, b"\xff" * (limit + 1), lsb_count, self.ROUTE)
                        copy.assert_not_called()

    def test_empty_payload_returns_unchanged_independent_copy(self):
        with Image.new("RGBA", (10, 10), (123, 45, 67, 89)) as image:
            with embed_payload_bytes(image, b"", 8, tuple(self.ROUTE)) as result:
                self.assertIsNot(result, image)
                self.assertEqual(result.tobytes(), image.tobytes())

    def test_rejects_incomplete_or_wrong_type_routes(self):
        bad_routes = ([], self.ROUTE[:-1], self.ROUTE + [86], set(self.ROUTE),
                      iter(self.ROUTE), "route", None)
        with Image.new("RGB", (10, 10)) as image:
            with patch.object(image, "copy") as copy:
                for route in bad_routes:
                    with self.subTest(route=route):
                        with self.assertRaisesRegex(ValueError, "complete list or tuple"):
                            embed_payload_bytes(image, b"", 1, route)
                copy.assert_not_called()

    def test_rejects_invalid_entries_even_in_unused_route_tail(self):
        with Image.new("RGB", (10, 10)) as image:
            before = image.tobytes()
            with patch.object(image, "copy") as copy:
                for index in (99, 85, -1, 100, True, 92.0, "92", None):
                    with self.subTest(index=index):
                        route = self.ROUTE[:-1] + [index]
                        with self.assertRaises(ValueError):
                            embed_payload_bytes(image, b"x", 8, route)
                copy.assert_not_called()
            self.assertEqual(image.tobytes(), before)

    def test_rejects_invalid_payloads_lsb_counts_and_images(self):
        with Image.new("RGB", (10, 10)) as image:
            for data in ("hello", bytearray(b"hello"), memoryview(b"hello"), None, 5):
                with self.subTest(data=data):
                    with self.assertRaisesRegex(ValueError, "Payload must be bytes"):
                        embed_payload_bytes(image, data, 1, self.ROUTE)
            for lsb_count in (0, 9, True, 1.0, "1"):
                with self.subTest(lsb_count=lsb_count):
                    with self.assertRaisesRegex(ValueError, "LSB count"):
                        embed_payload_bytes(image, b"", lsb_count, self.ROUTE)
        with Image.new("L", (10, 10)) as image:
            with self.assertRaisesRegex(ValueError, "RGB or RGBA"):
                embed_payload_bytes(image, b"", 1, self.ROUTE)
        with self.assertRaisesRegex(ValueError, "RGB or RGBA"):
            embed_payload_bytes(None, b"", 1, self.ROUTE)

    def test_rejects_images_outside_operational_pixel_limits(self):
        for pixel_count in (86, 1_000_001):
            with self.subTest(pixel_count=pixel_count):
                image = Mock(spec=Image.Image, mode="RGB", width=pixel_count, height=1)
                with self.assertRaisesRegex(ValueError, "87 through 1000000"):
                    embed_payload_bytes(image, b"", 1, [])
                image.copy.assert_not_called()


class ExtractPayloadBytesTests(unittest.TestCase):
    ROUTE = [99, 86, 98, 87, 97, 88, 96, 89, 95, 90, 94, 91, 93, 92]

    def test_independent_pixel_fixtures_for_every_byte_and_lsb_count(self):
        expected = bytes(range(256))
        bits = "".join(f"{value:08b}" for value in expected)
        route = list(reversed(range(86, 900)))
        for mode in ("RGB", "RGBA"):
            for lsb_count in range(1, 9):
                with self.subTest(mode=mode, lsb_count=lsb_count):
                    pixels = [list((123, 45, 255, index % 256)[:len(mode)]) for index in range(900)]
                    groups = [bits[offset:offset + lsb_count].ljust(lsb_count, "0")
                              for offset in range(0, len(bits), lsb_count)]
                    for position, group in enumerate(groups):
                        pixel = pixels[route[position // 3]]
                        channel = position % 3
                        pixel[channel] = (pixel[channel] // 2**lsb_count) * 2**lsb_count + int(group, 2)
                    with Image.new(mode, (30, 30)) as image:
                        image.putdata([tuple(pixel) for pixel in pixels])
                        before = image.tobytes()
                        actual = extract_payload_bytes(image, len(expected), lsb_count, route)
                        self.assertIsInstance(actual, bytes)
                        self.assertEqual(actual, expected)
                        self.assertEqual(image.tobytes(), before)
        self.assertEqual(route, list(reversed(range(86, 900))))

    def test_known_three_lsb_groups_discard_right_padding(self):
        with Image.new("RGBA", (10, 10), (255, 255, 255, 0)) as image:
            for last_channel in (0xAC, 0xAD):
                with self.subTest(last_channel=last_channel):
                    # 101, 100, 10x: the final padding bit is not payload.
                    image.putpixel((9, 9), (0xFD, 0x94, last_channel, 123))
                    self.assertEqual(extract_payload_bytes(image, 1, 3, self.ROUTE), b"\xb2")

    def test_stops_mid_pixel_and_ignores_later_pixels(self):
        with Image.new("RGBA", (10, 10), (255, 255, 255, 0)) as image:
            for lsb_count, pixel in ((8, (0xB2, 255, 255, 0)),
                                     (4, (0xFB, 0xF2, 255, 0))):
                with self.subTest(lsb_count=lsb_count):
                    image.putpixel((9, 9), pixel)
                    self.assertEqual(extract_payload_bytes(image, 1, lsb_count, self.ROUTE), b"\xb2")

    def test_saved_png_round_trip_with_header_utf8_and_binary_data(self):
        expected = "你好, 🙂".encode("utf-8") + b"\x00\xff" + bytes(range(16))
        salt = bytes(range(16))
        key = derive_placement_key("test-round-trip", salt)
        route = generate_pixel_route(400, 399, key)
        with tempfile.TemporaryDirectory() as directory:
            for mode in ("RGB", "RGBA"):
                for lsb_count in range(1, 9):
                    with self.subTest(mode=mode, lsb_count=lsb_count):
                        header = build_bootstrap_header(lsb_count, salt, 399, len(expected))
                        path = Path(directory) / f"round-trip-{mode}-{lsb_count}.png"
                        with Image.new(mode, (20, 20)) as image:
                            original = [(123, 45, 67, index % 256)[:len(mode)] for index in range(400)]
                            image.putdata(original)
                            with embed_bootstrap_header(image, header) as with_header:
                                with embed_payload_bytes(with_header, expected, lsb_count, route) as encoded:
                                    encoded.save(path, format="PNG")
                        with load_png(path) as reopened:
                            fields = parse_bootstrap_header(read_bootstrap_header(reopened))
                            recovered_key = derive_placement_key("test-round-trip", fields["salt"])
                            recovered_route = generate_pixel_route(400, fields["start_index"], recovered_key)
                            self.assertEqual(extract_payload_bytes(
                                reopened, fields["payload_length"], fields["lsb_count"], recovered_route,
                            ), expected)
                            if mode == "RGBA":
                                self.assertEqual([pixel[3] for pixel in reopened.getdata()],
                                                 [pixel[3] for pixel in original])

    def test_empty_payload_validates_route_without_reading_pixels(self):
        with Image.new("RGB", (10, 10)) as image:
            with patch.object(image, "load") as load:
                self.assertEqual(extract_payload_bytes(image, 0, 8, tuple(self.ROUTE)), b"")
                with self.assertRaisesRegex(ValueError, "repeated"):
                    extract_payload_bytes(image, 0, 8, self.ROUTE[:-1] + [99])
                load.assert_not_called()

    def test_exact_capacity_and_one_byte_over_for_all_lsb_counts(self):
        with Image.new("RGB", (10, 10), (255, 255, 255)) as image:
            for lsb_count, limit in enumerate((5, 10, 15, 21, 26, 31, 36, 42), 1):
                with self.subTest(lsb_count=lsb_count):
                    self.assertEqual(extract_payload_bytes(image, limit, lsb_count, self.ROUTE),
                                     b"\xff" * limit)
                    with patch.object(image, "load") as load:
                        with patch("app.core.lsb_image.bytearray", create=True) as allocate:
                            with self.assertRaisesRegex(ValueError, "capacity"):
                                extract_payload_bytes(image, limit + 1, lsb_count, self.ROUTE)
                            allocate.assert_not_called()
                        load.assert_not_called()

    def test_rejects_invalid_lengths_before_allocation_or_pixel_reads(self):
        with Image.new("RGB", (10, 10)) as image:
            with patch.object(image, "load") as load:
                with patch("app.core.lsb_image.bytearray", create=True) as allocate:
                    for length in (-1, 2**32, True, False, 1.0, "1", None):
                        with self.subTest(length=length):
                            with self.assertRaisesRegex(ValueError, "Payload byte length"):
                                extract_payload_bytes(image, length, 1, self.ROUTE)
                    # Structurally valid header, impossible length for this image.
                    fields = parse_bootstrap_header(build_bootstrap_header(1, bytes(16), 99, 2**32 - 1))
                    with self.assertRaisesRegex(ValueError, "capacity"):
                        extract_payload_bytes(image, fields["payload_length"], 1, self.ROUTE)
                    allocate.assert_not_called()
                load.assert_not_called()

    def test_rejects_incomplete_wrong_type_and_invalid_route_entries(self):
        bad_routes = [[], self.ROUTE[:-1], self.ROUTE + [86], set(self.ROUTE), iter(self.ROUTE), None]
        bad_routes.extend(self.ROUTE[:-1] + [index]
                          for index in (99, 85, -1, 100, True, 92.0, "92", None))
        with Image.new("RGB", (10, 10)) as image:
            with patch.object(image, "load") as load:
                with patch("app.core.lsb_image.bytearray", create=True) as allocate:
                    for route in bad_routes:
                        with self.subTest(route=route):
                            with self.assertRaises(ValueError):
                                extract_payload_bytes(image, 1, 8, route)
                    allocate.assert_not_called()
                load.assert_not_called()

    def test_rejects_invalid_lsb_counts_and_images(self):
        with Image.new("RGB", (10, 10)) as image:
            for lsb_count in (0, 9, True, 1.0, "1"):
                with self.subTest(lsb_count=lsb_count):
                    with self.assertRaisesRegex(ValueError, "LSB count"):
                        extract_payload_bytes(image, 0, lsb_count, self.ROUTE)
        with Image.new("L", (10, 10)) as image:
            with self.assertRaisesRegex(ValueError, "RGB or RGBA"):
                extract_payload_bytes(image, 0, 1, self.ROUTE)
        with self.assertRaisesRegex(ValueError, "RGB or RGBA"):
            extract_payload_bytes(None, 0, 1, self.ROUTE)

    def test_rejects_images_outside_operational_pixel_limits(self):
        for pixel_count in (86, 1_000_001):
            with self.subTest(pixel_count=pixel_count):
                image = Mock(spec=Image.Image, mode="RGB", width=pixel_count, height=1)
                with self.assertRaisesRegex(ValueError, "87 through 1000000"):
                    extract_payload_bytes(image, 0, 1, [])
                image.load.assert_not_called()


class EmbedCoordinatorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.source = self.directory / "cover.png"
        self.output = self.directory / "encoded.png"
        with Image.new("RGBA", (20, 20)) as image:
            image.putdata([(index % 256, (index * 7) % 256, 123, index % 256)
                           for index in range(400)])
            image.save(self.source)
        self.original_bytes = self.source.read_bytes()

    def encode(self, **overrides):
        options = dict(image_path=self.source, data=b"hello", output_path=self.output,
                       lsb_count=1, x=19, y=19, passphrase="test-coordinator-secret")
        options.update(overrides)
        return embed(**options)

    def test_full_saved_round_trip_for_all_lsb_counts_and_modes(self):
        payload = "Hello, 世界 🙂".encode("utf-8") + b"\x00\xff"
        for mode in ("RGB", "RGBA"):
            with Image.new(mode, (20, 20)) as original:
                original.putdata([(index % 256, 42, 253, index % 256)[:len(mode)]
                                  for index in range(400)])
                source = self.directory / f"cover-{mode}.png"
                original.save(source)
            original_bytes = source.read_bytes()
            for lsb_count in range(1, 9):
                with self.subTest(mode=mode, lsb_count=lsb_count):
                    destination = self.directory / f"encoded-{mode}-{lsb_count}.PNG"
                    returned = self.encode(image_path=str(source), data=payload,
                                           output_path=str(destination), lsb_count=lsb_count)
                    self.assertEqual(returned, destination)
                    self.assertIsInstance(returned, Path)
                    self.assertEqual(source.read_bytes(), original_bytes)
                    self.assertEqual(destination.read_bytes()[:8], b"\x89PNG\r\n\x1a\n")
                    with load_png(destination) as result:
                        fields = parse_bootstrap_header(read_bootstrap_header(result))
                        self.assertEqual(fields["start_index"], 399)
                        self.assertEqual(fields["lsb_count"], lsb_count)
                        self.assertEqual(fields["payload_length"], len(payload))
                        key = derive_placement_key("test-coordinator-secret", fields["salt"])
                        route = generate_pixel_route(400, fields["start_index"], key)
                        self.assertEqual(extract_payload_bytes(result, len(payload), lsb_count, route), payload)
                        if mode == "RGBA":
                            self.assertEqual([pixel[3] for pixel in result.getdata()],
                                             [index % 256 for index in range(400)])
                    self.assertNotIn(b"test-coordinator-secret", destination.read_bytes())
        self.assertEqual(list(self.directory.glob(".stego-*")), [])

    def test_each_encoding_has_a_fresh_salt(self):
        salts = []
        for index in range(2):
            output = self.directory / f"salt-{index}.png"
            self.encode(output_path=output)
            with load_png(output) as image:
                salt = parse_bootstrap_header(read_bootstrap_header(image))["salt"]
                self.assertEqual(len(salt), 16)
                salts.append(salt)
        self.assertNotEqual(salts[0], salts[1])

    def test_empty_payload_on_smallest_eligible_image(self):
        with Image.new("RGB", (87, 1), (123, 45, 67)) as image:
            image.save(self.source)
        original_bytes = self.source.read_bytes()
        self.encode(data=b"", x=86, y=0)
        with load_png(self.output) as result:
            fields = parse_bootstrap_header(read_bootstrap_header(result))
            self.assertEqual(fields["payload_length"], 0)
            self.assertEqual(fields["start_index"], 86)
            self.assertEqual(result.getpixel((86, 0)), (123, 45, 67))
        self.assertEqual(self.source.read_bytes(), original_bytes)

    def test_invalid_settings_leave_no_output_and_preserve_source(self):
        for overrides in ({"x": 0, "y": 0}, {"x": 20}, {"y": -1}, {"x": True},
                          {"lsb_count": 9}, {"data": "hello"}, {"data": b"x" * 118},
                          {"passphrase": ""}, {"passphrase": "bad\ud800"}):
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValueError):
                    self.encode(**overrides)
                self.assertFalse(self.output.exists())
                self.assertEqual(self.source.read_bytes(), self.original_bytes)
                self.assertEqual(list(self.directory.glob(".stego-*")), [])

    def test_rejects_source_path_and_symlink_or_hard_link_alias(self):
        symbolic = self.directory / "symbolic.png"
        symbolic.symlink_to(self.source)
        hard_link = self.directory / "hard-link.png"
        os.link(self.source, hard_link)
        for output in (self.source, symbolic, hard_link):
            with self.subTest(output=output):
                with self.assertRaises((ValueError, FileExistsError)):
                    self.encode(output_path=output)
                self.assertEqual(self.source.read_bytes(), self.original_bytes)
                self.assertEqual(output.read_bytes(), self.original_bytes)

    def test_rejects_existing_output_and_dangling_symlink(self):
        self.output.write_bytes(b"existing output")
        with self.assertRaises(FileExistsError):
            self.encode()
        self.assertEqual(self.output.read_bytes(), b"existing output")
        dangling = self.directory / "dangling.png"
        target = self.directory / "missing.png"
        dangling.symlink_to(target)
        with self.assertRaises(FileExistsError):
            self.encode(output_path=dangling)
        self.assertTrue(dangling.is_symlink())
        self.assertFalse(target.exists())

    def test_rejects_bad_extension_missing_directory_and_missing_source(self):
        for output in (self.directory / "encoded.jpg", self.directory / "encoded"):
            with self.subTest(output=output):
                with self.assertRaisesRegex(ValueError, ".png extension"):
                    self.encode(output_path=output)
                self.assertFalse(output.exists())
        with self.assertRaises(FileNotFoundError):
            self.encode(output_path=self.directory / "missing-dir" / "encoded.png")
        with self.assertRaises(FileNotFoundError):
            self.encode(image_path=self.directory / "missing-source.png")
        self.assertFalse(self.output.exists())
        self.assertEqual(self.source.read_bytes(), self.original_bytes)

    def test_rejects_oversized_dimensions_before_loading_pixels(self):
        large = self.directory / "large.png"
        # Valid IHDR dimensions suffice to test rejection before pixel decoding.
        large.write_bytes(b"\x89PNG\r\n\x1a\n" + png_chunk(
            b"IHDR", struct.pack(">IIBBBBB", 1_000_001, 1, 8, 2, 0, 0, 0)))
        with patch("app.core.lsb_image.load_png") as load:
            with self.assertRaisesRegex(ValueError, "at most 1000000"):
                self.encode(image_path=large)
            load.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_invalid_source_is_rejected_without_output(self):
        invalid = self.directory / "invalid.png"
        invalid.write_bytes(b"not a PNG")
        with self.assertRaises(ValueError):
            self.encode(image_path=invalid)
        self.assertFalse(self.output.exists())
        self.assertEqual(invalid.read_bytes(), b"not a PNG")

    def test_save_failure_removes_partial_temporary_file(self):
        def fail_save(image, file, **options):
            file.write(b"partial PNG")
            raise OSError("simulated save failure")

        with patch.object(Image.Image, "save", autospec=True, side_effect=fail_save):
            with self.assertRaisesRegex(OSError, "simulated save failure"):
                self.encode()
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.directory.glob(".stego-*")), [])
        self.assertEqual(self.source.read_bytes(), self.original_bytes)

    def test_publish_failure_removes_temporary_file(self):
        with patch("app.core.lsb_image.os.link", side_effect=OSError("simulated publish failure")):
            with self.assertRaisesRegex(OSError, "simulated publish failure"):
                self.encode()
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.directory.glob(".stego-*")), [])
        self.assertEqual(self.source.read_bytes(), self.original_bytes)

    def test_output_created_during_encoding_is_not_overwritten(self):
        real_link = os.link

        def publish_after_collision(source, destination):
            Path(destination).write_bytes(b"concurrent output")
            real_link(source, destination)

        with patch("app.core.lsb_image.os.link", side_effect=publish_after_collision):
            with self.assertRaises(FileExistsError):
                self.encode()
        self.assertEqual(self.output.read_bytes(), b"concurrent output")
        self.assertEqual(list(self.directory.glob(".stego-*")), [])
        self.assertEqual(self.source.read_bytes(), self.original_bytes)


class ExtractForTestingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.source = self.directory / "cover.png"
        self.encoded = self.directory / "encoded.png"
        with Image.new("RGB", (10, 10), (123, 45, 67)) as image:
            image.save(self.source)

    def write_header_fixture(self, header):
        # Direct fixture construction also permits deliberately malformed headers.
        bits = "".join(f"{byte:08b}" for byte in header)
        channels = [int(bit) for bit in bits] + [0] * (300 - len(bits))
        with Image.new("RGB", (10, 10)) as image:
            image.putdata([tuple(channels[offset:offset + 3]) for offset in range(0, 300, 3)])
            image.save(self.encoded)

    def test_complete_round_trip_all_lsb_counts_modes_utf8_and_binary(self):
        payload = "Hello, 世界 🙂".encode("utf-8") + bytes(range(256))
        for mode in ("RGB", "RGBA"):
            with Image.new(mode, (30, 30)) as image:
                image.putdata([(index % 256, 42, 253, index % 256)[:len(mode)]
                               for index in range(900)])
                source = self.directory / f"source-{mode}.png"
                image.save(source)
            source_bytes = source.read_bytes()
            for lsb_count in range(1, 9):
                with self.subTest(mode=mode, lsb_count=lsb_count):
                    output = self.directory / f"output-{mode}-{lsb_count}.png"
                    embed(source, payload, output, lsb_count=lsb_count, x=29, y=29,
                          passphrase=" 测试🙂 ")
                    encoded_bytes = output.read_bytes()
                    files_before = set(self.directory.iterdir())
                    actual = extract_for_testing(str(output), " 测试🙂 ")
                    self.assertIsInstance(actual, bytes)
                    self.assertEqual(actual, payload)
                    self.assertEqual(output.read_bytes(), encoded_bytes)
                    self.assertEqual(source.read_bytes(), source_bytes)
                    self.assertEqual(set(self.directory.iterdir()), files_before)

    def test_empty_payload_on_smallest_eligible_image(self):
        with Image.new("RGBA", (87, 1), (12, 34, 56, 78)) as image:
            image.save(self.source)
        embed(self.source, b"", self.encoded, lsb_count=1, x=86, y=0, passphrase="test-empty")
        self.assertEqual(extract_for_testing(self.encoded, "test-empty"), b"")

    def test_exact_capacity_for_all_lsb_counts(self):
        for lsb_count, length in enumerate((5, 10, 15, 21, 26, 31, 36, 42), 1):
            with self.subTest(lsb_count=lsb_count):
                payload = bytes(range(length))
                output = self.directory / f"capacity-{lsb_count}.png"
                embed(self.source, payload, output, lsb_count=lsb_count, x=9, y=9,
                      passphrase="test-capacity")
                self.assertEqual(extract_for_testing(output, "test-capacity"), payload)

    def test_impossible_header_values_rejected_before_key_or_route_generation(self):
        for start_index, payload_length, lsb_count in (
            (100, 0, 1), (2**32 - 1, 0, 1), (86, 6, 1),
            (86, 43, 8), (86, 2**32 - 1, 8),
        ):
            with self.subTest(start_index=start_index, payload_length=payload_length):
                self.write_header_fixture(build_bootstrap_header(
                    lsb_count, bytes(16), start_index, payload_length,
                ))
                before = self.encoded.read_bytes()
                with patch("app.core.lsb_image.derive_placement_key") as derive:
                    with patch("app.core.lsb_image.generate_pixel_route") as route:
                        with patch("app.core.lsb_image.extract_payload_bytes") as recover:
                            with self.assertRaisesRegex(ValueError, "bounds|capacity"):
                                extract_for_testing(self.encoded, "test")
                            derive.assert_not_called()
                            route.assert_not_called()
                            recover.assert_not_called()
                self.assertEqual(self.encoded.read_bytes(), before)

    def test_malformed_headers_rejected_before_key_derivation(self):
        header = build_bootstrap_header(1, bytes(16), 86, 0)
        invalid = (
            bytes(32), b"BAD!" + header[4:], header[:4] + b"\x02" + header[5:],
            header[:5] + b"\x00" + header[6:], header[:5] + b"\x09" + header[6:],
            header[:22] + b"\x00\x00\x00\x55" + header[26:],
            header[:-2] + b"\x01\x00", header[:-1] + b"\x01",
        )
        with patch("app.core.lsb_image.derive_placement_key") as derive:
            for value in invalid:
                with self.subTest(header=value):
                    self.write_header_fixture(value)
                    with self.assertRaises(ValueError):
                        extract_for_testing(self.encoded, "test")
            derive.assert_not_called()

    def test_rejects_too_small_images(self):
        for pixel_count in (1, 85, 86):
            with self.subTest(pixel_count=pixel_count):
                with Image.new("RGB", (pixel_count, 1)) as image:
                    image.save(self.encoded)
                with self.assertRaisesRegex(ValueError, "87 through 1000000"):
                    extract_for_testing(self.encoded, "test")

    def test_rejects_oversized_dimensions_before_pixel_loading(self):
        self.encoded.write_bytes(b"\x89PNG\r\n\x1a\n" + png_chunk(
            b"IHDR", struct.pack(">IIBBBBB", 1_000_001, 1, 8, 2, 0, 0, 0)))
        with patch("app.core.lsb_image.load_png") as load:
            with self.assertRaisesRegex(ValueError, "at most 1000000"):
                extract_for_testing(self.encoded, "test")
            load.assert_not_called()

    def test_rejects_missing_corrupt_and_unsupported_images(self):
        with self.assertRaises(FileNotFoundError):
            extract_for_testing(self.encoded, "test")
        self.encoded.write_bytes(b"not a PNG")
        with self.assertRaises(ValueError):
            extract_for_testing(self.encoded, "test")
        with Image.new("L", (10, 10)) as image:
            image.save(self.encoded)
        with self.assertRaisesRegex(ValueError, "8-bit RGB or RGBA"):
            extract_for_testing(self.encoded, "test")

    def test_rejects_invalid_passphrases_before_generating_route(self):
        self.write_header_fixture(build_bootstrap_header(1, bytes(16), 86, 0))
        with patch("app.core.lsb_image.generate_pixel_route") as route:
            for value in ("", b"test", None, 123, "bad\ud800"):
                with self.subTest(value=value):
                    with self.assertRaises(ValueError):
                        extract_for_testing(self.encoded, value)
            route.assert_not_called()

    def test_wrong_passphrase_can_still_recover_readable_text(self):
        # Two bytes fit in the starting pixel at eight LSBs. That pixel is
        # selected explicitly, so its placement does not depend on the key.
        embed(self.source, b"Hi", self.encoded, lsb_count=8, x=9, y=9,
              passphrase="correct-test-passphrase")
        self.assertEqual(extract_for_testing(self.encoded, "different-test-passphrase"), b"Hi")


if __name__ == "__main__":
    unittest.main()
