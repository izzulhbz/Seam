import wave
import numpy as np

def load_audio(audio_path):
    """
    Load a WAV file and return its 16-bit PCM samples and wave parameters.
    Stereo channels are interleaved as a flat 1D array.
    """
    with wave.open(audio_path, 'rb') as wav:
        params = wav.getparams()
        if params.sampwidth != 2:
            raise ValueError("CANNOT_VERIFY: Only 16-bit PCM WAV is supported.")
        if params.comptype != 'NONE':
            raise ValueError("CANNOT_VERIFY: Compressed WAV is not supported.")
        frames = wav.readframes(params.nframes)
        # 16-bit PCM is little-endian
        units = np.frombuffer(frames, dtype=np.int16).copy()
    return units, params

def save_audio(output_path, units, params):
    """
    Save 16-bit PCM samples back to a WAV file with the original parameters.
    """
    with wave.open(output_path, 'wb') as wav:
        wav.setparams(params)
        wav.writeframes(units.tobytes())

def capacity_bits(units, d):
    """
    Calculate the total number of usable bits.
    First 32 units are reserved for the bootstrap block.
    """
    n = len(units)
    if n <= 32:
        return 0
    return (n - 32) * d

def get_canonical_bytes(units, d):
    """
    Return the byte representation of the audio with the lower `d` bits zeroed out.
    This provides a stable representation for hashing before and after embedding.
    """
    # Create a mask that clears the lower d bits.
    mask = ~((1 << d) - 1)
    # Using np.int16 ensures we don't accidentally promote to a larger int type.
    canonical_units = np.bitwise_and(units, np.int16(mask))
    return canonical_units.tobytes()

def bytes_to_bits(data):
    """
    Convert a bytes object to a numpy array of bits (MSB first per byte).
    """
    bits = []
    for b in data:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)
    return np.array(bits, dtype=np.uint16)

def embed(audio_path, record_bytes, derived_slots, d, output_path):
    """
    Embed the payload into the audio file.
    
    1. Embeds the 32-bit bootstrap block `b'SV' + VERSION + DEPTH` into units 0-31 (plane 0).
    2. Embeds the `record_bytes` into the provided `derived_slots` at depth `d`.
    """
    units, params = load_audio(audio_path)
    
    needed_bits = len(record_bytes) * 8
    if capacity_bits(units, d) < needed_bits:
        raise ValueError(f"Capacity overflow: Required {needed_bits} bits, but only {capacity_bits(units, d)} available.")
    
    if needed_bits > len(derived_slots):
        raise ValueError("Insufficient derived slots provided for the payload length.")

    # 1. Embed Bootstrap block (Units 0-31, plane 0)
    # BEACON (2) = 'SV', VERSION (1) = 1, DEPTH (1) = d
    bootstrap_bytes = b'SV' + bytes([1, d])
    bootstrap_bits = bytes_to_bits(bootstrap_bytes)
    
    for i in range(32):
        bit = bootstrap_bits[i]
        units[i] = (units[i] & ~1) | bit
        
    # 2. Embed Record Bytes (using derived slots and depth d)
    record_bits = bytes_to_bits(record_bytes)
    
    for i in range(len(record_bits)):
        bit = record_bits[i]
        slot = derived_slots[i]
        
        unit_idx = 32 + (slot // d)
        plane = slot % d
        
        mask = ~(1 << plane)
        units[unit_idx] = (units[unit_idx] & mask) | (bit << plane)
        
    save_audio(output_path, units, params)

def extract(audio_path, derived_slots, d, record_len_bits):
    """
    Extract the record bits from the audio file using the provided slots and depth.
    Note: Reading the bootstrap block to dynamically determine `d` is assumed to be handled
    by the caller (Member 5) before this function, or they can write a small helper.
    """
    units, _ = load_audio(audio_path)
    
    extracted_bits = []
    for i in range(record_len_bits):
        slot = derived_slots[i]
        unit_idx = 32 + (slot // d)
        plane = slot % d
        
        bit = (units[unit_idx] >> plane) & 1
        extracted_bits.append(bit)
        
    # Convert bits back to bytes
    bytes_out = bytearray()
    for i in range(0, len(extracted_bits), 8):
        byte_val = 0
        for j in range(8):
            if i + j < len(extracted_bits):
                byte_val = (byte_val << 1) | extracted_bits[i + j]
        bytes_out.append(byte_val)
        
    return bytes(bytes_out)
