# =============================================================================
#  AES-128 Universal Implementation — from scratch, no crypto libraries
#  Pallab Chowdhury | ID: 2511920 | CSC 550 | IUB | Summer 2026
#  Mode : ECB (Electronic Codebook) with PKCS#7 padding
# =============================================================================

# ── S-Box ─────────────────────────────────────────────────────────────────────
SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]

# ── Inverse S-Box (derived programmatically) ──────────────────────────────────
INV_SBOX = [0] * 256
for _i in range(256):
    INV_SBOX[SBOX[_i]] = _i

# ── Round Constants ───────────────────────────────────────────────────────────
RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]

# =============================================================================
#  SECTION 1 — Low-level GF(2^8) arithmetic
# =============================================================================
def gmul(a, b):
    """
    Galois Field GF(2^8) multiplication using the AES irreducible polynomial
    p(x) = x^8 + x^4 + x^3 + x + 1  (0x11B).
    Uses the peasant's multiplication algorithm (shift-and-XOR).
    """
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B          # reduce modulo 0x11B
        b >>= 1
    return p

# =============================================================================
#  SECTION 2 — Key Expansion
# =============================================================================
def key_expansion(key_bytes):
    """
    Expand a 16-byte (128-bit) key into 11 round keys.
    Generates 44 words of 32 bits each; grouped into 11 4x4 grids.
    """
    words = [list(key_bytes[i*4:i*4+4]) for i in range(4)]

    for i in range(4, 44):
        temp = words[i-1][:]
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]          # RotWord
            temp = [SBOX[b] for b in temp]       # SubWord
            temp[0] ^= RCON[i // 4]             # XOR with round constant
        words.append([words[i-4][k] ^ temp[k] for k in range(4)])

    # Pack words into 11 round-key grids (column-major, matching state layout)
    round_keys = []
    for i in range(11):
        grid = [[0]*4 for _ in range(4)]
        for c in range(4):
            for r in range(4):
                grid[r][c] = words[i*4 + c][r]
        round_keys.append(grid)
    return round_keys

# =============================================================================
#  SECTION 3 — Core Round Operations
# =============================================================================
def sub_bytes(state, sbox):
    """Non-linear byte substitution through the given S-Box (or its inverse)."""
    for r in range(4):
        for c in range(4):
            state[r][c] = sbox[state[r][c]]

def shift_rows(state):
    """Cyclic left-shift: row i is shifted left by i byte positions."""
    state[1] = state[1][1:] + state[1][:1]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][3:] + state[3][:3]

def inv_shift_rows(state):
    """Cyclic right-shift (inverse of ShiftRows)."""
    state[1] = state[1][3:] + state[1][:3]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][1:] + state[3][:1]

def mix_columns(state):
    """
    Multiply each column by the MDS matrix over GF(2^8):
        [2  3  1  1]
        [1  2  3  1]
        [1  1  2  3]
        [3  1  1  2]
    """
    for c in range(4):
        a = [state[r][c] for r in range(4)]
        state[0][c] = gmul(a[0],2) ^ gmul(a[1],3) ^ a[2]          ^ a[3]
        state[1][c] = a[0]          ^ gmul(a[1],2) ^ gmul(a[2],3) ^ a[3]
        state[2][c] = a[0]          ^ a[1]          ^ gmul(a[2],2) ^ gmul(a[3],3)
        state[3][c] = gmul(a[0],3) ^ a[1]          ^ a[2]          ^ gmul(a[3],2)

def inv_mix_columns(state):
    """
    Multiply each column by the inverse MDS matrix over GF(2^8):
        [0e  0b  0d  09]
        [09  0e  0b  0d]
        [0d  09  0e  0b]
        [0b  0d  09  0e]
    """
    for c in range(4):
        a = [state[r][c] for r in range(4)]
        state[0][c] = gmul(a[0],0x0e)^gmul(a[1],0x0b)^gmul(a[2],0x0d)^gmul(a[3],0x09)
        state[1][c] = gmul(a[0],0x09)^gmul(a[1],0x0e)^gmul(a[2],0x0b)^gmul(a[3],0x0d)
        state[2][c] = gmul(a[0],0x0d)^gmul(a[1],0x09)^gmul(a[2],0x0e)^gmul(a[3],0x0b)
        state[3][c] = gmul(a[0],0x0b)^gmul(a[1],0x0d)^gmul(a[2],0x09)^gmul(a[3],0x0e)

def add_round_key(state, rk):
    """XOR every byte of the state with the corresponding round-key byte."""
    for r in range(4):
        for c in range(4):
            state[r][c] ^= rk[r][c]

# =============================================================================
#  SECTION 4 — Single-Block Encrypt / Decrypt (exactly 16 bytes)
# =============================================================================
def _bytes_to_state(block):
    """Load 16 bytes into a 4×4 column-major state matrix."""
    s = [[0]*4 for _ in range(4)]
    for r in range(4):
        for c in range(4):
            s[r][c] = block[c*4 + r]
    return s

def _state_to_bytes(state):
    """Flatten a 4×4 column-major state matrix back to 16 bytes."""
    return [state[r][c] for c in range(4) for r in range(4)]

def _encrypt_block(block, round_keys):
    """AES-128 encrypt a single 16-byte block."""
    state = _bytes_to_state(block)
    add_round_key(state, round_keys[0])
    for rnd in range(1, 10):
        sub_bytes(state, SBOX)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[rnd])
    sub_bytes(state, SBOX)
    shift_rows(state)
    add_round_key(state, round_keys[10])
    return _state_to_bytes(state)

def _decrypt_block(block, round_keys):
    """AES-128 decrypt a single 16-byte block."""
    state = _bytes_to_state(block)
    add_round_key(state, round_keys[10])
    for rnd in range(9, 0, -1):
        inv_shift_rows(state)
        sub_bytes(state, INV_SBOX)
        add_round_key(state, round_keys[rnd])
        inv_mix_columns(state)
    inv_shift_rows(state)
    sub_bytes(state, INV_SBOX)
    add_round_key(state, round_keys[0])
    return _state_to_bytes(state)

# =============================================================================
#  SECTION 5 — PKCS#7 Padding
# =============================================================================
def pkcs7_pad(data, block_size=16):
    """
    PKCS#7: append N bytes each with value N, where N is the number of bytes
    needed to reach the next block boundary (1 ≤ N ≤ 16).
    A full-block of padding (N=16) is always appended when data is already
    aligned, so the pad can always be unambiguously removed.

    Examples
    --------
    13-byte input → pad 3 bytes of value 0x03
    16-byte input → pad 16 bytes of value 0x10
    """
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)

def pkcs7_unpad(data):
    """
    Remove PKCS#7 padding and verify its integrity.
    Raises ValueError if the padding is malformed.
    """
    if not data:
        raise ValueError("Empty data — cannot unpad.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError(f"Invalid PKCS#7 pad byte: {pad_len}")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("PKCS#7 padding verification failed.")
    return data[:-pad_len]

# =============================================================================
#  SECTION 6 — Universal Encrypt / Decrypt (arbitrary-length plaintext, ECB)
# =============================================================================
def aes_encrypt(plaintext: str, key_hex: str) -> str:
    """
    Encrypt an arbitrary-length UTF-8 plaintext string.

    Steps
    -----
    1. Encode plaintext to bytes (UTF-8).
    2. Apply PKCS#7 padding to reach a multiple of 16 bytes.
    3. Split into 16-byte blocks.
    4. Encrypt each block independently with AES-128 (ECB mode).
    5. Return the concatenated ciphertext as an uppercase hex string.

    Parameters
    ----------
    plaintext : str   — any length, any printable UTF-8 characters
    key_hex   : str   — exactly 32 hex characters (128-bit key)

    Returns
    -------
    str — uppercase hex ciphertext (length = 32 × number of blocks)
    """
    if len(key_hex) != 32:
        raise ValueError("Key must be exactly 32 hex characters (128 bits).")

    key_bytes  = bytes(int(key_hex[i:i+2], 16) for i in range(0, 32, 2))
    round_keys = key_expansion(list(key_bytes))

    padded = pkcs7_pad(plaintext.encode('utf-8'))
    blocks = [padded[i:i+16] for i in range(0, len(padded), 16)]

    cipher_bytes = []
    for block in blocks:
        cipher_bytes.extend(_encrypt_block(list(block), round_keys))

    return ''.join(f'{b:02X}' for b in cipher_bytes)


def aes_decrypt(cipher_hex: str, key_hex: str) -> str:
    """
    Decrypt a hex ciphertext produced by aes_encrypt().

    Steps
    -----
    1. Convert hex string to bytes.
    2. Split into 16-byte blocks.
    3. Decrypt each block independently with AES-128 (ECB mode).
    4. Remove PKCS#7 padding.
    5. Decode bytes to UTF-8 string.

    Parameters
    ----------
    cipher_hex : str — uppercase or lowercase hex string (must be multiple of 32 chars)
    key_hex    : str — exactly 32 hex characters (128-bit key)

    Returns
    -------
    str — original plaintext
    """
    if len(key_hex) != 32:
        raise ValueError("Key must be exactly 32 hex characters (128 bits).")
    if len(cipher_hex) % 32 != 0:
        raise ValueError("Ciphertext hex length must be a multiple of 32.")

    key_bytes  = bytes(int(key_hex[i:i+2], 16) for i in range(0, 32, 2))
    round_keys = key_expansion(list(key_bytes))

    cipher_bytes = bytes(int(cipher_hex[i:i+2], 16) for i in range(0, len(cipher_hex), 2))
    blocks = [cipher_bytes[i:i+16] for i in range(0, len(cipher_bytes), 16)]

    plain_bytes = []
    for block in blocks:
        plain_bytes.extend(_decrypt_block(list(block), round_keys))

    return pkcs7_unpad(bytes(plain_bytes)).decode('utf-8')

# =============================================================================
#  SECTION 7 — Demo / Test Suite
# =============================================================================
KEY_HEX = "ABC231031402EFABABC231031402EFAB"

TESTS = [
    # (label, plaintext)
    ("Exact 16 bytes (1 block)",         "pallab_chowdhury"),
    ("Short  < 16 bytes (1 block)",      "IUB"),
    ("Medium  17–32 bytes (2 blocks)",   "Pallab Chowdhury, IUB"),
    ("Long   > 32 bytes (3 blocks)",     "CSC 550 Cryptography & Network Security - AES-128"),
    ("Full sentence (4 blocks)",
     "The Advanced Encryption Standard is the global benchmark for symmetric encryption."),
    ("Special characters & digits",      "AES@2026! key=0xABC231 #secure"),
    ("Bengali transliteration",          "Amader Bangladesh - Sonar Bangla"),
]

DIVIDER = "=" * 70

print(DIVIDER)
print("  AES-128 Universal Demo  |  Key:", KEY_HEX)
print(DIVIDER)

all_passed = True
for label, pt in TESTS:
    ct  = aes_encrypt(pt, KEY_HEX)
    rec = aes_decrypt(ct, KEY_HEX)
    ok  = (rec == pt)
    all_passed = all_passed and ok
    n_blocks = len(ct) // 32
    print(f"\n[Test] {label}")
    print(f"  Plaintext  : {pt}")
    print(f"  Blocks     : {n_blocks}  |  Padded bytes: {n_blocks*16}")
    print(f"  Ciphertext : {ct}")
    print(f"  Decrypted  : {rec}")
    print(f"  Verified   : {'PASS' if ok else 'FAIL'}")

print()
print(DIVIDER)
print(f"  All tests passed: {all_passed}")
print(DIVIDER)

# Cross-check one entry against PyCryptodome
try:
    from Crypto.Cipher import AES as _AES
    from Crypto.Util.Padding import pad as _pad
    ref_pt  = "pallab_chowdhury"
    ref_key = bytes(int(KEY_HEX[i:i+2],16) for i in range(0,32,2))
    ref_ct  = _AES.new(ref_key, _AES.MODE_ECB).encrypt(
                  _pad(ref_pt.encode(), 16)).hex().upper()
    our_ct  = aes_encrypt(ref_pt, KEY_HEX)
    print(f"\n[Cross-check] plaintext='{ref_pt}'")
    print(f"  PyCryptodome : {ref_ct}")
    print(f"  Ours         : {our_ct}")
    print(f"  Match        : {ref_ct == our_ct}")
except ImportError:
    print("\n[Cross-check] PyCryptodome not available.")
