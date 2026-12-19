"""
Manual (educational) implementation of DES, built from the course slides:
- 64-bit key -> PC-1 -> 56-bit key -> 16 rounds of left-shift + PC-2 -> 16 subkeys
- Feistel network: IP -> 16 rounds of expansion/XOR/S-box/permutation -> swap -> IP^-1
This is NOT constant-time and is for teaching only.
"""

IP = [58, 50, 42, 34, 26, 18, 10, 2,
      60, 52, 44, 36, 28, 20, 12, 4,
      62, 54, 46, 38, 30, 22, 14, 6,
      64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1,
      59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5,
      63, 55, 47, 39, 31, 23, 15, 7]

IP_INV = [40, 8, 48, 16, 56, 24, 64, 32,
          39, 7, 47, 15, 55, 23, 63, 31,
          38, 6, 46, 14, 54, 22, 62, 30,
          37, 5, 45, 13, 53, 21, 61, 29,
          36, 4, 44, 12, 52, 20, 60, 28,
          35, 3, 43, 11, 51, 19, 59, 27,
          34, 2, 42, 10, 50, 18, 58, 26,
          33, 1, 41, 9, 49, 17, 57, 25]

E = [32, 1, 2, 3, 4, 5,
     4, 5, 6, 7, 8, 9,
     8, 9, 10, 11, 12, 13,
     12, 13, 14, 15, 16, 17,
     16, 17, 18, 19, 20, 21,
     20, 21, 22, 23, 24, 25,
     24, 25, 26, 27, 28, 29,
     28, 29, 30, 31, 32, 1]

P = [16, 7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26, 5, 18, 31, 10,
     2, 8, 24, 14, 32, 27, 3, 9,
     19, 13, 30, 6, 22, 11, 4, 25]

PC1 = [57, 49, 41, 33, 25, 17, 9,
       1, 58, 50, 42, 34, 26, 18,
       10, 2, 59, 51, 43, 35, 27,
       19, 11, 3, 60, 52, 44, 36,
       63, 55, 47, 39, 31, 23, 15,
       7, 62, 54, 46, 38, 30, 22,
       14, 6, 61, 53, 45, 37, 29,
       21, 13, 5, 28, 20, 12, 4]

PC2 = [14, 17, 11, 24, 1, 5,
       3, 28, 15, 6, 21, 10,
       23, 19, 12, 4, 26, 8,
       16, 7, 27, 20, 13, 2,
       41, 52, 31, 37, 47, 55,
       30, 40, 51, 45, 33, 48,
       44, 49, 39, 56, 34, 53,
       46, 42, 50, 36, 29, 32]

SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

S_BOXES = [
    # S1..S8, each 4x16
    [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
     [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
     [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
     [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
    [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
     [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
     [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
     [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
    [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
     [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
     [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
    [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
     [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
     [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
     [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
    [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
     [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
     [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
     [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
    [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
     [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
     [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
     [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
    [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
     [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
     [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
     [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
    [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
     [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
     [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
     [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]],
]


def _permute(bits, table):
    return "".join(bits[i - 1] for i in table)


def _left_shift(bits, n):
    return bits[n:] + bits[:n]


def _xor(a, b):
    return "".join("1" if x != y else "0" for x, y in zip(a, b))


def _bytes_to_bits(data: bytes) -> str:
    return "".join(f"{byte:08b}" for byte in data)


def _bits_to_bytes(bits: str) -> bytes:
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def generate_subkeys(key_bits_56_input_64: str):
    """key_bits: 64-bit binary string. Returns list of 16 48-bit subkeys."""
    key_p = _permute(key_bits_56_input_64, PC1)  # 56-bit
    left, right = key_p[:28], key_p[28:]
    subkeys = []
    for shift in SHIFTS:
        left = _left_shift(left, shift)
        right = _left_shift(right, shift)
        subkeys.append(_permute(left + right, PC2))
    return subkeys


def key_schedule(key_bits64: str) -> dict:
    """Show the whole DES key schedule step by step.

    key_bits64: 64-bit binary string. Returns the PC-1 output, the two 28-bit
    halves C0 and D0, and for each of the 16 rounds the left shift amount, the
    shifted C and D halves and the 48-bit subkey produced by PC-2.
    """
    if len(key_bits64) != 64 or any(ch not in "01" for ch in key_bits64):
        raise ValueError("DES key must be 64 bits")
    key_p = _permute(key_bits64, PC1)
    left, right = key_p[:28], key_p[28:]
    rounds = []
    for index, shift in enumerate(SHIFTS):
        before = (left, right)
        left = _left_shift(left, shift)
        right = _left_shift(right, shift)
        rounds.append({
            "round": index + 1,
            "shift": shift,
            "c_before": before[0],
            "d_before": before[1],
            "c": left,
            "d": right,
            "cd": left + right,
            "subkey": _permute(left + right, PC2),
        })
    return {
        "key": key_bits64,
        "pc1": key_p,
        "c0": key_p[:28],
        "d0": key_p[28:],
        "rounds": rounds,
        "subkeys": [entry["subkey"] for entry in rounds],
    }


def _sbox_substitute(bits48: str) -> str:
    out = ""
    for i in range(8):
        block = bits48[i * 6:(i + 1) * 6]
        row = int(block[0] + block[5], 2)
        col = int(block[1:5], 2)
        val = S_BOXES[i][row][col]
        out += f"{val:04b}"
    return out


def _feistel(right32: str, subkey48: str) -> str:
    expanded = _permute(right32, E)          # 48 bits
    xored = _xor(expanded, subkey48)         # 48 bits
    substituted = _sbox_substitute(xored)    # 32 bits
    return _permute(substituted, P)          # 32 bits


def _feistel_trace(right32: str, subkey48: str) -> dict:
    """The feistel function again, but keeping every intermediate value so a
    learner can follow one round: E(R), E(R) XOR K, each S-box lookup and the
    P permutation."""
    expanded = _permute(right32, E)
    xored = _xor(expanded, subkey48)
    boxes = []
    for index in range(8):
        block = xored[index * 6:(index + 1) * 6]
        row = int(block[0] + block[5], 2)
        column = int(block[1:5], 2)
        value = S_BOXES[index][row][column]
        boxes.append({"box": index + 1, "input": block, "row": row,
                      "column": column, "value": value, "output": f"{value:04b}"})
    substituted = "".join(box["output"] for box in boxes)
    return {"expanded": expanded, "xored": xored, "sboxes": boxes,
            "substituted": substituted, "f": _permute(substituted, P)}


def _des_block(block_bits64: str, subkeys, decrypt: bool) -> str:
    bits = _permute(block_bits64, IP)
    left, right = bits[:32], bits[32:]
    order = reversed(subkeys) if decrypt else subkeys
    for subkey in order:
        new_right = _xor(left, _feistel(right, subkey))
        left = right
        right = new_right
    combined = right + left  # note the final swap
    return _permute(combined, IP_INV)


def encrypt_block_trace(block_bits64: str, subkeys) -> dict:
    """One DES block, reported round by round.

    Returns the initial permutation, L0/R0, and for each of the 16 rounds the
    values either side of it (L(i-1), R(i-1)), the expanded E(R), the round key,
    the XOR, every S-box lookup, the P permutation, f(R, K) and the resulting
    L(i), R(i). The final value is the ciphertext block, so the trace can be
    checked against the output box.
    """
    if len(block_bits64) != 64 or any(ch not in "01" for ch in block_bits64):
        raise ValueError("DES block must be 64 bits")
    bits = _permute(block_bits64, IP)
    left, right = bits[:32], bits[32:]
    rounds = []
    for index, subkey in enumerate(subkeys):
        work = _feistel_trace(right, subkey)
        new_right = _xor(left, work["f"])
        rounds.append({
            "round": index + 1,
            "key": subkey,
            "l_before": left,
            "r_before": right,
            "expanded": work["expanded"],
            "xored": work["xored"],
            "sboxes": work["sboxes"],
            "substituted": work["substituted"],
            "f": work["f"],
            "l_after": right,
            "r_after": new_right,
        })
        left, right = right, new_right
    combined = right + left  # the final swap
    return {
        "plain": block_bits64,
        "ip": bits,
        "l0": bits[:32],
        "r0": bits[32:],
        "rounds": rounds,
        "preoutput": combined,
        "cipher": _permute(combined, IP_INV),
    }


def _pad(data: bytes) -> bytes:
    pad_len = 8 - (len(data) % 8)
    return data + bytes([pad_len] * pad_len)


def _unpad(data: bytes) -> bytes:
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 8:
        return data
    return data[:-pad_len]


def des_encrypt_bytes(data: bytes, key8: bytes) -> bytes:
    key_bits = _bytes_to_bits(key8)
    subkeys = generate_subkeys(key_bits)
    padded = _pad(data)
    out = bytearray()
    for i in range(0, len(padded), 8):
        block = _bytes_to_bits(padded[i:i + 8])
        out += _bits_to_bytes(_des_block(block, subkeys, decrypt=False))
    return bytes(out)


def _decrypt_blocks(data: bytes, key8: bytes) -> bytes:
    """Decrypt whole blocks and leave the padding on, so a caller can check it."""
    key_bits = _bytes_to_bits(key8)
    subkeys = generate_subkeys(key_bits)
    out = bytearray()
    for i in range(0, len(data), 8):
        block = _bytes_to_bits(data[i:i + 8])
        out += _bits_to_bytes(_des_block(block, subkeys, decrypt=True))
    return bytes(out)


def des_decrypt_bytes(data: bytes, key8: bytes) -> bytes:
    return _unpad(_decrypt_blocks(data, key8))


def des_decrypt_bytes_strict(data: bytes, key8: bytes) -> bytes:
    """Decrypt and check the PKCS#7 padding instead of trusting it.

    des_decrypt_bytes() keeps a pad byte that looks wrong, which is right for a
    text tool (the plaintext may not have been padded by us). A file, though, was
    always padded by _pad(), so a pad that does not check out means the key is
    wrong or the file was damaged, and the caller gets told so.
    """
    if not data or len(data) % 8:
        raise ValueError("the ciphertext is not a whole number of 8-byte blocks")
    plain = _decrypt_blocks(data, key8)
    pad_len = plain[-1]
    if pad_len < 1 or pad_len > 8 or plain[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("the padding does not check out")
    return plain[:-pad_len]
