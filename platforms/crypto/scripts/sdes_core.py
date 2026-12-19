"""
Manual (educational) implementation of Simplified DES (S-DES), the 8-bit
teaching cipher from the course slides:
- 10-bit key -> P10 -> two 5-bit halves -> LS-1 + P8 -> K1, LS-2 + P8 -> K2
- 8-bit block -> IP -> 2 rounds of fK (E/P, XOR, S0/S1, P4) with a swap -> IP^-1
Only 2^10 = 1024 keys exist, so this is for learning the DES structure, never
for protecting anything. This is NOT constant-time.
"""

P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
P8 = [6, 3, 7, 4, 8, 5, 10, 9]
P4 = [2, 4, 3, 1]

IP = [2, 6, 3, 1, 4, 8, 5, 7]
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]
EP = [4, 1, 2, 3, 2, 3, 4, 1]

S0 = [[1, 0, 3, 2],
      [3, 2, 1, 0],
      [0, 2, 1, 3],
      [3, 1, 3, 2]]

S1 = [[0, 1, 2, 3],
      [2, 0, 1, 3],
      [3, 0, 1, 0],
      [2, 1, 0, 3]]

SHIFTS = [1, 2]  # LS-1 before K1, LS-2 before K2


def _permute(bits, table):
    return "".join(bits[i - 1] for i in table)


def _left_shift(bits, n):
    return bits[n:] + bits[:n]


def _xor(a, b):
    return "".join("1" if x != y else "0" for x, y in zip(a, b))


def bytes_to_bits(data: bytes) -> str:
    return "".join(f"{byte:08b}" for byte in data)


def is_block_bits(text: str) -> bool:
    """True when the text is exactly one 8-bit block, e.g. "01110010"."""
    return len(text) == 8 and all(ch in "01" for ch in text)


def is_key_bits(text: str) -> bool:
    return len(text) == 10 and all(ch in "01" for ch in text)


def normalize_key_bits(key: str) -> str:
    """Accept the key as 10 binary digits, a decimal number 0-1023, or text.

    Text keys are read as UTF-8 bits, padded with zeros or cut to 10 bits,
    the same "pad or cut" rule the DES and AES tools use.
    """
    key = (key or "").strip()
    if not key:
        raise ValueError("key must not be empty")
    if is_key_bits(key):
        return key
    if all(ch in "01" for ch in key):
        raise ValueError("S-DES key must be exactly 10 bits, for example 1010000010")
    if key.isdigit():
        number = int(key)
        if number < 1024:
            return f"{number:010b}"
        raise ValueError("A decimal S-DES key must be between 0 and 1023 (10 bits).")
    raw = key.encode("utf-8")
    bits = bytes_to_bits(raw)
    if len(bits) < 10:
        bits = bits.ljust(10, "0")
    return bits[:10]


def generate_key() -> str:
    """A random 10-bit key, returned as binary text."""
    import random
    return f"{random.getrandbits(10):010b}"


def key_schedule(key_bits: str) -> dict:
    """Run the S-DES key schedule and return every intermediate value.

    key_bits: 10 binary digits. Returns the P10 output, the two halves, both
    left-shift rounds and the two 8-bit round keys K1 and K2.
    """
    if not is_key_bits(key_bits):
        raise ValueError("S-DES key must be 10 bits, for example 1010000010")
    p10 = _permute(key_bits, P10)
    left, right = p10[:5], p10[5:]
    rounds = []
    for index, shift in enumerate(SHIFTS):
        before = (left, right)
        left = _left_shift(left, shift)
        right = _left_shift(right, shift)
        rounds.append({
            "round": index + 1,
            "shift": shift,
            "left_before": before[0],
            "right_before": before[1],
            "left": left,
            "right": right,
            "key": _permute(left + right, P8),
        })
    return {
        "key": key_bits,
        "p10": p10,
        "left0": p10[:5],
        "right0": p10[5:],
        "rounds": rounds,
        "k1": rounds[0]["key"],
        "k2": rounds[1]["key"],
    }


def _s_boxes(bits8: str) -> str:
    out = ""
    for index, box in enumerate((S0, S1)):
        block = bits8[index * 4:(index + 1) * 4]
        row = int(block[0] + block[3], 2)
        column = int(block[1:3], 2)
        out += f"{box[row][column]:02b}"
    return out


def _round_function(right4: str, round_key8: str) -> str:
    expanded = _permute(right4, EP)              # 8 bits
    xored = _xor(expanded, round_key8)           # 8 bits
    substituted = _s_boxes(xored)                # 4 bits
    return _permute(substituted, P4)             # 4 bits


def _run_rounds(block_bits: str, round_keys) -> str:
    bits = _permute(block_bits, IP)
    left, right = bits[:4], bits[4:]
    for round_key in round_keys:
        new_right = _xor(left, _round_function(right, round_key))
        left = right
        right = new_right
    return _permute(right + left, IP_INV)  # note the final swap


def _round_function_trace(right4: str, round_key8: str) -> dict:
    """fK's inner steps, kept instead of thrown away: E/P, the XOR with the round
    key, both S-box lookups and P4."""
    expanded = _permute(right4, EP)
    xored = _xor(expanded, round_key8)
    boxes = []
    for index, box in enumerate((S0, S1)):
        block = xored[index * 4:(index + 1) * 4]
        row = int(block[0] + block[3], 2)
        column = int(block[1:3], 2)
        value = box[row][column]
        boxes.append({"box": index, "input": block, "row": row,
                      "column": column, "value": value, "output": f"{value:02b}"})
    substituted = "".join(box["output"] for box in boxes)
    return {"expanded": expanded, "xored": xored, "sboxes": boxes,
            "substituted": substituted, "f": _permute(substituted, P4)}


def encrypt_block_trace(block_bits: str, key_bits: str) -> dict:
    """One S-DES block, stage by stage: IP, fK1, SW, fK2 and IP^-1.

    Every value is a bit string, so the trace can be followed with the course
    slides and checked against encrypt_block()'s answer.
    """
    if not is_block_bits(block_bits):
        raise ValueError("S-DES block must be 8 bits, for example 01110010")
    schedule = key_schedule(key_bits)
    ip = _permute(block_bits, IP)
    l0, r0 = ip[:4], ip[4:]

    # fK1 works on (L0, R0): L1 = L0 XOR F(R0, K1), R1 = R0.
    first = _round_function_trace(r0, schedule["k1"])
    l1 = _xor(l0, first["f"])
    r1 = r0

    # SW exchanges the two halves, so fK2 works on R1 and L1.
    swapped_l, swapped_r = r1, l1
    second = _round_function_trace(swapped_r, schedule["k2"])
    l3 = _xor(swapped_l, second["f"])
    r3 = swapped_r

    preoutput = l3 + r3
    return {
        "plain": block_bits,
        "k1": schedule["k1"],
        "k2": schedule["k2"],
        "ip": ip,
        "l0": l0,
        "r0": r0,
        "round1": {"key": schedule["k1"], "f": first, "l_before": l0, "r_before": r0,
                   "l_after": l1, "r_after": r1},
        "sw": {"input": l1 + r1, "output": swapped_l + swapped_r,
               "left": swapped_l, "right": swapped_r},
        "round2": {"key": schedule["k2"], "f": second, "l_before": swapped_l, "r_before": swapped_r,
                   "l_after": l3, "r_after": r3},
        "preoutput": preoutput,
        "cipher": _permute(preoutput, IP_INV),
    }


def encrypt_block(plain_bits: str, key_bits: str) -> str:
    """One 8-bit block in, one 8-bit ciphertext block out (K1 then K2)."""
    if not is_block_bits(plain_bits):
        raise ValueError("S-DES block must be 8 bits, for example 01110010")
    schedule = key_schedule(key_bits)
    return _run_rounds(plain_bits, [schedule["k1"], schedule["k2"]])


def decrypt_block(cipher_bits: str, key_bits: str) -> str:
    """One 8-bit block in, one 8-bit plaintext block out (K2 then K1)."""
    if not is_block_bits(cipher_bits):
        raise ValueError("S-DES block must be 8 bits, for example 01110010")
    schedule = key_schedule(key_bits)
    return _run_rounds(cipher_bits, [schedule["k2"], schedule["k1"]])
