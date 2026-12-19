"""
Encryption functions for each supported algorithm.
Convention: inputs are plain strings (utf-8), keys are strings unless noted.
Outputs are base64-encoded ciphertext so they are safe to put in JSON.
"""
import base64
import os

from stream_core import xor_crypt_bytes, rc4_crypt_bytes
from des_core import des_encrypt_bytes, des_decrypt_bytes, des_decrypt_bytes_strict
from aes_core import aes_encrypt_bytes
from rsa_core import rsa_encrypt_int, text_to_int, generate_keypair
import des_core
import rsa_core
import sdes_core


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def xor_encrypt(data: str, key: str) -> str:
    return _b64(xor_crypt_bytes(data.encode("utf-8"), key.encode("utf-8")))


def rc4_encrypt(data: str, key: str) -> str:
    return _b64(rc4_crypt_bytes(data.encode("utf-8"), key.encode("utf-8")))


def _normalize_key(key: str, length: int) -> bytes:
    """Educational helper: pad/truncate a utf-8 key to the exact byte length
    DES/AES need (8 bytes for DES, 16 for AES-128)."""
    key_bytes = key.encode("utf-8")
    if len(key_bytes) < length:
        key_bytes = key_bytes.ljust(length, b"\0")
    return key_bytes[:length]


def des_encrypt(data: str, key: str) -> str:
    key8 = _normalize_key(key, 8)
    return _b64(des_encrypt_bytes(data.encode("utf-8"), key8))


# ---------------------------------------------------------------- DES FILES
# A DES-encrypted file is not just raw ciphertext any more: it carries the
# original file name, so the round trip can put the name back on the file it
# restores, and a wrong key can be reported instead of quietly handing back
# garbage.
#
#   YGDES1\n | DES(payload)          the whole file
#   payload = YGDESF1 | name_len (1 byte) | name (utf-8) | the file's bytes
#
# The name travels inside the encryption, not in front of it, so it does not
# leak to anyone holding the encrypted file. The leading magic marks the new
# shape; a file with no magic is the plain ciphertext this app wrote before and
# still decrypts, so nothing already downloaded stops working.
FILE_MAGIC = b"YGDES1\n"
PAYLOAD_MAGIC = b"YGDESF1"
MAX_STORED_NAME = 200


def _pack_file(payload: bytes, key8: bytes) -> bytes:
    return FILE_MAGIC + des_encrypt_bytes(payload, key8)


def des_encrypt_file_bytes(data: bytes, key: str, original_name: str = None) -> bytes:
    """Encrypt raw bytes with DES; return the file bytes to save.

    With `original_name`, the result is a container that remembers the name so
    decryption can restore it. Without it, plain ciphertext, which is what the
    callers that only need the ciphertext (the hybrid route's own tests, older
    code) expect.
    """
    key8 = _normalize_key(key, 8)
    if original_name is None:
        return des_encrypt_bytes(data, key8)
    name = (original_name or "").encode("utf-8")[:MAX_STORED_NAME]
    payload = PAYLOAD_MAGIC + bytes([len(name)]) + name + data
    return _pack_file(payload, key8)


def des_decrypt_file(data: bytes, key: str):
    """Decrypt a DES file. Returns (plaintext bytes, original name or None).

    Raises ValueError with a sentence a person can act on when the key is wrong
    or the file was damaged; the route turns that into the error the page shows.
    """
    key8 = _normalize_key(key, 8)
    if data[:len(FILE_MAGIC)] == FILE_MAGIC:
        ciphertext = data[len(FILE_MAGIC):]
        if not ciphertext:
            raise ValueError("This file holds no encrypted data: it is empty or was cut short.")
        if len(ciphertext) % 8:
            raise ValueError("Wrong key or damaged file: the encrypted data is not a whole "
                             "number of 8-byte DES blocks.")
        try:
            payload = des_decrypt_bytes_strict(ciphertext, key8)
        except ValueError:
            raise ValueError("Wrong key, or the file was damaged: the decrypted padding "
                             "does not check out. DES has no way to tell the two apart.")
        if payload[:len(PAYLOAD_MAGIC)] != PAYLOAD_MAGIC or len(payload) <= len(PAYLOAD_MAGIC):
            raise ValueError("Wrong key, or the file was damaged: the decrypted data does "
                             "not check out. DES has no way to tell the two apart.")
        rest = payload[len(PAYLOAD_MAGIC):]
        name_len = rest[0]
        if len(rest) < 1 + name_len:
            raise ValueError("Wrong key, or the file was damaged: the stored file name does "
                             "not check out.")
        stored = rest[1:1 + name_len].decode("utf-8", "replace")
        return rest[1 + name_len:], (stored or None)

    # A file from before the container existed: raw DES blocks, no name.
    if not data or len(data) % 8:
        raise ValueError("Wrong key or damaged file: this is not a DES-encrypted file, or "
                         "its length is not a whole number of 8-byte blocks.")
    return des_decrypt_bytes(data, key8), None


def des_decrypt_file_bytes(data: bytes, key: str) -> bytes:
    """Decrypt a DES file and return only the plaintext bytes."""
    return des_decrypt_file(data, key)[0]


def des_encrypt_trace(data: str, key: str) -> dict:
    """The intermediate rounds of the first DES block of this input.

    DES runs block by block; printing all 16 rounds for every block of a long
    text would bury the page, so the first block is traced and the answer says
    how many blocks the input has.
    """
    key8 = _normalize_key(key, 8)
    subkeys = des_core.generate_subkeys(des_core._bytes_to_bits(key8))
    padded = des_core._pad((data or "").encode("utf-8"))
    first = padded[:8]
    trace = des_core.encrypt_block_trace(des_core._bytes_to_bits(first), subkeys)
    return {
        "key_hex": key8.hex(),
        "key_bytes": list(key8),
        "subkeys": subkeys,
        "block_count": len(padded) // 8,
        "block_index": 1,
        "block_bytes": list(first),
        **trace,
    }


def aes_encrypt_file_bytes(data: bytes, key: str) -> bytes:
    """Encrypt raw bytes with AES-128; return raw encrypted bytes."""
    key16 = _normalize_key(key, 16)
    return aes_encrypt_bytes(data, key16)


def aes_decrypt_file_bytes(data: bytes, key: str) -> bytes:
    """Decrypt raw AES-128 encrypted bytes; return raw plaintext bytes."""
    if not data or len(data) % 16 != 0:
        raise ValueError("Malformed ciphertext: file length must be a non-zero multiple of 16 bytes for AES.")
    from aes_core import aes_decrypt_bytes as _dec
    key16 = _normalize_key(key, 16)
    return _dec(data, key16)


def triple_des_encrypt_file_bytes(data: bytes, key1: str, key2: str, key3: str = None) -> bytes:
    """Encrypt raw bytes with Triple-DES (EDE3/EDE2)."""
    import des_core as d
    k1 = _normalize_key(key1, 8)
    k2 = _normalize_key(key2, 8)
    k3 = _normalize_key(key3 if key3 else key1, 8)
    step1 = d.des_encrypt_bytes(data, k1)
    subkeys2 = d.generate_subkeys(d._bytes_to_bits(k2))
    step2 = bytearray()
    for i in range(0, len(step1), 8):
        block = d._bytes_to_bits(step1[i:i + 8])
        step2 += d._bits_to_bytes(d._des_block(block, subkeys2, decrypt=True))
    subkeys3 = d.generate_subkeys(d._bytes_to_bits(k3))
    step3 = bytearray()
    for i in range(0, len(step2), 8):
        block = d._bytes_to_bits(bytes(step2[i:i + 8]))
        step3 += d._bits_to_bytes(d._des_block(block, subkeys3, decrypt=False))
    return bytes(step3)


def triple_des_decrypt_file_bytes(data: bytes, key1: str, key2: str, key3: str = None) -> bytes:
    """Decrypt raw bytes with Triple-DES (EDE3/EDE2)."""
    if not data or len(data) % 8 != 0:
        raise ValueError("Malformed ciphertext: file length must be a non-zero multiple of 8 bytes for 3DES.")
    import des_core as d
    k1 = _normalize_key(key1, 8)
    k2 = _normalize_key(key2, 8)
    k3 = _normalize_key(key3 if key3 else key1, 8)
    subkeys3 = d.generate_subkeys(d._bytes_to_bits(k3))
    step1 = bytearray()
    for i in range(0, len(data), 8):
        block = d._bytes_to_bits(data[i:i + 8])
        step1 += d._bits_to_bytes(d._des_block(block, subkeys3, decrypt=True))
    subkeys2 = d.generate_subkeys(d._bytes_to_bits(k2))
    step2 = bytearray()
    for i in range(0, len(step1), 8):
        block = d._bytes_to_bits(bytes(step1[i:i + 8]))
        step2 += d._bits_to_bytes(d._des_block(block, subkeys2, decrypt=False))
    subkeys1 = d.generate_subkeys(d._bytes_to_bits(k1))
    step3 = bytearray()
    for i in range(0, len(step2), 8):
        block = d._bytes_to_bits(bytes(step2[i:i + 8]))
        step3 += d._bits_to_bytes(d._des_block(block, subkeys1, decrypt=True))
    return d._unpad(bytes(step3))


def rc4_file_bytes(data: bytes, key: str) -> bytes:
    """Encrypt/decrypt raw bytes with RC4 stream cipher."""
    return rc4_crypt_bytes(data, key.encode("utf-8"))


def xor_file_bytes(data: bytes, key: str) -> bytes:
    """Encrypt/decrypt raw bytes with repeating-key XOR."""
    return xor_crypt_bytes(data, key.encode("utf-8"))


def triple_des_encrypt(data: str, key1: str, key2: str, key3: str = None) -> str:
    """EDE3: encrypt with key1, decrypt with key2, encrypt with key3.
    If key3 is not given, key1 is reused (EDE2, common in legacy systems)."""
    from des_core import des_decrypt_bytes
    k1 = _normalize_key(key1, 8)
    k2 = _normalize_key(key2, 8)
    k3 = _normalize_key(key3 if key3 else key1, 8)
    raw = data.encode("utf-8")
    step1 = des_encrypt_bytes(raw, k1)  # padding happens once, here
    # For steps 2 and 3 we use the raw block transform (no re-padding),
    # since step1 is already a multiple of 8 bytes.
    import des_core as d
    subkeys2 = d.generate_subkeys(d._bytes_to_bits(k2))
    step2 = bytearray()
    for i in range(0, len(step1), 8):
        block = d._bytes_to_bits(step1[i:i + 8])
        step2 += d._bits_to_bytes(d._des_block(block, subkeys2, decrypt=True))
    subkeys3 = d.generate_subkeys(d._bytes_to_bits(k3))
    step3 = bytearray()
    for i in range(0, len(step2), 8):
        block = d._bytes_to_bits(bytes(step2[i:i + 8]))
        step3 += d._bits_to_bytes(d._des_block(block, subkeys3, decrypt=False))
    return _b64(bytes(step3))


SDES_MAX_CHARS = 512


def sdes_encrypt_detailed(data: str, key: str) -> dict:
    """Encrypt with S-DES and report every block.

    Two input shapes are accepted:
    - one 8-bit block ("01110010"): the output is the matching 8-bit block,
      which is the textbook example;
    - any other text: every UTF-8 byte is encrypted as its own block and the
      ciphertext comes back as Base64, like the DES and AES tools.
    """
    key_bits = sdes_core.normalize_key_bits(key)
    schedule = sdes_core.key_schedule(key_bits)
    text = (data or "").strip()

    if sdes_core.is_block_bits(text):
        cipher_bits = sdes_core.encrypt_block(text, key_bits)
        return {
            "mode": "binary",
            "key": key_bits,
            "k1": schedule["k1"],
            "k2": schedule["k2"],
            "ciphertext": cipher_bits,
            "ciphertext_hex": f"{int(cipher_bits, 2):02x}",
            "blocks": [{"plain_bits": text, "cipher_bits": cipher_bits,
                        "cipher_hex": f"{int(cipher_bits, 2):02x}"}],
        }

    if len(data or "") > SDES_MAX_CHARS:
        raise ValueError(f"S-DES is a teaching cipher: keep the text under {SDES_MAX_CHARS} characters.")
    blocks = []
    cipher_bytes = bytearray()
    for byte in (data or "").encode("utf-8"):
        plain_bits = f"{byte:08b}"
        cipher_bits = sdes_core.encrypt_block(plain_bits, key_bits)
        cipher_bytes.append(int(cipher_bits, 2))
        blocks.append({"plain_bits": plain_bits, "cipher_bits": cipher_bits,
                       "cipher_hex": f"{int(cipher_bits, 2):02x}"})
    return {
        "mode": "text",
        "key": key_bits,
        "k1": schedule["k1"],
        "k2": schedule["k2"],
        "ciphertext": _b64(bytes(cipher_bytes)),
        "ciphertext_hex": bytes(cipher_bytes).hex(),
        "blocks": blocks,
    }


def sdes_encrypt(data: str, key: str) -> str:
    """The ciphertext as a single string (binary block or Base64 text)."""
    return sdes_encrypt_detailed(data, key)["ciphertext"]


def sdes_encrypt_trace(data: str, key: str) -> dict:
    """The intermediate stages of the first S-DES block of this input.

    One 8-bit block is IP, fK1, SW, fK2 and IP^-1; text is encrypted byte by
    byte, so the first byte is traced and the answer says how many there are.
    """
    key_bits = sdes_core.normalize_key_bits(key)
    text = (data or "").strip()
    if sdes_core.is_block_bits(text):
        blocks = [text]
        mode = "binary"
    else:
        if len(data or "") > SDES_MAX_CHARS:
            raise ValueError(f"S-DES is a teaching cipher: keep the text under {SDES_MAX_CHARS} characters.")
        blocks = [f"{byte:08b}" for byte in (data or "").encode("utf-8")]
        mode = "text"
    if not blocks:
        raise ValueError("Enter a block or some text to trace.")
    trace = sdes_core.encrypt_block_trace(blocks[0], key_bits)
    return {"mode": mode, "key": key_bits, "block_count": len(blocks),
            "block_index": 1, **trace}


def aes_encrypt(data: str, key: str) -> str:
    key16 = _normalize_key(key, 16)
    return _b64(aes_encrypt_bytes(data.encode("utf-8"), key16))


def rsa_encrypt(message: str, e: int, n: int) -> str:
    """Encrypts a short message (must fit as an integer < n)."""
    m = text_to_int(message)
    c = rsa_encrypt_int(m, e, n)
    return str(c)


def rsa_encrypt_number(message: str, e: int, n: int) -> str:
    """Number mode: the input is the integer m itself, c = m^e mod n as a number.

    Kept apart from rsa_encrypt() on purpose: text mode reads the message's
    bytes, so "65" would become 0x3635 = 13877 instead of the number 65.
    """
    return str(rsa_core.rsa_encrypt_number(message, e, n))


def rsa_generate_keys(bits: int = 512):
    return generate_keypair(bits)
