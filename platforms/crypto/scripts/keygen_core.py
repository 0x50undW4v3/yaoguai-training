"""Random keys in the exact shape each tool needs.

Keys are made here, on the server, not in the browser: the rules belong with the
ciphers. DES wants an odd parity bit in every byte, S-DES wants exactly 10 bits,
AES-128 wants 16 bytes, and a key that only looks right in one field breaks the
cipher the moment it is used.

A generated key also has to survive the trip the page makes with it: it is shown
in a text field, sent back as JSON and encoded as UTF-8 on the way in. So every
key is printable ASCII with no quotes and no backslash, one character to one
byte: the bytes the field holds are the bytes the cipher gets.

Run:  python -m unittest discover -s platforms/crypto/tests
"""
import secrets

# Printable ASCII minus the characters a text field or an HTML attribute would
# have to escape, so a key stays one plain token on the page. No quotes, no
# backslash, and no ampersand: the file tools draw a remembered key back into
# their markup, and an ampersand there could start an HTML entity.
KEY_ALPHABET = ("abcdefghijklmnopqrstuvwxyz"
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "0123456789"
                "!#%*+-=?@^_~")

# DES parity: the low bit of every byte is its parity bit, and DES keys use odd
# parity, so each byte holds an odd number of 1 bits. Every character below
# already has an odd number of 1 bits in its ASCII value, so a key drawn from
# this alphabet is odd-parity byte by byte without a fix-up pass.
DES_ALPHABET = "".join(ch for ch in KEY_ALPHABET if bin(ord(ch)).count("1") % 2 == 1)


def _pick(alphabet: str, length: int) -> str:
    """`length` characters drawn at random from `alphabet` (secrets, not random)."""
    return "".join(secrets.choice(alphabet) for _ in range(length))


def des_key() -> str:
    """8 bytes of printable text with odd parity on every byte."""
    return _pick(DES_ALPHABET, 8)


def aes_key() -> str:
    """16 bytes: exactly the AES-128 key length."""
    return _pick(KEY_ALPHABET, 16)


def rc4_key() -> str:
    """16 random characters, a sensible RC4 stream key."""
    return _pick(KEY_ALPHABET, 16)


def xor_key() -> str:
    """16 hex digits (8 bytes): a repeating XOR key of a usable length."""
    return secrets.token_hex(8)


def sdes_key() -> str:
    """10 bits as binary text, the S-DES key length."""
    return format(secrets.randbits(10), "010b")


def odd_parity(text: str) -> bool:
    """True when every byte of `text` has an odd number of 1 bits."""
    return all(bin(byte).count("1") % 2 == 1 for byte in text.encode("utf-8"))


# One entry per kind of key a tool asks for. "keys" is how many fields the
# answer fills: 3DES needs three independent keys, everything else one.
ALGORITHMS = {
    "des":  {"label": "DES", "keys": 1, "make": des_key,
             "note": "DES key: 8 bytes, odd parity on every byte."},
    "3des": {"label": "3DES", "keys": 3, "make": des_key,
             "note": "Three independent DES keys, 8 bytes each, odd parity on every byte."},
    "aes":  {"label": "AES-128", "keys": 1, "make": aes_key,
             "note": "AES-128 key: 16 bytes."},
    "rc4":  {"label": "RC4", "keys": 1, "make": rc4_key,
             "note": "RC4 key: 16 random characters."},
    "xor":  {"label": "XOR", "keys": 1, "make": xor_key,
             "note": "XOR key: 16 hex digits (8 bytes), used as a repeating key."},
    "sdes": {"label": "S-DES", "keys": 1, "make": sdes_key,
             "note": "S-DES key: 10 bits."},
}

# The names the page and the docs use, mapped onto the entries above.
ALIASES = {
    "aes-128": "aes", "aes128": "aes", "aes_128": "aes",
    "s-des": "sdes", "s_des": "sdes", "sdes10": "sdes",
    "des3": "3des", "triple-des": "3des", "tripledes": "3des", "3-des": "3des",
    "triple des": "3des",
}


def generate(algorithm: str) -> dict:
    """A fresh random key (or key set) for `algorithm`.

    Returns {"algorithm", "label", "key", "keys", "count", "length_bytes",
    "note"}: "keys" holds one entry per field the caller should fill and "key"
    repeats the first for the single-key callers.
    """
    name = str(algorithm or "").strip().lower()
    name = ALIASES.get(name, name)
    spec = ALGORITHMS.get(name)
    if spec is None:
        raise ValueError("Unknown key type '" + str(algorithm or "") + "'. Known types: "
                         + ", ".join(sorted(ALGORITHMS)) + ".")
    keys = [spec["make"]() for _ in range(spec["keys"])]
    return {
        "algorithm": name,
        "label": spec["label"],
        "key": keys[0],
        "keys": keys,
        "count": len(keys),
        "length_bytes": len(keys[0].encode("utf-8")),
        "note": spec["note"],
    }
