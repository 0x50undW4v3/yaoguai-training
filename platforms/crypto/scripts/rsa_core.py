"""
Manual (educational) RSA implementation, following the slides' mechanism:
1) choose primes p, q
2) n = p*q, phi = (p-1)*(q-1)
3) choose e coprime with phi
4) d = modular inverse of e mod phi
Encryption: c = m^e mod n. Decryption: m = c^d mod n.
Uses small Miller-Rabin primality test to generate demo-sized primes;
real RSA needs 1024+ bit primes, which this is NOT intended to produce.

Two input shapes are supported, and they never share code:
  - text   : the message's UTF-8 bytes are read as one big integer (text_to_int)
  - number : the message IS the integer m, so m = 65 encrypts to 65^e mod n
             and the course slides' examples (n=3127, e=3, m=3 -> 27) work.
"""
import random
import re


def _is_probable_prime(n, rounds=20):
    if n < 2:
        return False
    for p in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31]:
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits):
    while True:
        candidate = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(candidate):
            return candidate


def _egcd(a, b):
    if a == 0:
        return b, 0, 1
    g, x1, y1 = _egcd(b % a, a)
    return g, y1 - (b // a) * x1, x1


def _modinv(a, m):
    g, x, _ = _egcd(a, m)
    if g != 1:
        raise ValueError("modular inverse does not exist")
    return x % m


def generate_keypair(bits=512):
    p = _generate_prime(bits // 2)
    q = _generate_prime(bits // 2)
    while q == p:
        q = _generate_prime(bits // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    if phi <= e:
        e = 3
    while _egcd(e, phi)[0] != 1:
        e += 2
    d = _modinv(e, phi)
    return {"n": n, "e": e, "d": d, "p": p, "q": q, "phi": phi}


def rsa_encrypt_int(m: int, e: int, n: int) -> int:
    if m >= n:
        raise ValueError("message integer must be smaller than modulus n")
    return pow(m, e, n)


def rsa_decrypt_int(c: int, d: int, n: int) -> int:
    return pow(c, d, n)


# Base-10 digits only: int() alone would also accept "1_0", "0x10"-like text
# and non-ASCII digits, which would make "number mode" quietly ambiguous.
_NUMBER_RE = re.compile(r"[+-]?[0-9]+", re.ASCII)


def parse_number(value, field="message") -> int:
    """Read a whole number typed as text, with a readable error."""
    raw = "" if value is None else str(value).strip()
    if raw == "":
        raise ValueError(f"Number mode needs a {field}: type a whole number, e.g. 65.")
    if not _NUMBER_RE.fullmatch(raw):
        raise ValueError(f"Number mode needs a base-10 whole number, but the {field} is '{raw}'. Digits only, e.g. 65.")
    return int(raw)


def _check_modulus(n: int) -> None:
    if n < 2:
        raise ValueError(f"The modulus n must be a whole number greater than 1, not {n}.")


def rsa_encrypt_number(message, e: int, n: int) -> int:
    """Encrypt a plain number: c = m^e mod n.

    The slide example: n=3127, e=3, m=3 -> 27.
    """
    _check_modulus(n)
    m = parse_number(message, "message integer m")
    if m < 0:
        raise ValueError("Number mode needs a non-negative message integer m.")
    if m >= n:
        raise ValueError(f"Message integer m = {m} must be smaller than the modulus n = {n}. "
                         "Use a smaller m, or generate a bigger key pair.")
    return rsa_encrypt_int(m, e, n)


def rsa_decrypt_number(ciphertext, d: int, n: int) -> int:
    """Decrypt a plain-number ciphertext: m = c^d mod n.

    The slide example: n=3127, d=2011, c=27 -> 3.
    """
    _check_modulus(n)
    c = parse_number(ciphertext, "ciphertext integer c")
    if c < 0:
        raise ValueError("Number mode needs a non-negative ciphertext integer c.")
    if c >= n:
        raise ValueError(f"Ciphertext integer c = {c} must be smaller than the modulus n = {n}.")
    return rsa_decrypt_int(c, d, n)


def text_to_int(text: str) -> int:
    return int.from_bytes(text.encode("utf-8"), "big")


def int_to_text(value: int) -> str:
    length = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(length, "big").decode("utf-8", errors="replace")
