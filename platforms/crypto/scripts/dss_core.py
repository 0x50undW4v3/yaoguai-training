"""
Manual (educational) DSS / DSA digital signatures.

DSS signs with a hash of the message and a per-signature random number k:
    r = (g^k mod p) mod q
    s = k^-1 * (H(m) + x*r) mod q          -> the signature is the pair (r, s)
Verification recomputes the same value from the public key y:
    w  = s^-1 mod q
    u1 = H(m) * w mod q,  u2 = r * w mod q
    v  = ((g^u1 * y^u2) mod p) mod q       -> valid when v == r

The parameters here are simplified for a classroom: q is 16 bits and p is
about 32 bits, where real DSA uses 160+ and 1024+ bits. With parameters this
small an attacker can solve the discrete logarithm, so this proves the flow,
not the security. The hash is SHA-1, reduced modulo q, as DSS was specified.
"""
import random

from dh_core import is_prime, random_prime
from sha1_core import sha1

DEFAULT_Q_BITS = 16
DEFAULT_P_BITS = 32


def mod_inverse(value: int, modulus: int) -> int:
    """The number x with value*x = 1 (mod modulus), by the extended Euclid."""
    value %= modulus
    if value == 0:
        raise ValueError("0 has no modular inverse")
    old_r, r = value, modulus
    old_s, s = 1, 0
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    if old_r != 1:
        raise ValueError("no modular inverse exists")
    return old_s % modulus


def generate_parameters(q_bits: int = DEFAULT_Q_BITS, p_bits: int = DEFAULT_P_BITS) -> dict:
    """Pick q, then p = k*q + 1, then a generator g of the order-q subgroup."""
    if q_bits < 4 or q_bits > 32:
        raise ValueError("q_bits must be between 4 and 32 (demo-sized)")
    if p_bits < q_bits + 8 or p_bits > 64:
        raise ValueError("p_bits must be at least q_bits + 8 and at most 64 (demo-sized)")
    q = random_prime(q_bits)
    while True:
        # k must be even: q is odd, so k*q+1 is odd (and can be prime) only then
        k = (random.getrandbits(p_bits - q_bits) | 2) & ~1
        p = k * q + 1
        if p.bit_length() == p_bits and is_prime(p):
            break
    while True:
        h = random.randrange(2, p - 1)
        g = pow(h, (p - 1) // q, p)
        if g > 1:
            break
    return {"p": p, "q": q, "g": g, "q_bits": q.bit_length(), "p_bits": p.bit_length()}


def generate_keypair(p: int, q: int, g: int) -> dict:
    """Private key x in [1, q-1]; public key y = g^x mod p."""
    x = random.randrange(1, q)
    return {"x": x, "y": pow(g, x, p)}


def hash_to_int(message: str) -> int:
    """SHA-1 of the message as an integer (the DSS hash function)."""
    return int.from_bytes(sha1(message.encode("utf-8")), "big")


def sign(message: str, p: int, q: int, g: int, x: int) -> dict:
    """Sign a message. Returns r, s and the random k that was used."""
    if not 1 <= x < q:
        raise ValueError("private key x must be between 1 and q-1")
    digest = hash_to_int(message)
    hash_value = digest % q
    for _ in range(64):
        k = random.randrange(1, q)
        r = pow(g, k, p) % q
        if r == 0:
            continue
        s = (mod_inverse(k, q) * (hash_value + x * r)) % q
        if s == 0:
            continue
        return {"r": r, "s": s, "k": k, "hash": hash_value,
                "hash_hex": f"{digest:040x}", "message": message}
    raise ValueError("could not build a signature with these parameters; generate new ones")


def verify(message: str, p: int, q: int, g: int, y: int, r: int, s: int) -> dict:
    """Check a signature. Returns the verdict plus the values that decide it."""
    if not (0 < r < q and 0 < s < q):
        return {"valid": False, "reason": "r and s must both be between 1 and q-1"}
    hash_value = hash_to_int(message) % q
    w = mod_inverse(s, q)
    u1 = (hash_value * w) % q
    u2 = (r * w) % q
    v = ((pow(g, u1, p) * pow(y, u2, p)) % p) % q
    return {"valid": v == r, "hash": hash_value, "w": w, "u1": u1, "u2": u2,
            "v": v, "r": r, "s": s}
