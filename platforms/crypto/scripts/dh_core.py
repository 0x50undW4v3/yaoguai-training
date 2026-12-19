"""
Manual (educational) Diffie-Hellman key exchange.

The whole idea in three steps, all modulo a prime p:
    public key  = g^private mod p
    shared key  = (peer public key)^private mod p
Both sides land on the same number, g^(a*b) mod p, without ever sending a
private key.

The primes here are demo-sized (a few dozen bits) so every number fits on a
screen. Real deployments use 2048+ bit groups; a small p is brute-forceable
in seconds, which is exactly what makes it useful for teaching.
"""
import random

# Small primes used as the default search space for demo parameters.
_SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]

MIN_BITS = 8
MAX_BITS = 64


def is_prime(n: int) -> bool:
    """Deterministic Miller-Rabin for the sizes used here (n < 2^64)."""
    if n < 2:
        return False
    for prime in _SMALL_PRIMES:
        if n % prime == 0:
            return n == prime
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for base in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if base >= n:
            continue
        x = pow(base, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits: int) -> int:
    """A random odd prime of exactly `bits` bits."""
    if bits < 2:
        raise ValueError("prime size must be at least 2 bits")
    while True:
        candidate = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(candidate):
            return candidate


def _prime_factors(n: int) -> list:
    """Distinct prime factors of n, by trial division (n is demo-sized)."""
    factors = []
    divisor = 2
    while divisor * divisor <= n:
        if n % divisor == 0:
            factors.append(divisor)
            while n % divisor == 0:
                n //= divisor
        divisor += 1 if divisor == 2 else 2
    if n > 1:
        factors.append(n)
    return factors


def primitive_root(p: int) -> int:
    """The smallest generator of the multiplicative group modulo p.

    A generator g produces every value 1..p-1 as g^x mod p, which is what
    makes the shared secret cover the whole group instead of a small subset.
    """
    if p <= 3 or not is_prime(p):
        raise ValueError("p must be a prime greater than 3")
    factors = _prime_factors(p - 1)
    for g in range(2, p):
        if all(pow(g, (p - 1) // factor, p) != 1 for factor in factors):
            return g
    raise ValueError("no generator found for this p")


def generate_parameters(bits: int = 16) -> dict:
    """Pick a demo prime p and a generator g."""
    if bits < MIN_BITS or bits > MAX_BITS:
        raise ValueError(f"bits must be between {MIN_BITS} and {MAX_BITS} (demo-sized)")
    p = random_prime(bits)
    return {"p": p, "g": primitive_root(p), "bits": p.bit_length()}


def random_private_key(p: int) -> int:
    return random.randrange(2, p - 1)


def public_key(g: int, private_key: int, p: int) -> int:
    if not 1 < private_key < p:
        raise ValueError("private key must be between 2 and p-2")
    return pow(g, private_key, p)


def shared_secret(peer_public_key: int, private_key: int, p: int) -> int:
    if not 1 < peer_public_key < p:
        raise ValueError("the other side's public key must be between 2 and p-2")
    if not 1 < private_key < p:
        raise ValueError("private key must be between 2 and p-2")
    return pow(peer_public_key, private_key, p)


def exchange(bits: int = 16) -> dict:
    """A full two-party run: parameters, both key pairs and both secrets."""
    params = generate_parameters(bits)
    p, g = params["p"], params["g"]
    alice_private = random_private_key(p)
    bob_private = random_private_key(p)
    alice_public = public_key(g, alice_private, p)
    bob_public = public_key(g, bob_private, p)
    alice_secret = shared_secret(bob_public, alice_private, p)
    bob_secret = shared_secret(alice_public, bob_private, p)
    return {
        "p": p,
        "g": g,
        "bits": params["bits"],
        "alice_private": alice_private,
        "alice_public": alice_public,
        "bob_private": bob_private,
        "bob_public": bob_public,
        "alice_secret": alice_secret,
        "bob_secret": bob_secret,
        "secrets_match": alice_secret == bob_secret,
    }
