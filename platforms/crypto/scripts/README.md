# Cryptography / Encoding Flask API

An educational Flask REST API covering encoding, symmetric/asymmetric
encryption, hashing, and password-cracking integrations, built to be
consumed by a front-end web app.

## A. Topic inventory

| Category | Algorithm | In slides? | Implemented? |
|---|---|---:|---:|
| Basics | Plaintext/ciphertext/key terminology | Yes | N/A (concept only) |
| Basics | Symmetric vs asymmetric cryptosystems | Yes | N/A (concept only) |
| Basics | Stream cipher / One-Time Pad | Yes (mentioned, no algorithm detail) | Not practical from slides alone; OTP requires a truly random key as long as the message, so it isn't a "cracking/implementing" exercise - noted only |
| Basics | Block cipher concept | Yes | N/A (concept, covered by DES/AES) |
| Symmetric | DES (full 16-round, key schedule, Feistel, S-boxes) | Yes (detailed) | Yes - manual, `des_core.py`; the key schedule (PC-1, 16 shifts, PC-2) is exposed at `/api/encryption/des/key-schedule` |
| Symmetric | S-DES (simplified 2-round teaching cipher) | Yes (detailed, separate PDF/notebooks) | Yes - manual, `sdes_core.py`; `/api/encryption/sdes`, `/api/decryption/sdes` and `/api/encryption/sdes/keygen`. Verified against the published S-DES test vectors |
| Symmetric | IDEA, RC6 (named in a diagram only) | Yes (named only, no algorithm detail given) | Not implemented - no detail was given in the slides to implement correctly; noted here per the "identify but don't silently omit" instruction |
| Symmetric | AES | Requested explicitly (not detailed in slides) | Yes - manual, `aes_core.py` (AES-128, ECB+PKCS7) |
| Symmetric | 3DES / Triple DES | Requested explicitly | Yes - built on `des_core.py` (EDE2/EDE3) |
| Symmetric | XOR cipher | Requested explicitly | Yes - manual, `stream_core.py` |
| Symmetric | RC4 | Requested explicitly | Yes - manual, `stream_core.py` |
| Asymmetric | RSA (key generation, encryption, decryption) | Yes (detailed, worked example) | Yes - manual, `rsa_core.py`; `/api/encryption/rsa/generate-keys` returns p, q, n, phi(n), e and d |
| Asymmetric | Diffie-Hellman key exchange | Yes (detailed, worked example) | Yes - manual, `dh_core.py`; `/api/keyexchange/dh/parameters`, `/public-key`, `/shared-secret` and a two-party `/exchange`. Demo-sized primes (8-64 bits) |
| Asymmetric | Digital Signature Standard (DSS/DSA sign and verify) | Yes | Yes - manual, `dss_core.py`; `/api/signature/dss/parameters`, `/keygen`, `/sign`, `/verify`. Simplified parameters: 16-bit q over a 32-bit p |
| Composition | Pipeline mode: build it a step at a time (chain several algorithms) | Requested explicitly | Yes - `pipeline_core.py`; `GET /api/pipeline/algorithms`, `POST /api/pipeline/run` and `POST /api/pipeline/step`. Each step takes the standard payload (data + key/context metadata) and returns the next one; every step has its own Run button and every stage is logged as it runs |
| Hashing | Hash function concept, use cases | Yes | N/A (concept) |
| Hashing | MD5 (full algorithm: padding, buffers, 4 rounds of 16 steps) | Yes (detailed) | Yes - manual, `md5_core.py` |
| Hashing | SHA-1 | Requested explicitly (slides mention it by name only) | Yes - manual, `sha1_core.py` |
| Hashing | SHA-256 | Requested explicitly | Yes - manual, `sha256_core.py` |
| Hashing | bcrypt | Requested explicitly | Library-based (`bcrypt` package) - see note below |
| Cracking | John the Ripper | Requested explicitly | Yes - subprocess wrapper, `crack.py` |
| Cracking | Hashcat | Requested explicitly | Yes - subprocess wrapper, `crack.py` |
| Cracking | RockYou wordlist | Requested explicitly | Yes - default wordlist path, `rockyou.txt` (placeholder included - replace with the real file) |
| Cracking | Hashes.com lookup | Requested explicitly | Yes - real documented API, `hashescom.py` |

**Why bcrypt isn't manually implemented:** bcrypt's security comes from its
expensive, Blowfish-derived key schedule (`EksBlowfishSetup`) run many times
based on a configurable cost factor. Reimplementing this correctly and
safely from scratch is a significant undertaking with real security
pitfalls (e.g. getting the Blowfish P/S-box initialization or the OpenBSD
`$2b$` encoding subtly wrong), so this project uses the well-audited
`bcrypt` Python package instead and documents that choice rather than
presenting a toy version as production-safe.

**Why Hashes.com instead of CrackStation:** CrackStation's public form is
gated behind a Google reCAPTCHA that only a human in a browser can solve,
so no automated request - including one made by this app's own backend -
can ever succeed against it (confirmed against CrackStation's own published
source). Hashes.com, by contrast, publishes a real, documented API
(https://hashes.com/en/api) that takes a plain POST request and returns
JSON, no captcha involved, so it actually works when called from a
backend. It does require a free Hashes.com account and an API key, which
the person pastes into the Tools page themselves (never hardcoded here) -
see `hashescom.py`.

## B. Project structure

```text
API/
├── app.py              # Flask routes
├── encoding.py          # hex/base64/ascii/url encode+decode
├── decoding.py          # thin re-export of the decode half of encoding.py
├── encryption.py        # encrypt functions for every cipher
├── decryption.py        # decrypt functions for every cipher
├── hashing.py           # md5/sha1/sha256 (manual) + bcrypt (library)
├── crack.py             # John the Ripper / Hashcat subprocess wrappers
├── hashescom.py          # Hashes.com API integration (crowd-sourced "already cracked" lookup)
├── des_core.py          # manual DES (verified against FIPS 46-3 test vector) + key schedule
├── sdes_core.py         # manual S-DES (verified against the published S-DES vectors)
├── dh_core.py           # manual Diffie-Hellman (primes, generators, public keys, shared secret)
├── dss_core.py          # manual DSS/DSA signatures (uses the dh_core number theory)
├── pipeline_core.py     # pipeline engine: PipelineStep base class, step registry, stage log
├── keygen_core.py       # random keys in the shape each tool needs (DES odd parity, 10-bit S-DES, 16-byte AES)
├── aes_core.py           # manual AES-128 (verified against FIPS-197 test vector)
├── stream_core.py        # manual XOR and RC4
├── rsa_core.py           # manual RSA (prime gen, key gen, modpow)
├── md5_core.py           # manual MD5 (verified against hashlib)
├── sha1_core.py          # manual SHA-1 (verified against hashlib)
├── sha256_core.py        # manual SHA-256 (verified against hashlib)
├── requirements.txt
├── README.md
└── rockyou.txt           # placeholder - replace with the real wordlist
```

## C. Installation

```bash
pip install -r requirements.txt
```

## D. Running

```bash
python app.py
```

The API listens on `http://localhost:5000` by default.

### John the Ripper / Hashcat setup

These are **not** Python packages - they are separate command-line tools
that must be installed on the host OS and available on `PATH`:

- **John the Ripper**: `apt install john` (Debian/Ubuntu), or build from
  https://github.com/openwall/john. Verify with `john --version`.
- **Hashcat**: `apt install hashcat`, or download from https://hashcat.net.
  Verify with `hashcat --version`.

If a tool isn't found, the corresponding endpoint returns
`{"success": false, "error": "... is not installed or not on PATH."}`
rather than crashing.

### rockyou.txt

Replace the placeholder `rockyou.txt` in the project root with the real
RockYou wordlist (widely available for security research/education). The
cracking endpoints resolve this path relative to the project directory, so
no absolute path needs to be configured - just drop the real file in place
of the placeholder.

## E. API documentation

All endpoints accept and return JSON. Successful responses:
`{"success": true, "result": ...}`. Errors: `{"success": false, "error": "..."}`
with an appropriate HTTP status code (usually 400).

### Encoding / Decoding

| Method | Endpoint | Body | Example response |
|---|---|---|---|
| POST | `/api/encoding/hex/encode` | `{"data": "hi"}` | `{"result": "6869"}` |
| POST | `/api/encoding/hex/decode` | `{"data": "6869"}` | `{"result": "hi"}` |
| POST | `/api/encoding/base64/encode` | `{"data": "hi"}` | `{"result": "aGk="}` |
| POST | `/api/encoding/base64/decode` | `{"data": "aGk="}` | `{"result": "hi"}` |
| POST | `/api/encoding/ascii/encode` | `{"data": "hi"}` | `{"result": [104, 105]}` |
| POST | `/api/encoding/ascii/decode` | `{"data": "104,105"}` | `{"result": "hi"}` |
| POST | `/api/encoding/url/encode` | `{"data": "a b"}` | `{"result": "a%20b"}` |
| POST | `/api/encoding/url/decode` | `{"data": "a%20b"}` | `{"result": "a b"}` |

### Encryption / Decryption

Encryption returns base64 ciphertext in the JSON response (except RSA,
which uses a decimal integer string, matching the slides' `c = m^e mod n`).
Decryption auto-detects the input format: base64, hex, decimal byte lists
("221 184 52 ..."), or plain UTF-8 text are all accepted and converted
internally to the bytes each algorithm needs.

| Method | Endpoint | Body |
|---|---|---|
| POST | `/api/encryption/xor` | `{"data": "hi", "key": "k"}` |
| POST | `/api/decryption/xor` | `{"data": "<base64>", "key": "k"}` |
| POST | `/api/encryption/rc4` | `{"data": "hi", "key": "k"}` |
| POST | `/api/decryption/rc4` | `{"data": "<base64>", "key": "k"}` |
| POST | `/api/encryption/des` | `{"data": "hi", "key": "mykey123"}` |
| POST | `/api/decryption/des` | `{"data": "<base64>", "key": "mykey123"}` |
| POST | `/api/encryption/3des` | `{"data": "hi", "key1": "...", "key2": "...", "key3": "..." (optional)}` |
| POST | `/api/decryption/3des` | same shape |
| POST | `/api/encryption/aes` | `{"data": "hi", "key": "0123456789abcdef"}` |
| POST | `/api/decryption/aes` | `{"data": "<base64>", "key": "0123456789abcdef"}` |
| POST | `/api/encryption/des/key-schedule` | `{"key": "12345678"}` -> PC-1, C0/D0, the 16 shifts and the 16 round keys |
| POST | `/api/encryption/des/trace` | `{"data": "Hello Lab", "key": "12345678"}` -> every intermediate value of the first DES block: IP, L0/R0, and for each of the 16 rounds L(i-1), R(i-1), E(R), the round key, E(R) XOR K, the 8 S-box lookups (input, row, column, value) and L(i), R(i), then the preoutput and the ciphertext block |
| POST | `/api/encryption/sdes/trace` | `{"data": "01110010", "key": "1010000010"}` -> IP, fK1, SW, fK2 and IP^-1 for the first S-DES block, every value a bit string |
| POST | `/api/encryption/sdes` | `{"data": "01110010", "key": "1010000010"}` -> 8-bit block; text input is encrypted block by block |
| POST | `/api/decryption/sdes` | `{"data": "01110111", "key": "1010000010"}` |
| POST | `/api/encryption/sdes/keygen` | `{}` (random key) or `{"key": "1010000010"}` -> key, P10, C0/D0, K1, K2 |
| POST | `/api/encryption/rsa/generate-keys` | `{"bits": 512}` -> `{"p": ..., "q": ..., "n": ..., "phi": ..., "e": ..., "d": ...}` |
| POST | `/api/encryption/rsa` | `{"data": "hi", "e": ..., "n": ...}` |
| POST | `/api/decryption/rsa` | `{"data": "<int string>", "d": ..., "n": ...}` |

Keys for DES/AES are any UTF-8 string; they're padded/truncated to the
required byte length (8 bytes for DES, 16 for AES-128) - this is a teaching
convenience, not a secure key-derivation function.

### Generating a key

The **Generate key** button beside every key field asks the backend for a
random key in the shape that tool needs (`keygen_core.py`), so the format rules
live with the ciphers and not in the browser. Every key is printable ASCII, so
one character is one byte and the key survives the trip through a form field
and back as JSON.

| Method | Endpoint | Body |
|---|---|---|
| POST | `/api/keys/generate` | `{"algorithm": "des"}` -> `{"algorithm": "des", "key": "amb=bgnW", "keys": ["amb=bgnW"], "count": 1, "length_bytes": 8, "label": "DES", "note": "DES key: 8 bytes, odd parity on every byte."}` |

`algorithm` is one of `des`, `3des`, `aes` (also `aes-128`), `rc4`, `xor` or
`sdes` (also `s-des`), case and spaces ignored. `3des` answers with three
independent DES keys in `keys`; every other type answers with one. `key` repeats
the first entry for callers that only fill one field. An unknown algorithm is a
400 naming the known ones.

- **DES** (`des`, and each key of `3des`): 8 printable characters whose ASCII
  values already have an odd number of 1 bits, so every byte has odd parity the
  way DES keys are specified. DES itself ignores the parity bits (PC-1 drops
  them); the keys carry them because that is what a real DES key looks like.
- **AES-128**: 16 characters = 16 bytes.
- **RC4**: 16 characters.
- **XOR**: 16 hex digits (8 bytes) used as a repeating key.
- **S-DES**: 10 binary digits.

### Hashing

| Method | Endpoint | Body |
|---|---|---|
| POST | `/api/hashing/md5` | `{"data": "hi"}` |
| POST | `/api/hashing/sha1` | `{"data": "hi"}` |
| POST | `/api/hashing/sha256` | `{"data": "hi"}` |
| POST | `/api/hashing/bcrypt` | `{"data": "hi", "rounds": 12}` |
| POST | `/api/hashing/bcrypt/verify` | `{"data": "hi", "hash": "$2b$..."}` |

### Diffie-Hellman key exchange

| Method | Endpoint | Body |
|---|---|---|
| POST | `/api/keyexchange/dh/parameters` | `{"bits": 16}` -> `{"p": ..., "g": ..., "bits": ...}` |
| POST | `/api/keyexchange/dh/public-key` | `{"p": ..., "g": ..., "private_key": 6}` -> public key (a random private key is generated when it is omitted) |
| POST | `/api/keyexchange/dh/shared-secret` | `{"p": ..., "private_key": 6, "peer_public_key": ...}` |
| POST | `/api/keyexchange/dh/exchange` | `{"bits": 16}` -> both key pairs and both secrets, with `secrets_match` |

### DSS signatures

| Method | Endpoint | Body |
|---|---|---|
| POST | `/api/signature/dss/parameters` | `{"q_bits": 16, "p_bits": 32}` -> `{"p": ..., "q": ..., "g": ...}` |
| POST | `/api/signature/dss/keygen` | `{"p": ..., "q": ..., "g": ...}` (omit them to generate) -> `{"x": ..., "y": ...}` |
| POST | `/api/signature/dss/sign` | `{"data": "Hello Lab", "p": ..., "q": ..., "g": ..., "x": ...}` -> `{"r": ..., "s": ...}` |
| POST | `/api/signature/dss/verify` | `{"data": "Hello Lab", "p": ..., "q": ..., "g": ..., "y": ..., "r": ..., "s": ...}` -> `{"valid": true}` |

### Pipeline

| Method | Endpoint | Body |
|---|---|---|
| GET | `/api/pipeline/algorithms` | every step id, name, kind and its parameters |
| POST | `/api/pipeline/run` | `{"input": "Hello Lab", "steps": [{"algorithm": "des_encrypt", "params": {"key": "K1K1K1K1"}}, {"algorithm": "sha1"}]}` |
| POST | `/api/pipeline/step` | `{"data": "Hello Lab", "step": {"algorithm": "des_encrypt", "params": {"key": "K1K1K1K1"}}, "index": 1, "stage": 1}` |

The pipeline returns `output` (the last step's data), `outputs` (the named
values, e.g. `{"ciphertext": ..., "digest": ...}`) and `stages` (input,
output and metadata for every step).

`/api/pipeline/step` runs exactly one step and returns one `stage`, which is
what the builder's per-step **Run step** buttons use: `data` is the output of
the step above (or the plaintext input for the first step), `index` is the
step's position in the builder (used in error messages) and `stage` is the
number the page gives that stage in its log. Neither number is required.

### Cracking

| Method | Endpoint | Body |
|---|---|---|
| POST | `/api/crack/john` | `{"hash": "5d41...", "hash_type": "md5", "wordlist": "/optional/path"}` |
| POST | `/api/crack/hashcat` | same shape |
| POST | `/api/hashescom` | `{"hash": "5d41...", "api_key": "..."}` |

### Downloading a result

One endpoint does not answer in JSON: it hands the text back as a file.

| Method | Endpoint | Body |
|---|---|---|
| POST | `/api/download` | `{"text": "a499f4e2...", "filename": "sha256-digest.txt"}` -> the text as a `text/plain` attachment |

The file name goes through `secure_filename` and always ends in `.txt`, so
`{"filename": "sha256-digest"}` downloads as `sha256-digest.txt` and a name
with no usable characters falls back to `yaoguai-output.txt`. Empty or
whitespace-only `text` is refused with `400` and a readable error rather than
saved as an empty file. This is what the **Download** button beside every
tool's **Copy** button calls.

### Encrypted files (File Crypto)

| Method | Endpoint | Body |
|---|---|---|
| POST | `/api/file/transform` | multipart: `file`, `action` (`encrypt`/`decrypt`/`encode`/`decode`/`hash`/`verify`), `algo`, the key fields, `original_filename` |
| POST | `/api/file/encrypt/des` | multipart: `file`, `key` -> `<name>.des.enc` |
| POST | `/api/file/decrypt/des` | multipart: `file`, `key` -> the original file |
| POST | `/api/file/encrypt/hybrid` | multipart: `file`, `e`, `n` -> `{"encrypted_file_b64": ..., "encrypted_key": ..., "original_filename": ...}` |
| POST | `/api/file/decrypt/hybrid` | JSON: `{"encrypted_file_b64": ..., "encrypted_key": ..., "d": ..., "n": ...}` -> the original file |

Any file type is accepted (the 1 MB file limit is unchanged): the bytes are
encrypted as they are, so a `.pdf`, a `.png` or a `.docx` works exactly like a
`.txt` and the round trip is byte-identical.

**The DES file container.** A DES-encrypted file is no longer bare ciphertext:

```text
YGDES1\n | DES( YGDESF1 | name length (1 byte) | original name (UTF-8) | the file's bytes )
```

The original name travels inside the encryption, not in front of it, so it does
not leak to whoever holds the encrypted file, and decryption puts the file back
under the name it had. The leading `YGDES1` marker identifies the new shape; a
file without it is the plain ciphertext this API wrote before, and it still
decrypts (under the name in the request, since it never stored one).

Because the payload is padded by `_pad()`, decryption can check the padding and
the container marker: a wrong key, a file cut short, or a damaged block is a
`400` with a sentence a person can act on ("Wrong key, or the file was
damaged: ...") instead of a file full of garbage bytes. The hybrid route wraps
the same container in its RSA-wrapped session key, unchanged.

## F. curl examples

```bash
curl -X POST http://localhost:5000/api/hashing/md5 \
  -H "Content-Type: application/json" \
  -d '{"data": "hello"}'

curl -X POST http://localhost:5000/api/encryption/aes \
  -H "Content-Type: application/json" \
  -d '{"data": "hello world", "key": "mysecretkey12345"}'

curl -X POST http://localhost:5000/api/encryption/rsa/generate-keys \
  -H "Content-Type: application/json" \
  -d '{"bits": 512}'

curl -X POST http://localhost:5000/api/encryption/sdes \
  -H "Content-Type: application/json" \
  -d '{"data": "01110010", "key": "1010000010"}'

curl -X POST http://localhost:5000/api/pipeline/run \
  -H "Content-Type: application/json" \
  -d '{"input": "Hello Lab", "steps": [{"algorithm": "des_encrypt", "params": {"key": "K1K1K1K1"}}, {"algorithm": "sha1"}]}'

curl -X POST http://localhost:5000/api/pipeline/step \
  -H "Content-Type: application/json" \
  -d '{"data": "Hello Lab", "step": {"algorithm": "des_encrypt", "params": {"key": "K1K1K1K1"}}, "index": 1, "stage": 1}'

curl -X POST http://localhost:5000/api/crack/john \
  -H "Content-Type: application/json" \
  -d '{"hash": "5d41402abc4b2a76b9719d911017c592", "hash_type": "md5"}'
```

## G. Security notes

- All block ciphers here use ECB mode with PKCS7 padding for simplicity.
  ECB leaks patterns in the plaintext and should never be used in real
  systems - use an authenticated mode like AES-GCM with a random IV/nonce
  for anything beyond learning the algorithm's internals.
- DES, 3DES, XOR, and RC4 are legacy/broken for real security use and are
  included for educational/historical purposes only (DES's 56-bit
  effective key is brute-forceable; RC4 has known biases; XOR is trivially
  broken with known-plaintext).
- MD5 and SHA-1 are cryptographically broken for collision resistance and
  should not be used for digital signatures or certificate hashing; they
  remain useful for teaching and some non-adversarial checksums.
- The manual RSA here generates small (demo-sized) keys by default and is
  not constant-time - do not use it for real secrets. Use 2048+ bit keys
  and a vetted library (e.g. `cryptography`) for production RSA.
- S-DES has 1024 possible keys and DSS runs here on a 16-bit q, so both
  are classroom-sized: they show the structure of the real algorithms, not
  their security. Real DSS uses a 160+ bit q and 1024+ bit p.
- `crack.py` never builds shell command strings; it only calls
  `subprocess.run([...])` with explicit argument lists.
