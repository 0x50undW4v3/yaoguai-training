# YAOGUAI Cryptography Training Ground — User Manual

YAOGUAI (妖怪) is a hands-on cryptography curriculum and interactive workbench designed for learning encoding, symmetric and asymmetric ciphers, cryptographic hashing, hash cracking, and secure file encryption.

---

## 1. Running the Application

To run the application locally on your computer:

```bash
cd scripts
pip install -r requirements.txt
python app.py
```

This starts the unified Flask server hosting both the REST API and the frontend website, automatically opening your default web browser at `http://127.0.0.1:5000/`. To stop the server at any time, press `Ctrl+C` in your terminal.

---

## 2. Tools Workbench Overview

Navigate to **Tools** in the top navigation bar (`tools.html`) to access the interactive cryptography workbench:
- **Sidebar**: Select any cryptographic primitive organized by category: Encoding (Hex, Base64, ASCII, URL), Encryption (XOR, RC4, DES, DES round keys, 3DES, AES, S-DES, RSA, RSA key generation, Diffie-Hellman, DSS signatures), Hashing (MD5, SHA-1, SHA-256, bcrypt), Cracking, Pipeline, and File Crypto.
- **Mode Switch**: Toggle between operations (e.g., Encode / Decode, Encrypt / Decrypt, Hash / Verify).
- **Output → Input**: Instantly copies the current result into the input box to chain operations together.
- **Raw response**: every run opens a collapsible block under the output showing the exact JSON the API returned, with a **Copy** button. Nothing the backend computes is hidden: if a value is not in the readable output, it is in there.
- **Download**: the **Download** button beside **Copy** saves the output as a `.txt` file, so a result can leave the page as a file and not only on the clipboard. It saves exactly what the output box holds, under a name that says what it is: `des-ciphertext.txt`, `des-round-keys.txt`, `sha256-digest.txt`, `rsa-keypair.txt`, `dh-shared-secret.txt`, `dss-signature.txt`, and `<tool>-<operation>.txt` for anything not listed. On **Pipeline** it saves the whole stage log as readable text, every stage in the order they ran, not just the last output. In **File Crypto**, **Download key** saves the RSA-wrapped session key next to **Copy key**. The file is produced by `POST /api/download` with `{"text": "…", "filename": "…"}`, which returns the text as an attachment named by `filename` with `.txt` enforced; an empty text comes back as an error rather than an empty file.
- **Clear**: empties the tool so the next run starts fresh: the input box, every key and text field back to its placeholder, the output, the working under the form, the raw-response block (collapsed and emptied) and the status line. It keeps your settings: the Encrypt/Decrypt switch, the RSA Text/Number switch, the dropdowns and a remembered Hashes.com API key. On **Pipeline** it clears the input, the output, the stage log and the steps.
- **Generate key**: every tool that takes a key has a **Generate key** button beside the key field. One press fills the field with a random key made by the backend, in the exact shape that tool needs: DES gets 8 bytes with odd parity on every byte, 3DES gets three independent 8-byte keys (one press fills all three fields), AES-128 gets 16 bytes, RC4 a 16-character key, XOR 16 hex digits, S-DES a 10-bit key. The same button is on the **DES round keys** tool, on every key-taking step in the **Pipeline**, and on the key fields of **File Encrypt** and **File Decrypt**. A key you type yourself works exactly as before. Keys come from `POST /api/keys/generate` with `{"algorithm": "des" | "3des" | "aes" | "rc4" | "xor" | "sdes"}`, which returns `key` (the first key), `keys` (one per field to fill), `length_bytes` and a one-line `note`; an unknown algorithm is a 400 with a message naming the known ones. RSA and RSA key generation keep their own **Generate keys** button, and Diffie-Hellman and DSS keep their **Key pair** modes.
- **API Status**: The top bar chip monitors real-time connectivity to the local Flask backend.

---

## 3. File Cryptography: Encryption, Encoding & Hashing

The **File Crypto** section supports full-file operations across all algorithms in the curriculum with client validation, progress indicators, and automatic downloads:

### File Encrypt / Encode / Hash
1. **Encryption**:
   - Choose **File Encrypt** and select **Encryption**.
   - Pick your algorithm: **DES**, **AES-128**, **Triple DES (3DES)**, **RC4**, **XOR**, or **Hybrid RSA+DES**.
   - Upload your file (any type up to 1 MB — `.txt`, `.pdf`, `.png`, `.docx`; the bytes are what get encrypted, so nothing is read as text and nothing is changed), supply the required key(s), and click **Encrypt & Download**. Your browser immediately downloads `<filename>.<algo>.enc`.
   - **DES** and **Hybrid RSA+DES** keep the original file name inside the encrypted file, so decryption gives the file back under the name it had, byte for byte.
   - In **Hybrid RSA+DES** mode: paste your RSA modulus `n` and exponent `e` (generated with the RSA tool). The file is downloaded as `.hybrid.enc` and the RSA-encrypted session key is displayed on screen with a one-click **Copy key** button.
2. **Encoding**:
   - Select **Encoding** to transform file bytes into text representation: **Base64** (`.b64`), **Hexadecimal** (`.hex`), **ASCII codes** (`.ascii`), or **URL encoding** (`.url`).
   - No secret key is needed. Click **Encode & Download** to save the encoded file.
3. **Hashing**:
   - Select **Hashing** to compute cryptographic digests: **MD5**, **SHA-1**, **SHA-256**, or **bcrypt** (with adjustable cost factor).
   - Click **Compute Hash** to inspect the hash on screen, copy it to clipboard, or download an industry-standard checksum file (`<filename>.<algo>`).

### File Decrypt / Decode / Verify
1. **Decryption**:
   - Choose **File Decrypt** and select **Decryption**.
   - Pick your algorithm (**DES**, **AES-128**, **3DES**, **RC4**, **XOR**, or **Hybrid RSA+DES**).
   - Upload the encrypted file, provide the matching secret key (or for Hybrid: encrypted session key, private exponent `d`, and modulus `n`), and enter the target filename (automatically suggested).
   - Click **Decrypt & Download** to recover your original file. A DES file gives back the name it was encrypted under, whatever the name field says. A wrong key, or a file that was cut short or damaged, comes back as a plain error ("Wrong key, or the file was damaged...") rather than as garbage bytes in a file.
2. **Decoding**:
   - Select **Decoding** to reverse **Base64**, **Hexadecimal**, **ASCII codes**, or **URL encoding** back to the original file bytes.
   - Click **Decode & Download**.
3. **Hash Verify**:
   - Select **Hash Verify** to audit file integrity against an expected checksum.
   - Upload the file, select the algorithm (**MD5**, **SHA-1**, **SHA-256**, or **bcrypt**), paste the expected hash, and click **Verify Checksum** to receive an instant match/mismatch status.

---

## 4. Hash Cracking & Identification

Under **Crack a hash**, three dedicated modes assist with CTF challenges and audits:
1. **Crack (sample wordlist)**: Fast offline dictionary attack across MD5, SHA-1, and SHA-256 using the built-in wordlist.
2. **Crack (Hashes.com)**: Online crowd-sourced database lookup via the Hashes.com API. Enter your personal API key once (persisted safely in your browser's local storage).
3. **Identify algorithm**: Queries the Hashes.com Hash Identifier API to inspect hash length, format, and salt patterns, automatically identifying probable algorithm candidates without requiring hash type selection or an API key.

---

## 5. S-DES, Key Exchange, Signatures and Pipelines

- **S-DES**: simplified DES, one 8-bit block at a time with a 10-bit key. **Generate key** makes a random key (or explains the key you typed), **Encrypt** and **Decrypt** accept either a single block such as `01110010` or any text, which is processed block by block. The working (K1, K2 and every block) is printed under the form.
- **DES round keys**: the DES key schedule step by step: PC-1, the 28-bit halves C0 and D0, all 16 left shifts and the 16 round keys produced by PC-2.
- **DES**: encrypt and decrypt with one 8-byte key, and every run also prints the key schedule for the key you used: C0/D0, each round's left shift and the 16 round keys K1..K16, under the ciphertext in the output box and step by step in the panel under the form. **Output → Input** still copies only the ciphertext, so decrypting a result is one click.
- **Round trace (DES and S-DES)**: on either tool's **Encrypt** mode, switch on **Show the intermediate rounds** and the run also prints every value inside the cipher, for the first block, in the panel under the form. S-DES shows IP, fK1 (E/P, the XOR with K1, both S-boxes, P4), the SW swap, fK2 and IP^-1, all as bit strings. DES shows IP, L0/R0 and then each of the 16 rounds: L(i-1), R(i-1), E(R), the round key K(i), E(R) XOR K, every S-box lookup with its row and column, the 32-bit S output, f(R,K) and the resulting L(i), R(i), ending on IP^-1 and the ciphertext block. The trace is off by default (16 rounds of bit strings is a lot of text), it does not change the output box, so **Output → Input** and **Download** still carry only the ciphertext, and it is the first block of a longer input that is traced — the header says "block 1 of N".
- **Diffie-Hellman**: **Parameters** picks a demo prime p and a generator g, **Public key** turns a private key into a public key, **Shared secret** computes the shared number from the other side's public key, and **Two-party demo** runs a whole exchange for both sides.
- **DSS signatures**: **Parameters** picks p, q and g, **Key pair** creates the private key x and public key y, **Sign** signs the message in the input box, and **Verify** checks a signature against y.
- **RSA**: a public-key demo with two input modes. **Text** reads the message's bytes as one integer, so keep the message short (this is the original behaviour). **Number** reads the input as a plain whole number m: encryption returns m^e mod n and decryption returns c^d mod n as a number, which is how the course slides teach it (n = 3127, e = 3, m = 3 -> 27, and 27^d with d = 2011 gives 3 back). Number mode rejects non-integers and an m that is not smaller than n, with a message naming the values. **Generate keys** inside the tool fills n, e and d and prints p, q, n, phi(n), e and d in the detail panel.
- **RSA key generation**: produces a full key pair and shows p, q, n, phi(n), e and d.
- **Pipeline**: chain algorithms one step at a time. Pick an algorithm, add it, fill in its parameters, then press **Run step** on that card: the step works on the output of the step above (the input box for the first step) and appends one stage to the stage log under the builder, so the log grows as you work and nothing already logged is run again. Steps are grouped in the picker as **Decrypt / decode**, **Encrypt / encode**, **Symmetric** (RC4, XOR: the same step both ways) and **Hash** (one-way). Each card's **input** dropdown picks where its data comes from: the step above, the input box, or any earlier step's output, which is how you decrypt a ciphertext that a hash step sits after. **Remove** deletes a step, **Clear log** empties the stage log, **Reset builder** clears both, and **Run all steps** still runs the whole chain from the top. The stage log shows each stage's number, algorithm, parameters, input, output, named outputs and time in ms; a step that fails shows its error on the card and leaves the log untouched. **Load DES -> SHA-1 example** fills in the example from the project brief: `Hello Lab` -> DES encrypt with K1 -> SHA-1 over the ciphertext, returning `{ciphertext, digest}`. **RSA encrypt (number)** and **RSA decrypt (number)** are the pipeline's numeric RSA steps, for data that is a whole number rather than text.

---

## 6. Lessons & CTF Challenges

Click **Encoding**, **Encryption**, or **Hashing** in the top navigation bar to explore interactive lessons. Read historical context and algorithm specifications, solve comprehension checkpoints, and solve end-of-module CTF challenges by recovering secret flags in the `flag{...}` format. Mark each lesson complete to track your overall curriculum progress.
