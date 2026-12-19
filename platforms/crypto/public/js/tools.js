/* ============================================================
   tools.js — CyberChef-style workbench. Every operation calls the
   Flask API through CryptoAPI (js/api.js); nothing is computed here.
   ============================================================ */

const T = CryptoAPI;
/* A key field that can also be filled for you. `gen` names the key the backend
   makes for that field (DES odd parity, AES 16 bytes, S-DES 10 bits, ...), and
   `genFields` lists the fields one press fills, because 3DES needs three
   independent keys at once. A field without `gen` is typed by hand only. */
const KEY = (gen) => ({ id: "key", label: "Key", placeholder: "secret key", gen });
const asText = (v) => Array.isArray(v) ? v.join(", ") : (typeof v === "boolean" ? String(v) : v);

/* Each tool: modes[] with run(input, params) -> API promise, and endpoint text. */
const TOOLS = [
  { group: "Encoding" },
  { id: "hex", name: "Hexadecimal", desc: "Bytes as base-16 text. Encoding only — no secret.",
    modes: [
      { name: "Encode", endpoint: "/api/encoding/hex/encode", run: (i) => T.encoding.hexEncode(i) },
      { name: "Decode", endpoint: "/api/encoding/hex/decode", run: (i) => T.encoding.hexDecode(i.replace(/\s+/g, "")) } ] },
  { id: "base64", name: "Base64", desc: "Binary-safe text encoding. Encoding only — no secret.",
    modes: [
      { name: "Encode", endpoint: "/api/encoding/base64/encode", run: (i) => T.encoding.b64Encode(i) },
      { name: "Decode", endpoint: "/api/encoding/base64/decode", run: (i) => T.encoding.b64Decode(i.trim()) } ] },
  { id: "ascii", name: "ASCII codes", desc: "Characters as decimal codes, e.g. 72, 105.",
    modes: [
      { name: "Encode", endpoint: "/api/encoding/ascii/encode", run: (i) => T.encoding.asciiEncode(i) },
      { name: "Decode", endpoint: "/api/encoding/ascii/decode", run: (i) => T.encoding.asciiDecode(i.trim().split(/[\s,]+/).filter(Boolean).join(",")) } ] },
  { id: "url", name: "URL encoding", desc: "Percent-encoding used in web addresses.",
    modes: [
      { name: "Encode", endpoint: "/api/encoding/url/encode", run: (i) => T.encoding.urlEncode(i) },
      { name: "Decode", endpoint: "/api/encoding/url/decode", run: (i) => T.encoding.urlDecode(i) } ] },

  { group: "Encryption" },
  { id: "xor", name: "XOR", desc: "Repeating-key XOR. Ciphertext: Base64, hex, decimal, or plain text (auto-detected).", params: [KEY("xor")],
    modes: [
      { name: "Encrypt", endpoint: "/api/encryption/xor", run: (i, p) => T.encryption.xor(i, p.key) },
      { name: "Decrypt", endpoint: "/api/decryption/xor", run: (i, p) => T.decryption.xor(i.trim(), p.key) } ] },
  { id: "rc4", name: "RC4", desc: "Stream cipher. Ciphertext: Base64, hex, decimal, or plain text (auto-detected).", params: [KEY("rc4")],
    modes: [
      { name: "Encrypt", endpoint: "/api/encryption/rc4", run: (i, p) => T.encryption.rc4(i, p.key) },
      { name: "Decrypt", endpoint: "/api/decryption/rc4", run: (i, p) => T.decryption.rc4(i.trim(), p.key) } ] },
  { id: "des", name: "DES", desc: "56-bit block cipher. The key is padded or cut to 8 bytes. Every run also prints the 16 round keys this key produces. Switch on the round trace to see each of the 16 rounds bit by bit. Ciphertext: Base64, hex, decimal, or plain text (auto-detected).", params: [KEY("des")],
    modes: [
      { name: "Encrypt", endpoint: "/api/encryption/des", run: (i, p) => withDesSchedule("Encrypt", p.key, () => T.encryption.des(i, p.key),
          () => (state.showRounds && i.trim() ? T.encryption.desTrace(i, p.key) : null)) },
      { name: "Decrypt", endpoint: "/api/decryption/des", run: (i, p) => withDesSchedule("Decrypt", p.key, () => T.decryption.des(i.trim(), p.key)) } ] },
  { id: "des-keys", name: "DES round keys", desc: "The DES key schedule step by step: one 8-byte key, PC-1, the two 28-bit halves, all 16 left shifts and PC-2.",
    params: [ { id: "deskey", label: "Key (8 bytes, padded or cut)", placeholder: "12345678", gen: "des" } ],
    modes: [
      { name: "Key schedule", endpoint: "/api/encryption/des/key-schedule", needsInput: false,
        run: (i, p) => T.encryption.desKeySchedule(p.deskey).then(fmtDesSchedule) } ] },
  { id: "3des", name: "Triple DES", desc: "DES applied three times. Leave key 3 empty to reuse key 1.",
    params: [ { id: "key1", label: "Key 1", placeholder: "first key", gen: "3des", genFields: ["key1", "key2", "key3"] }, { id: "key2", label: "Key 2", placeholder: "second key" }, { id: "key3", label: "Key 3 (optional)", placeholder: "third key", optional: true } ],
    modes: [
      { name: "Encrypt", endpoint: "/api/encryption/3des", run: (i, p) => T.encryption.des3(i, p.key1, p.key2, p.key3 || undefined) },
      { name: "Decrypt", endpoint: "/api/decryption/3des", run: (i, p) => T.decryption.des3(i.trim(), p.key1, p.key2, p.key3 || undefined) } ] },
  { id: "aes", name: "AES-128", desc: "Modern block cipher. The key is padded or cut to 16 bytes. Ciphertext: Base64, hex, decimal, or plain text (auto-detected).", params: [KEY("aes")],
    modes: [
      { name: "Encrypt", endpoint: "/api/encryption/aes", run: (i, p) => T.encryption.aes(i, p.key) },
      { name: "Decrypt", endpoint: "/api/decryption/aes", run: (i, p) => T.decryption.aes(i.trim(), p.key) } ] },
  { id: "sdes", name: "S-DES", desc: "Simplified DES: one 8-bit block, a 10-bit key and two rounds. Enter a block such as 01110010 for the textbook result, or any text to run it block by block. Switch on the round trace to see IP, fK1, SW, fK2 and IP^-1.",
    params: [ { id: "sdes_key", label: "10-bit key (binary, decimal or text)", placeholder: "1010000010", gen: "sdes" } ],
    modes: [
      { name: "Encrypt", endpoint: "/api/encryption/sdes", inputLabel: "Plaintext or one 8-bit block",
        placeholder: "01110010, or any text such as Hello Lab",
        run: (i, p) => withSdesTrace(i, p.sdes_key) },
      { name: "Decrypt", endpoint: "/api/decryption/sdes", inputLabel: "Ciphertext or one 8-bit block",
        placeholder: "01110111, or Base64 / hex ciphertext",
        run: (i, p) => T.decryption.sdes(i.trim(), p.sdes_key).then(fmtSdesDecrypt) },
      { name: "Generate key", endpoint: "/api/encryption/sdes/keygen", needsInput: false,
        run: (i, p) => T.encryption.sdesKeygen(p.sdes_key).then(fmtSdesKey) } ] },
  { id: "rsa", name: "RSA", desc: "Public-key demo. Text mode encrypts a short message's bytes; Number mode encrypts a plain whole number m, the way the course slides do it (n = 3127, e = 3, m = 3 -> 27). Generate a key pair, then encrypt with (e, n) and decrypt with (d, n).",
    custom: "rsa",
    params: [ { id: "n", label: "n (modulus)", placeholder: "click Generate keys", area: true }, { id: "e", label: "e (public exponent)", placeholder: "65537" }, { id: "d", label: "d (private exponent)", placeholder: "needed to decrypt", area: true } ],
    modes: [
      { name: "Encrypt", endpoint: "/api/encryption/rsa", run: (i, p) => T.encryption.rsa(i, p.e, p.n, state.rsaMode) },
      { name: "Decrypt", endpoint: "/api/decryption/rsa", run: (i, p) => T.decryption.rsa(i.trim(), p.d, p.n, state.rsaMode) } ] },
  { id: "rsa-keygen", name: "RSA key generation", custom: "rsa-keygen",
    desc: "Generate a whole RSA key pair and see every value: the two primes p and q, the modulus n, phi(n), the public exponent e and the private exponent d.",
    params: [] },
  { id: "dh", name: "Diffie-Hellman", desc: "Two sides agree on a shared secret over a public channel. Demo-sized primes so every number fits on screen.",
    modes: [
      { name: "Parameters", endpoint: "/api/keyexchange/dh/parameters", needsInput: false,
        params: [ { id: "dh_bits", label: "Prime size", type: "select", options: [["16", "16-bit"], ["8", "8-bit (tiny)"], ["24", "24-bit"], ["32", "32-bit"]] } ],
        run: (i, p) => T.keyExchange.dhParameters(parseInt(p.dh_bits, 10)).then(fmtDhParameters) },
      { name: "Public key", endpoint: "/api/keyexchange/dh/public-key", needsInput: false,
        params: [ { id: "dh_p", label: "p (prime)", placeholder: "from Parameters" },
                  { id: "dh_g", label: "g (generator)", placeholder: "from Parameters" },
                  { id: "dh_private", label: "Private key (empty = random)", placeholder: "e.g. 7", optional: true } ],
        run: (i, p) => T.keyExchange.dhPublicKey(p.dh_p.trim(), p.dh_g.trim(), p.dh_private.trim()).then(fmtDhPublic) },
      { name: "Shared secret", endpoint: "/api/keyexchange/dh/shared-secret", needsInput: false,
        params: [ { id: "dh_p", label: "p (prime)", placeholder: "from Parameters" },
                  { id: "dh_private", label: "Your private key", placeholder: "from Public key" },
                  { id: "dh_peer", label: "Their public key", placeholder: "sent to you" } ],
        run: (i, p) => T.keyExchange.dhSharedSecret(p.dh_p.trim(), p.dh_private.trim(), p.dh_peer.trim()).then(fmtDhSecret) },
      { name: "Two-party demo", endpoint: "/api/keyexchange/dh/exchange", needsInput: false,
        params: [ { id: "dh_bits", label: "Prime size", type: "select", options: [["16", "16-bit"], ["8", "8-bit (tiny)"], ["24", "24-bit"], ["32", "32-bit"]] } ],
        run: (i, p) => T.keyExchange.dhExchange(parseInt(p.dh_bits, 10)).then(fmtDhExchange) } ] },
  { id: "dss", name: "DSS signatures", desc: "Sign a message with the DSS/DSA scheme and check the signature with the public key. Simplified parameters for learning.",
    modes: [
      { name: "Parameters", endpoint: "/api/signature/dss/parameters", needsInput: false,
        params: [ { id: "dss_q_bits", label: "q size", type: "select", options: [["8", "8-bit"], ["16", "16-bit"]] },
                  { id: "dss_p_bits", label: "p size", type: "select", options: [["24", "24-bit"], ["32", "32-bit"], ["48", "48-bit"]] } ],
        run: (i, p) => T.signature.dssParameters(parseInt(p.dss_q_bits, 10), parseInt(p.dss_p_bits, 10)).then(fmtDssParams) },
      { name: "Key pair", endpoint: "/api/signature/dss/keygen", needsInput: false,
        params: [ { id: "dss_p", label: "p (empty = generate)", placeholder: "from Parameters", optional: true },
                  { id: "dss_q", label: "q (empty = generate)", placeholder: "from Parameters", optional: true },
                  { id: "dss_g", label: "g (empty = generate)", placeholder: "from Parameters", optional: true } ],
        run: (i, p) => T.signature.dssKeygen(p.dss_p.trim(), p.dss_q.trim(), p.dss_g.trim()).then(fmtDssKeygen) },
      { name: "Sign", endpoint: "/api/signature/dss/sign", inputLabel: "Message to sign", placeholder: "the message to sign, e.g. Hello Lab",
        params: [ { id: "dss_p", label: "p", placeholder: "from Key pair" },
                  { id: "dss_q", label: "q", placeholder: "from Key pair" },
                  { id: "dss_g", label: "g", placeholder: "from Key pair" },
                  { id: "dss_x", label: "x (private key)", placeholder: "from Key pair" } ],
        run: (i, p) => T.signature.dssSign(i, p.dss_p.trim(), p.dss_q.trim(), p.dss_g.trim(), p.dss_x.trim()).then(fmtDssSign) },
      { name: "Verify", endpoint: "/api/signature/dss/verify", inputLabel: "Message to verify", placeholder: "the same message that was signed",
        params: [ { id: "dss_p", label: "p", placeholder: "from Key pair" },
                  { id: "dss_q", label: "q", placeholder: "from Key pair" },
                  { id: "dss_g", label: "g", placeholder: "from Key pair" },
                  { id: "dss_y", label: "y (public key)", placeholder: "from Key pair" },
                  { id: "dss_r", label: "r", placeholder: "from Sign" },
                  { id: "dss_s", label: "s", placeholder: "from Sign" } ],
        run: (i, p) => T.signature.dssVerify(i, p.dss_p.trim(), p.dss_q.trim(), p.dss_g.trim(), p.dss_y.trim(), p.dss_r.trim(), p.dss_s.trim()).then(fmtDssVerify) } ] },

  { group: "Hashing" },
  { id: "md5", name: "MD5", desc: "128-bit digest. Broken for security — fine for learning.",
    modes: [ { name: "Hash", endpoint: "/api/hashing/md5", run: (i) => T.hashing.md5(i) } ] },
  { id: "sha1", name: "SHA-1", desc: "160-bit digest. Deprecated.",
    modes: [ { name: "Hash", endpoint: "/api/hashing/sha1", run: (i) => T.hashing.sha1(i) } ] },
  { id: "sha256", name: "SHA-256", desc: "256-bit digest used by TLS, Git and Bitcoin.",
    modes: [ { name: "Hash", endpoint: "/api/hashing/sha256", run: (i) => T.hashing.sha256(i) } ] },
  { id: "bcrypt", name: "bcrypt", desc: "Slow, salted password hashing. Use Verify to check a password against a hash.",
    modes: [
      { name: "Hash", endpoint: "/api/hashing/bcrypt", params: [ { id: "rounds", label: "Cost (4–14)", placeholder: "12", type: "number", value: "10", min: 4, max: 14 } ],
        run: (i, p) => T.hashing.bcryptHash(i, parseInt(p.rounds || "10", 10)) },
      { name: "Verify", endpoint: "/api/hashing/bcrypt/verify", params: [ { id: "hash", label: "bcrypt hash", placeholder: "$2b$10$…", area: true } ],
        run: (i, p) => T.hashing.bcryptVerify(i, (p.hash || "").trim()).then(ok => ok ? "✓ match — the password fits this hash" : "✗ no match") } ] },

  { group: "Cracking" },
  { id: "crack", name: "Crack a hash", custom: "crack",
    desc: "Tries words from the sample wordlist against the hash, looks it up in Hashes.com's crowd-sourced database, or automatically identifies unknown hash algorithms.",
    modes: [
      { name: "Crack (sample wordlist)", endpoint: "/api/crack/wordlist",
        params: [ { id: "hash_type", label: "Hash type", type: "select", options: [["md5","MD5"],["sha1","SHA-1"],["sha256","SHA-256"]] } ],
        run: (i, p) => T.crack.wordlist(i.trim(), p.hash_type)
        .then(r => r.cracked
          ? `✓ cracked after trying ${r.tried} word${r.tried === 1 ? "" : "s"}\n\npassword: ${r.password}`
          : `✗ not in this app's ${r.tried}-word sample list.\nTry the Hashes.com mode above, or a full wordlist with John/Hashcat.`) },
      { name: "Crack (Hashes.com)", endpoint: "/api/hashescom",
        params: [ { id: "hashescom_key", label: "Hashes.com API key", value: "750f5602dc5aed7bad2d960011df4790", placeholder: "750f5602dc5aed7bad2d960011df4790", persist: true } ],
        run: (i, p) => T.crack.hashescom(i.trim(), p.hashescom_key || "750f5602dc5aed7bad2d960011df4790")
          .then(r => r.cracked
            ? `✓ found in Hashes.com's database\n\npassword: ${r.password}\nalgorithm: ${r.algorithm}${r.salt ? `\nsalt: ${r.salt}` : ""}`
            : "✗ not found in Hashes.com's database.\nThat only rules out hashes someone has already cracked before — it says nothing about a genuinely strong, never-leaked password.") },
      { name: "Identify algorithm", endpoint: "/api/hashescom/identify",
        run: (i) => T.crack.hashescomIdentify(i.trim(), true)
          .then(r => r.algorithms && r.algorithms.length
            ? `Identified Algorithm(s):\n\n${r.algorithms.map((a, idx) => `  ${idx + 1}. ${a}`).join("\n")}`
            : "Could not identify algorithm — hash format unrecognised by Hashes.com.") },
    ] },

  { group: "Pipeline" },
  { id: "pipeline", name: "Pipeline", custom: "pipeline",
    desc: "Build a pipeline one step at a time. Every step has its own Run button: it works on the output of the step above and adds one stage to the log, so you can encrypt, look, decrypt and watch it unwind without re-running what came before. Run all steps still runs the whole chain.",
    modes: [] },

  { group: "File Crypto" },
  { id: "file-encrypt", name: "File Encrypt", custom: "file-encrypt",
    desc: "Upload any file — .txt, .pdf, .png, .docx, anything up to 1 MB — and encrypt it as raw bytes. DES: download the encrypted file and remember your key; the original name travels inside it, so decryption gives the file back under the same name. Hybrid RSA+DES: a random session key is generated, encrypted with your RSA public key, and bundled separately — you need your private key (d) to decrypt later.",
    modes: [] },
  { id: "file-decrypt", name: "File Decrypt", custom: "file-decrypt",
    desc: "Upload an encrypted file and recover the original, byte for byte and under the name it had. DES: provide the same key used to encrypt. Hybrid: provide the encrypted session key, your RSA private exponent d, and modulus n.",
    modes: [] },
];

const $ = (id) => document.getElementById(id);
const els = { list: $("tools-list"), title: $("tool-title"), desc: $("tool-desc"), modes: $("mode-switch"),
  input: $("input"), output: $("output"), params: $("params"), msg: $("msg"), endpoint: $("endpoint"), run: $("run-btn"),
  raw: $("raw-response"), rawEndpoint: $("raw-endpoint"), rawJson: $("raw-json") };
const state = { tool: null, mode: 0, values: {}, rsaMode: "text", chainable: null, showRounds: false };
const byId = (id) => TOOLS.find(t => t.id === id);

/* ---------- Download: save what the output box holds as a .txt file ---------- */
/* One name per tool and mode, so a saved result says what it is. The keys are
   the tool id and the mode name in slug form; "*" covers a tool whose name does
   not depend on the mode. Anything not listed falls back to "<tool>-<mode>". */
const DOWNLOAD_NAMES = {
  hex:        { encode: "hex-encoded", decode: "hex-decoded" },
  base64:     { encode: "base64-encoded", decode: "base64-decoded" },
  ascii:      { encode: "ascii-codes", decode: "ascii-text" },
  url:        { encode: "url-encoded", decode: "url-decoded" },
  xor:        { encrypt: "xor-ciphertext", decrypt: "xor-plaintext" },
  rc4:        { encrypt: "rc4-ciphertext", decrypt: "rc4-plaintext" },
  des:        { encrypt: "des-ciphertext", decrypt: "des-plaintext" },
  "des-keys": { "key-schedule": "des-round-keys" },
  "3des":     { encrypt: "3des-ciphertext", decrypt: "3des-plaintext" },
  aes:        { encrypt: "aes-ciphertext", decrypt: "aes-plaintext" },
  sdes:       { encrypt: "sdes-ciphertext", decrypt: "sdes-plaintext", "generate-key": "sdes-key" },
  rsa:        { encrypt: "rsa-ciphertext", decrypt: "rsa-plaintext" },
  "rsa-keygen": { "*": "rsa-keypair" },
  dh:         { parameters: "dh-parameters", "public-key": "dh-public-key",
                "shared-secret": "dh-shared-secret", "two-party-demo": "dh-exchange" },
  dss:        { parameters: "dss-parameters", "key-pair": "dss-keypair",
                sign: "dss-signature", verify: "dss-verification" },
  md5:        { hash: "md5-digest" },
  sha1:       { hash: "sha1-digest" },
  sha256:     { hash: "sha256-digest" },
  bcrypt:     { hash: "bcrypt-hash", verify: "bcrypt-check" },
  crack:      { "crack-sample-wordlist": "crack-result", "crack-hashes-com": "crack-result",
                "identify-algorithm": "hash-identification" },
  pipeline:   { "*": "pipeline-log" },
};

const slug = (text) => String(text || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");

function downloadFileName(){
  const tool = state.tool;
  if (!tool) return "yaoguai-output.txt";
  const mode = (tool.modes && tool.modes.length) ? tool.modes[state.mode] : null;
  const names = DOWNLOAD_NAMES[tool.id] || {};
  const modeKey = slug(mode && mode.name);
  const base = names[modeKey] || names["*"] || (modeKey ? tool.id + "-" + modeKey : tool.id + "-output");
  return base + ".txt";
}

function saveBlob(blob, filename){
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url; link.download = filename;
  document.body.appendChild(link); link.click(); document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function setMsg(text, kind){ els.msg.textContent = text || ""; els.msg.className = "tool-msg" + (kind ? " " + kind : ""); }

/* ---------- Generate key: a random key in the shape one tool needs ---------- */
/* The key is made by the backend, not here: DES needs an odd parity bit in
   every byte, S-DES needs exactly 10 bits and AES-128 needs 16 bytes, and those
   rules belong with the ciphers. This button only asks for a key, puts it in
   the field(s) and says what it made. Nothing else about the tool changes: a
   key you typed works exactly as before. */
function generateKeyButton(algorithm, fill){
  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn btn-ghost btn-sm key-gen";
  button.textContent = "Generate key";
  button.title = "Fill the key field with a random key in the shape this tool needs";
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const made = await T.keys.generate(algorithm);
      fill(made);
      setMsg(made.note, "ok");
      renderRaw();   // the key request is the last thing the API answered
    } catch (err){
      setMsg(err.message || "Could not generate a key.", "bad");
    }
    button.disabled = false;
  });
  return button;
}

/* Put the button in the field's own row, so it sits beside the field it fills. */
function addKeyButton(input, algorithm, fill){
  const row = document.createElement("div");
  row.className = "key-row";
  input.parentNode.insertBefore(row, input);
  row.append(input, generateKeyButton(algorithm, fill));
  return row;
}

/* The workbench keeps every field value in state.values, keyed by the param id. */
function fillParamFields(fieldIds, made){
  fieldIds.forEach((id, i) => {
    const value = made.keys[i] != null ? made.keys[i] : made.key;
    state.values[id] = value;
    const field = $("p-" + id);
    if (field) field.value = value;
  });
}

/* The file tools keep their keys in their own state fields, one per input. */
function attachKeyGen(inputs, algorithm, stateKeys){
  addKeyButton(inputs[0], algorithm, (made) => {
    stateKeys.forEach((name, i) => {
      const value = made.keys[i] != null ? made.keys[i] : made.key;
      state[name] = value;
      if (inputs[i]) inputs[i].value = value;
    });
  });
}

/* ---------- raw response: the full JSON the API sent back ---------- */
function hideRaw(){
  if (!els.raw) return;
  els.raw.hidden = true;
  els.raw.open = false;
  if (els.rawJson) els.rawJson.textContent = "";
  if (els.rawEndpoint) els.rawEndpoint.textContent = "";
}

function renderRaw(){
  if (!els.raw) return;
  const raw = (T.raw && T.raw.last) ? T.raw.last() : null;
  if (!raw){ hideRaw(); return; }
  els.raw.hidden = false;
  if (els.rawEndpoint)
    els.rawEndpoint.textContent = (raw.path || "") + (raw.status ? "   HTTP " + raw.status : "");
  let text;
  try { text = JSON.stringify(raw.response, null, 2); }
  catch (e){ text = String(raw.response); }
  if (els.rawJson) els.rawJson.textContent = (text == null || text === "") ? "(empty response body)" : text;
}

function resetRaw(){
  if (T.raw && T.raw.clear) T.raw.clear();
  hideRaw();
}

/* ---------- Clear: empty the whole tool, keep its settings ---------- */
/* Clear used to empty only the input and output boxes, so the key field, the
   detail panel and the raw-response block kept the previous run on screen and
   the tool only looked empty after a reload. It now empties every field back to
   its placeholder and every pane, and leaves the things that are settings
   rather than results: the Encrypt/Decrypt mode, the RSA Text/Number switch,
   the dropdowns, and a remembered API key. */
function clearTool(){
  if (!state.tool) return;
  els.input.value = "";
  els.output.value = "";
  state.chainable = null;
  showDetail("");
  resetRaw();   // forgets the stored JSON, empties the block, collapses and hides it
  setMsg("");

  if (state.tool.custom === "pipeline"){
    // An empty pipeline is an empty tool: no steps, no stage log, no picker choice.
    state.pipe = []; state.pipeLog = []; state.pipePick = "";
    renderPipelineUI();
    return;
  }
  if (state.tool.custom === "rsa-keygen"){
    RSA_KEYGEN_FIELDS.forEach(([id]) => { const field = $("rsa-keygen-" + id); if (field) field.value = ""; });
    return;
  }
  currentParams().forEach(p => {
    if (p.persist || p.type === "select") return;   // settings, not results
    state.values[p.id] = p.value || "";
    const field = $("p-" + p.id);
    if (field) field.value = p.value || "";
  });
}

function buildList(){
  els.list.innerHTML = "";
  TOOLS.forEach(t => {
    if (t.group){ const h = document.createElement("div"); h.className = "tools-group"; h.textContent = t.group; els.list.appendChild(h); return; }
    const a = document.createElement("a"); a.href = "#" + t.id; a.textContent = t.name; a.dataset.id = t.id;
    els.list.appendChild(a);
  });
}

function currentParams(){
  const t = state.tool;
  if (!t) return [];
  const m = (t.modes && t.modes.length) ? t.modes[state.mode] : null;
  return [...(t.params || []), ...(m && m.params ? m.params : [])];
}

function renderFileEncryptUI() {
  els.params.innerHTML = "";
  els.params.style.display = "";

  const cat = state.fileEncCat || "encrypt"; // "encrypt", "encode", "hash"
  const encAlgo = state.fileEncAlgo || "des";
  const encodeAlgo = state.fileEncodeAlgo || "base64";
  const hashAlgo = state.fileHashAlgo || "sha256";

  const container = document.createElement("div");
  container.className = "param-full";
  container.style.display = "flex";
  container.style.flexDirection = "column";
  container.style.gap = "16px";
  container.style.width = "100%";

  // 1. Category Switch
  const catWrap = document.createElement("div");
  const catLabel = document.createElement("label");
  catLabel.textContent = "Operation Category";
  catLabel.style.display = "block";
  catLabel.style.marginBottom = "6px";
  catLabel.style.fontSize = "12.5px";
  catLabel.style.color = "var(--paper-dim)";

  const catSwitch = document.createElement("div");
  catSwitch.className = "mode-switch";
  catSwitch.setAttribute("role", "tablist");

  const catButtons = [
    { id: "encrypt", label: "Encryption" },
    { id: "encode", label: "Encoding" },
    { id: "hash", label: "Hashing" },
  ];

  catButtons.forEach(c => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = c.label;
    btn.className = cat === c.id ? "on" : "";
    btn.addEventListener("click", () => {
      state.fileEncCat = c.id;
      renderFileEncryptUI();
    });
    catSwitch.appendChild(btn);
  });

  catWrap.append(catLabel, catSwitch);
  container.appendChild(catWrap);

  // 2. Algorithm Selector
  const algoWrap = document.createElement("div");
  const algoLabel = document.createElement("label");
  algoLabel.textContent = "Algorithm";
  algoLabel.style.display = "block";
  algoLabel.style.marginBottom = "6px";
  algoLabel.style.fontSize = "12.5px";
  algoLabel.style.color = "var(--paper-dim)";

  const algoSwitch = document.createElement("div");
  algoSwitch.className = "mode-switch";
  algoSwitch.style.flexWrap = "wrap";
  algoSwitch.setAttribute("role", "tablist");

  let activeAlgo = encAlgo;
  let algoList = [];

  if (cat === "encrypt") {
    activeAlgo = encAlgo;
    algoList = [
      { id: "des", label: "DES" },
      { id: "aes", label: "AES-128" },
      { id: "3des", label: "Triple DES" },
      { id: "rc4", label: "RC4" },
      { id: "xor", label: "XOR" },
      { id: "hybrid", label: "Hybrid RSA+DES" },
    ];
  } else if (cat === "encode") {
    activeAlgo = encodeAlgo;
    algoList = [
      { id: "base64", label: "Base64" },
      { id: "hex", label: "Hexadecimal" },
      { id: "ascii", label: "ASCII codes" },
      { id: "url", label: "URL encoding" },
    ];
  } else {
    activeAlgo = hashAlgo;
    algoList = [
      { id: "md5", label: "MD5" },
      { id: "sha1", label: "SHA-1" },
      { id: "sha256", label: "SHA-256" },
      { id: "bcrypt", label: "bcrypt" },
    ];
  }

  algoList.forEach(a => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = a.label;
    btn.className = activeAlgo === a.id ? "on" : "";
    btn.addEventListener("click", () => {
      if (cat === "encrypt") state.fileEncAlgo = a.id;
      else if (cat === "encode") state.fileEncodeAlgo = a.id;
      else state.fileHashAlgo = a.id;
      renderFileEncryptUI();
    });
    algoSwitch.appendChild(btn);
  });

  algoWrap.append(algoLabel, algoSwitch);
  container.appendChild(algoWrap);

  // 3. File Input
  const fileWrap = document.createElement("div");
  const fileLabel = document.createElement("label");
  fileLabel.textContent = "Select file to process (any file type, max 1 MB)";
  fileLabel.style.display = "block";
  fileLabel.style.marginBottom = "6px";
  fileLabel.style.fontSize = "12.5px";
  fileLabel.style.color = "var(--paper-dim)";

  const fileInput = document.createElement("input");
  fileInput.type = "file";
  fileInput.id = "file-upload";
  // Any file: the bytes are what get encrypted, so a .pdf, a .png or a .docx
  // works exactly like a .txt.
  fileInput.accept = "*/*";

  const fileInfo = document.createElement("div");
  fileInfo.style.fontSize = "13px";
  fileInfo.style.marginTop = "4px";
  fileInfo.style.color = "var(--paper-dim)";

  fileInput.addEventListener("change", () => {
    const f = fileInput.files[0];
    if (f) {
      fileInfo.textContent = `Selected: ${f.name} (${(f.size / 1024).toFixed(1)} KB)`;
      fileInfo.style.color = "var(--ok, #4ade80)";
    } else {
      fileInfo.textContent = "";
    }
  });

  fileWrap.append(fileLabel, fileInput, fileInfo);
  container.appendChild(fileWrap);

  // 4. Algorithm-specific input fields
  if (cat === "encrypt") {
    if (activeAlgo === "des") {
      const w = document.createElement("div");
      w.innerHTML = `<label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Secret Key (DES 8-byte key)</label>
      <input type="text" id="file-key" placeholder="e.g. secret8k" spellcheck="false" value="${state.fileDesKey || ""}">`;
      const inp = w.querySelector("input");
      inp.addEventListener("input", () => { state.fileDesKey = inp.value; });
      attachKeyGen([inp], "des", ["fileDesKey"]);
      container.appendChild(w);
    } else if (activeAlgo === "aes") {
      const w = document.createElement("div");
      w.innerHTML = `<label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Secret Key (AES 16-byte key)</label>
      <input type="text" id="file-key" placeholder="e.g. secret16bytekey!" spellcheck="false" value="${state.fileAesKey || ""}">`;
      const inp = w.querySelector("input");
      inp.addEventListener("input", () => { state.fileAesKey = inp.value; });
      attachKeyGen([inp], "aes", ["fileAesKey"]);
      container.appendChild(w);
    } else if (activeAlgo === "3des") {
      const w = document.createElement("div");
      w.style.display = "grid";
      w.style.gridTemplateColumns = "repeat(auto-fit, minmax(200px, 1fr))";
      w.style.gap = "10px";
      w.innerHTML = `
        <div><label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Key 1</label>
        <input type="text" id="file-k1" placeholder="first key" spellcheck="false" value="${state.file3DesK1 || ""}"></div>
        <div><label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Key 2</label>
        <input type="text" id="file-k2" placeholder="second key" spellcheck="false" value="${state.file3DesK2 || ""}"></div>
        <div><label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Key 3 (optional)</label>
        <input type="text" id="file-k3" placeholder="optional third key" spellcheck="false" value="${state.file3DesK3 || ""}"></div>
      `;
      w.querySelector("#file-k1").addEventListener("input", (e) => { state.file3DesK1 = e.target.value; });
      w.querySelector("#file-k2").addEventListener("input", (e) => { state.file3DesK2 = e.target.value; });
      w.querySelector("#file-k3").addEventListener("input", (e) => { state.file3DesK3 = e.target.value; });
      attachKeyGen([w.querySelector("#file-k1"), w.querySelector("#file-k2"), w.querySelector("#file-k3")],
        "3des", ["file3DesK1", "file3DesK2", "file3DesK3"]);
      container.appendChild(w);
    } else if (activeAlgo === "rc4") {
      const w = document.createElement("div");
      w.innerHTML = `<label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Secret Key (RC4 stream key)</label>
      <input type="text" id="file-key" placeholder="stream cipher key" spellcheck="false" value="${state.fileRc4Key || ""}">`;
      const inp = w.querySelector("input");
      inp.addEventListener("input", () => { state.fileRc4Key = inp.value; });
      attachKeyGen([inp], "rc4", ["fileRc4Key"]);
      container.appendChild(w);
    } else if (activeAlgo === "xor") {
      const w = document.createElement("div");
      w.innerHTML = `<label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Secret Key (XOR key)</label>
      <input type="text" id="file-key" placeholder="repeating xor key" spellcheck="false" value="${state.fileXorKey || ""}">`;
      const inp = w.querySelector("input");
      inp.addEventListener("input", () => { state.fileXorKey = inp.value; });
      attachKeyGen([inp], "xor", ["fileXorKey"]);
      container.appendChild(w);
    } else if (activeAlgo === "hybrid") {
      const w = document.createElement("div");
      w.style.display = "flex";
      w.style.flexDirection = "column";
      w.style.gap = "10px";
      w.innerHTML = `
        <div>
          <label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">RSA Modulus (n) — generate with RSA tool</label>
          <textarea id="file-rsa-n" rows="2" placeholder="paste RSA modulus n (decimal integer)" spellcheck="false">${state.fileRsaN || ""}</textarea>
        </div>
        <div>
          <label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">RSA Public Exponent (e)</label>
          <input type="text" id="file-rsa-e" placeholder="65537" spellcheck="false" value="${state.fileRsaE || "65537"}">
          <div style="font-size:12px;margin-top:4px;color:var(--paper-dim)">💡 Tip: Switch to the RSA tool in the sidebar to generate a 256-bit or 512-bit key pair.</div>
        </div>
      `;
      w.querySelector("#file-rsa-n").addEventListener("input", (e) => { state.fileRsaN = e.target.value; });
      w.querySelector("#file-rsa-e").addEventListener("input", (e) => { state.fileRsaE = e.target.value; });
      container.appendChild(w);
    }
  } else if (cat === "encode") {
    const info = document.createElement("div");
    info.style.fontSize = "12.5px";
    info.style.color = "var(--paper-dim)";
    info.textContent = `ℹ️ ${activeAlgo.toUpperCase()} encoding transforms raw file bytes into text representation. No secret key needed.`;
    container.appendChild(info);
  } else {
    // Hashing
    if (activeAlgo === "bcrypt") {
      const w = document.createElement("div");
      w.innerHTML = `<label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Cost Factor / Rounds (4–14)</label>
      <input type="number" id="file-rounds" min="4" max="14" value="${state.fileBcryptRounds || "10"}" style="max-width:140px">`;
      const inp = w.querySelector("input");
      inp.addEventListener("input", () => { state.fileBcryptRounds = inp.value; });
      container.appendChild(w);
    } else {
      const info = document.createElement("div");
      info.style.fontSize = "12.5px";
      info.style.color = "var(--paper-dim)";
      info.textContent = `ℹ️ Computes a cryptographic checksum (${activeAlgo.toUpperCase()}) for data integrity auditing. No key required.`;
      container.appendChild(info);
    }
  }

  // 5. Action Button & Status
  const actionRow = document.createElement("div");
  actionRow.style.display = "flex";
  actionRow.style.alignItems = "center";
  actionRow.style.gap = "14px";
  actionRow.style.flexWrap = "wrap";
  actionRow.style.marginTop = "6px";

  const runBtn = document.createElement("button");
  runBtn.type = "button";
  runBtn.className = "btn btn-primary";
  runBtn.textContent = cat === "hash" ? "Compute Hash" : (cat === "encode" ? "Encode & Download" : "Encrypt & Download");

  const statusSpan = document.createElement("span");
  statusSpan.className = "tool-msg";

  actionRow.append(runBtn, statusSpan);
  container.appendChild(actionRow);

  // 6. Result Card (for Hybrid key output or Hash output)
  const resultCard = document.createElement("div");
  resultCard.id = "file-result-card";
  resultCard.style.display = "none";
  resultCard.style.flexDirection = "column";
  resultCard.style.gap = "8px";
  resultCard.style.padding = "14px";
  resultCard.style.border = "1px solid var(--line)";
  resultCard.style.marginTop = "10px";

  container.appendChild(resultCard);

  // Run Handler
  runBtn.addEventListener("click", async () => {
    resultCard.style.display = "none";
    resultCard.innerHTML = "";
    statusSpan.textContent = "";
    statusSpan.className = "tool-msg";

    const file = fileInput.files[0];
    if (!file) {
      statusSpan.textContent = "Choose a file first.";
      statusSpan.className = "tool-msg bad";
      return;
    }
    if (file.size > 1024 * 1024) {
      statusSpan.textContent = "File too large (max 1 MB).";
      statusSpan.className = "tool-msg bad";
      return;
    }

    const formData = new FormData();
    formData.append("file", file);
    formData.append("action", cat);
    formData.append("algo", activeAlgo);

    if (cat === "encrypt") {
      if (activeAlgo === "des") {
        const k = (state.fileDesKey || "").trim();
        if (!k) { statusSpan.textContent = "Fill in: Key"; statusSpan.className = "tool-msg bad"; return; }
        formData.append("key", k);
      } else if (activeAlgo === "aes") {
        const k = (state.fileAesKey || "").trim();
        if (!k) { statusSpan.textContent = "Fill in: Key"; statusSpan.className = "tool-msg bad"; return; }
        formData.append("key", k);
      } else if (activeAlgo === "3des") {
        const k1 = (state.file3DesK1 || "").trim();
        const k2 = (state.file3DesK2 || "").trim();
        const k3 = (state.file3DesK3 || "").trim();
        if (!k1 || !k2) { statusSpan.textContent = "Fill in: Key 1 and Key 2"; statusSpan.className = "tool-msg bad"; return; }
        formData.append("key1", k1);
        formData.append("key2", k2);
        if (k3) formData.append("key3", k3);
      } else if (activeAlgo === "rc4") {
        const k = (state.fileRc4Key || "").trim();
        if (!k) { statusSpan.textContent = "Fill in: Key"; statusSpan.className = "tool-msg bad"; return; }
        formData.append("key", k);
      } else if (activeAlgo === "xor") {
        const k = (state.fileXorKey || "").trim();
        if (!k) { statusSpan.textContent = "Fill in: Key"; statusSpan.className = "tool-msg bad"; return; }
        formData.append("key", k);
      } else if (activeAlgo === "hybrid") {
        const n = (state.fileRsaN || "").trim();
        const e = (state.fileRsaE || "65537").trim();
        if (!n || !e) { statusSpan.textContent = "Fill in: n and e"; statusSpan.className = "tool-msg bad"; return; }
        formData.append("n", n);
        formData.append("e", e);
      }
    } else if (cat === "hash") {
      if (activeAlgo === "bcrypt") {
        formData.append("rounds", (state.fileBcryptRounds || "10").trim());
      }
    }

    runBtn.disabled = true; resetRaw();
    statusSpan.textContent = cat === "hash" ? "Computing hash…" : "Processing…";
    statusSpan.className = "tool-msg";

    try {
      const res = await T.file.transform(formData);

      if (cat === "hash") {
        statusSpan.textContent = `✓ ${res.algo.toUpperCase()} hash computed successfully.`;
        statusSpan.className = "tool-msg ok";

        resultCard.style.display = "flex";
        resultCard.innerHTML = `
          <div style="font-size:12.5px;color:var(--paper-dim);font-weight:600">
            ${res.algo.toUpperCase()} Hash:
          </div>
          <textarea id="file-hash-out" readonly rows="2" style="font-family:monospace;font-size:13px"></textarea>
          <div style="display:flex;gap:10px;flex-wrap:wrap">
            <button type="button" class="btn btn-ghost btn-sm" id="copy-file-hash-btn">Copy Hash</button>
            <button type="button" class="btn btn-ghost btn-sm" id="dl-checksum-btn">Download Checksum File</button>
          </div>
        `;
        const hashArea = resultCard.querySelector("#file-hash-out");
        hashArea.value = res.hash;

        resultCard.querySelector("#copy-file-hash-btn").addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(res.hash);
            statusSpan.textContent = "✓ Hash copied to clipboard.";
            statusSpan.className = "tool-msg ok";
          } catch (_) {
            hashArea.select();
            document.execCommand("copy");
            statusSpan.textContent = "✓ Hash copied.";
            statusSpan.className = "tool-msg ok";
          }
        });

        resultCard.querySelector("#dl-checksum-btn").addEventListener("click", () => {
          const checksumText = `${res.hash}  ${res.filename}\n`;
          const blob = new Blob([checksumText], { type: "text/plain;charset=utf-8" });
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = `${res.filename}.${res.algo}`;
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          URL.revokeObjectURL(a.href);
        });

      } else if (cat === "encrypt" && activeAlgo === "hybrid") {
        const blob = new Blob([res.encrypted_file_b64], { type: "text/plain;charset=utf-8" });
        const downloadName = (res.original_filename || file.name) + ".hybrid.enc";
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = downloadName;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(a.href);

        statusSpan.textContent = `✓ File encrypted and downloaded: ${downloadName}`;
        statusSpan.className = "tool-msg ok";

        resultCard.style.display = "flex";
        resultCard.innerHTML = `
          <div style="font-size:12.5px;color:var(--paper-dim);font-weight:600">
            Encrypted session key (RSA-wrapped DES key):
          </div>
          <div style="font-size:12px;color:var(--paper-dim)">
            Save this key! You will need it along with your private exponent <code>d</code> and modulus <code>n</code> to decrypt the file.
          </div>
          <textarea id="file-hybrid-key-out" readonly rows="2" style="font-family:monospace;font-size:13px"></textarea>
          <div style="display:flex;gap:10px;flex-wrap:wrap">
            <button type="button" class="btn btn-ghost btn-sm" id="copy-session-key-btn">Copy key</button>
            <button type="button" class="btn btn-ghost btn-sm" id="download-session-key-btn">Download key</button>
          </div>
        `;
        const keyArea = resultCard.querySelector("#file-hybrid-key-out");
        keyArea.value = res.encrypted_key;
        resultCard.querySelector("#download-session-key-btn").addEventListener("click", async () => {
          try {
            const file = await T.download.text(res.encrypted_key, "rsa-session-key.txt");
            saveBlob(file.blob, file.filename || "rsa-session-key.txt");
            statusSpan.textContent = `✓ Encrypted session key saved as ${file.filename || "rsa-session-key.txt"}.`;
            statusSpan.className = "tool-msg ok";
          } catch (err) {
            statusSpan.textContent = err.message || "Could not prepare the download.";
            statusSpan.className = "tool-msg bad";
          }
        });
        resultCard.querySelector("#copy-session-key-btn").addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(res.encrypted_key);
            statusSpan.textContent = "✓ Encrypted session key copied to clipboard.";
            statusSpan.className = "tool-msg ok";
          } catch (_) {
            keyArea.select();
            document.execCommand("copy");
            statusSpan.textContent = "✓ Encrypted session key copied.";
            statusSpan.className = "tool-msg ok";
          }
        });
      } else {
        // Normal file download
        statusSpan.textContent = `✓ File processed and downloaded: ${res.filename || "file"}`;
        statusSpan.className = "tool-msg ok";
      }
    } catch (err) {
      statusSpan.textContent = err.message || "Operation failed.";
      statusSpan.className = "tool-msg bad";
    } finally {
      renderRaw();
      runBtn.disabled = false;
    }
  });

  els.params.appendChild(container);
}

function renderFileDecryptUI() {
  els.params.innerHTML = "";
  els.params.style.display = "";

  const cat = state.fileDecCat || "decrypt"; // "decrypt", "decode", "verify"
  const decAlgo = state.fileDecAlgo || "des";
  const decodeAlgo = state.fileDecodeAlgo || "base64";
  const verifyAlgo = state.fileVerifyAlgo || "sha256";

  const container = document.createElement("div");
  container.className = "param-full";
  container.style.display = "flex";
  container.style.flexDirection = "column";
  container.style.gap = "16px";
  container.style.width = "100%";

  // 1. Category Switch
  const catWrap = document.createElement("div");
  const catLabel = document.createElement("label");
  catLabel.textContent = "Operation Category";
  catLabel.style.display = "block";
  catLabel.style.marginBottom = "6px";
  catLabel.style.fontSize = "12.5px";
  catLabel.style.color = "var(--paper-dim)";

  const catSwitch = document.createElement("div");
  catSwitch.className = "mode-switch";
  catSwitch.setAttribute("role", "tablist");

  const catButtons = [
    { id: "decrypt", label: "Decryption" },
    { id: "decode", label: "Decoding" },
    { id: "verify", label: "Hash Verify" },
  ];

  catButtons.forEach(c => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = c.label;
    btn.className = cat === c.id ? "on" : "";
    btn.addEventListener("click", () => {
      state.fileDecCat = c.id;
      renderFileDecryptUI();
    });
    catSwitch.appendChild(btn);
  });

  catWrap.append(catLabel, catSwitch);
  container.appendChild(catWrap);

  // 2. Algorithm Selector
  const algoWrap = document.createElement("div");
  const algoLabel = document.createElement("label");
  algoLabel.textContent = "Algorithm";
  algoLabel.style.display = "block";
  algoLabel.style.marginBottom = "6px";
  algoLabel.style.fontSize = "12.5px";
  algoLabel.style.color = "var(--paper-dim)";

  const algoSwitch = document.createElement("div");
  algoSwitch.className = "mode-switch";
  algoSwitch.style.flexWrap = "wrap";
  algoSwitch.setAttribute("role", "tablist");

  let activeAlgo = decAlgo;
  let algoList = [];

  if (cat === "decrypt") {
    activeAlgo = decAlgo;
    algoList = [
      { id: "des", label: "DES" },
      { id: "aes", label: "AES-128" },
      { id: "3des", label: "Triple DES" },
      { id: "rc4", label: "RC4" },
      { id: "xor", label: "XOR" },
      { id: "hybrid", label: "Hybrid RSA+DES" },
    ];
  } else if (cat === "decode") {
    activeAlgo = decodeAlgo;
    algoList = [
      { id: "base64", label: "Base64" },
      { id: "hex", label: "Hexadecimal" },
      { id: "ascii", label: "ASCII codes" },
      { id: "url", label: "URL encoding" },
    ];
  } else {
    activeAlgo = verifyAlgo;
    algoList = [
      { id: "md5", label: "MD5" },
      { id: "sha1", label: "SHA-1" },
      { id: "sha256", label: "SHA-256" },
      { id: "bcrypt", label: "bcrypt" },
    ];
  }

  algoList.forEach(a => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = a.label;
    btn.className = activeAlgo === a.id ? "on" : "";
    btn.addEventListener("click", () => {
      if (cat === "decrypt") state.fileDecAlgo = a.id;
      else if (cat === "decode") state.fileDecodeAlgo = a.id;
      else state.fileVerifyAlgo = a.id;
      renderFileDecryptUI();
    });
    algoSwitch.appendChild(btn);
  });

  algoWrap.append(algoLabel, algoSwitch);
  container.appendChild(algoWrap);

  // 3. File Input
  const fileWrap = document.createElement("div");
  const fileLabel = document.createElement("label");
  fileLabel.textContent = cat === "verify" ? "Select file to verify checksum" : "Select encrypted or encoded file to restore";
  fileLabel.style.display = "block";
  fileLabel.style.marginBottom = "6px";
  fileLabel.style.fontSize = "12.5px";
  fileLabel.style.color = "var(--paper-dim)";

  const fileInput = document.createElement("input");
  fileInput.type = "file";
  fileInput.id = "file-upload-dec";
  fileInput.accept = ".enc,.des.enc,.aes.enc,.b64,.hex,.ascii,.url,*/*";

  const fileInfo = document.createElement("div");
  fileInfo.style.fontSize = "13px";
  fileInfo.style.marginTop = "4px";
  fileInfo.style.color = "var(--paper-dim)";

  fileInput.addEventListener("change", () => {
    const f = fileInput.files[0];
    if (f) {
      fileInfo.textContent = `Selected: ${f.name} (${(f.size / 1024).toFixed(1)} KB)`;
      const origInp = document.getElementById("file-dec-orig-name");
      if (origInp && !origInp.value.trim()) {
        let suggested = f.name;
        const suffixes = [".des.enc", ".aes.enc", ".3des.enc", ".rc4.enc", ".xor.enc", ".hybrid.enc", ".b64", ".hex", ".ascii", ".url", ".enc"];
        for (const s of suffixes) {
          if (suggested.endsWith(s)) {
            suggested = suggested.slice(0, -s.length);
            break;
          }
        }
        origInp.value = suggested;
        state.fileDecOrigName = suggested;
      }
    } else {
      fileInfo.textContent = "";
    }
  });

  fileWrap.append(fileLabel, fileInput, fileInfo);
  container.appendChild(fileWrap);

  // 4. Algorithm-specific input fields
  if (cat === "decrypt") {
    if (activeAlgo === "des") {
      const w = document.createElement("div");
      w.innerHTML = `<label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Secret Key (DES key)</label>
      <input type="text" id="file-dec-key" placeholder="same key used for encryption" spellcheck="false" value="${state.fileDecDesKey || ""}">`;
      const inp = w.querySelector("input");
      inp.addEventListener("input", () => { state.fileDecDesKey = inp.value; });
      attachKeyGen([inp], "des", ["fileDecDesKey"]);
      container.appendChild(w);
    } else if (activeAlgo === "aes") {
      const w = document.createElement("div");
      w.innerHTML = `<label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Secret Key (AES 16-byte key)</label>
      <input type="text" id="file-dec-key" placeholder="same key used for encryption" spellcheck="false" value="${state.fileDecAesKey || ""}">`;
      const inp = w.querySelector("input");
      inp.addEventListener("input", () => { state.fileDecAesKey = inp.value; });
      attachKeyGen([inp], "aes", ["fileDecAesKey"]);
      container.appendChild(w);
    } else if (activeAlgo === "3des") {
      const w = document.createElement("div");
      w.style.display = "grid";
      w.style.gridTemplateColumns = "repeat(auto-fit, minmax(200px, 1fr))";
      w.style.gap = "10px";
      w.innerHTML = `
        <div><label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Key 1</label>
        <input type="text" id="file-dec-k1" placeholder="first key" spellcheck="false" value="${state.fileDec3DesK1 || ""}"></div>
        <div><label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Key 2</label>
        <input type="text" id="file-dec-k2" placeholder="second key" spellcheck="false" value="${state.fileDec3DesK2 || ""}"></div>
        <div><label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Key 3 (optional)</label>
        <input type="text" id="file-dec-k3" placeholder="optional third key" spellcheck="false" value="${state.fileDec3DesK3 || ""}"></div>
      `;
      w.querySelector("#file-dec-k1").addEventListener("input", (e) => { state.fileDec3DesK1 = e.target.value; });
      w.querySelector("#file-dec-k2").addEventListener("input", (e) => { state.fileDec3DesK2 = e.target.value; });
      w.querySelector("#file-dec-k3").addEventListener("input", (e) => { state.fileDec3DesK3 = e.target.value; });
      attachKeyGen([w.querySelector("#file-dec-k1"), w.querySelector("#file-dec-k2"), w.querySelector("#file-dec-k3")],
        "3des", ["fileDec3DesK1", "fileDec3DesK2", "fileDec3DesK3"]);
      container.appendChild(w);
    } else if (activeAlgo === "rc4") {
      const w = document.createElement("div");
      w.innerHTML = `<label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Secret Key (RC4 key)</label>
      <input type="text" id="file-dec-key" placeholder="same key used for encryption" spellcheck="false" value="${state.fileDecRc4Key || ""}">`;
      const inp = w.querySelector("input");
      inp.addEventListener("input", () => { state.fileDecRc4Key = inp.value; });
      attachKeyGen([inp], "rc4", ["fileDecRc4Key"]);
      container.appendChild(w);
    } else if (activeAlgo === "xor") {
      const w = document.createElement("div");
      w.innerHTML = `<label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Secret Key (XOR key)</label>
      <input type="text" id="file-dec-key" placeholder="same key used for encryption" spellcheck="false" value="${state.fileDecXorKey || ""}">`;
      const inp = w.querySelector("input");
      inp.addEventListener("input", () => { state.fileDecXorKey = inp.value; });
      attachKeyGen([inp], "xor", ["fileDecXorKey"]);
      container.appendChild(w);
    } else if (activeAlgo === "hybrid") {
      const w = document.createElement("div");
      w.style.display = "flex";
      w.style.flexDirection = "column";
      w.style.gap = "10px";
      w.innerHTML = `
        <div>
          <label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Encrypted Session Key (decimal string from encrypt)</label>
          <textarea id="file-dec-session-key" rows="2" placeholder="paste encrypted session key" spellcheck="false">${state.fileDecSessionKey || ""}</textarea>
        </div>
        <div>
          <label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">RSA Private Exponent (d)</label>
          <textarea id="file-dec-d" rows="2" placeholder="paste RSA private exponent d" spellcheck="false">${state.fileDecD || ""}</textarea>
        </div>
        <div>
          <label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">RSA Modulus (n)</label>
          <textarea id="file-dec-n" rows="2" placeholder="paste RSA modulus n" spellcheck="false">${state.fileDecN || ""}</textarea>
        </div>
      `;
      w.querySelector("#file-dec-session-key").addEventListener("input", (e) => { state.fileDecSessionKey = e.target.value; });
      w.querySelector("#file-dec-d").addEventListener("input", (e) => { state.fileDecD = e.target.value; });
      w.querySelector("#file-dec-n").addEventListener("input", (e) => { state.fileDecN = e.target.value; });
      container.appendChild(w);
    }
  } else if (cat === "decode") {
    const info = document.createElement("div");
    info.style.fontSize = "12.5px";
    info.style.color = "var(--paper-dim)";
    info.textContent = `ℹ️ Reverses ${activeAlgo.toUpperCase()} encoding back to the original file bytes.`;
    container.appendChild(info);
  } else {
    // Hash Verify
    const w = document.createElement("div");
    w.innerHTML = `<label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Expected ${activeAlgo.toUpperCase()} Checksum / Hash</label>
    <input type="text" id="file-expected-hash" placeholder="paste expected hash here" spellcheck="false" value="${state.fileExpectedHash || ""}">`;
    const inp = w.querySelector("input");
    inp.addEventListener("input", () => { state.fileExpectedHash = inp.value; });
    container.appendChild(w);
  }

  // Original Filename input (for decrypt & decode)
  if (cat !== "verify") {
    const origWrap = document.createElement("div");
    origWrap.innerHTML = `<label style="display:block;margin-bottom:6px;font-size:12.5px;color:var(--paper-dim)">Original Filename (to save as)</label>
    <input type="text" id="file-dec-orig-name" placeholder="notes.txt" spellcheck="false" value="${state.fileDecOrigName || ""}">`;
    origWrap.querySelector("input").addEventListener("input", (e) => { state.fileDecOrigName = e.target.value; });
    container.appendChild(origWrap);
  }

  // 5. Action Button & Status
  const actionRow = document.createElement("div");
  actionRow.style.display = "flex";
  actionRow.style.alignItems = "center";
  actionRow.style.gap = "14px";
  actionRow.style.flexWrap = "wrap";
  actionRow.style.marginTop = "6px";

  const runBtn = document.createElement("button");
  runBtn.type = "button";
  runBtn.className = "btn btn-primary";
  runBtn.textContent = cat === "verify" ? "Verify Checksum" : (cat === "decode" ? "Decode & Download" : "Decrypt & Download");

  const statusSpan = document.createElement("span");
  statusSpan.className = "tool-msg";

  actionRow.append(runBtn, statusSpan);
  container.appendChild(actionRow);

  // Run Handler
  runBtn.addEventListener("click", async () => {
    statusSpan.textContent = "";
    statusSpan.className = "tool-msg";

    const file = fileInput.files[0];
    if (!file) {
      statusSpan.textContent = "Choose a file first.";
      statusSpan.className = "tool-msg bad";
      return;
    }
    if (file.size > 1024 * 1024) {
      statusSpan.textContent = "File too large (max 1 MB).";
      statusSpan.className = "tool-msg bad";
      return;
    }

    const origNameInput = document.getElementById("file-dec-orig-name");
    const origName = (origNameInput ? origNameInput.value : "").trim() || "restored_file.txt";

    const formData = new FormData();
    formData.append("file", file);
    formData.append("action", cat);
    formData.append("algo", activeAlgo);
    formData.append("original_filename", origName);

    if (cat === "decrypt") {
      if (activeAlgo === "des") {
        const k = (state.fileDecDesKey || "").trim();
        if (!k) { statusSpan.textContent = "Fill in: Key"; statusSpan.className = "tool-msg bad"; return; }
        formData.append("key", k);
      } else if (activeAlgo === "aes") {
        const k = (state.fileDecAesKey || "").trim();
        if (!k) { statusSpan.textContent = "Fill in: Key"; statusSpan.className = "tool-msg bad"; return; }
        formData.append("key", k);
      } else if (activeAlgo === "3des") {
        const k1 = (state.fileDec3DesK1 || "").trim();
        const k2 = (state.fileDec3DesK2 || "").trim();
        const k3 = (state.fileDec3DesK3 || "").trim();
        if (!k1 || !k2) { statusSpan.textContent = "Fill in: Key 1 and Key 2"; statusSpan.className = "tool-msg bad"; return; }
        formData.append("key1", k1);
        formData.append("key2", k2);
        if (k3) formData.append("key3", k3);
      } else if (activeAlgo === "rc4") {
        const k = (state.fileDecRc4Key || "").trim();
        if (!k) { statusSpan.textContent = "Fill in: Key"; statusSpan.className = "tool-msg bad"; return; }
        formData.append("key", k);
      } else if (activeAlgo === "xor") {
        const k = (state.fileDecXorKey || "").trim();
        if (!k) { statusSpan.textContent = "Fill in: Key"; statusSpan.className = "tool-msg bad"; return; }
        formData.append("key", k);
      } else if (activeAlgo === "hybrid") {
        const encKey = (state.fileDecSessionKey || "").trim();
        const d = (state.fileDecD || "").trim();
        const n = (state.fileDecN || "").trim();
        if (!encKey || !d || !n) {
          statusSpan.textContent = "Fill in: Encrypted session key, d, and n";
          statusSpan.className = "tool-msg bad";
          return;
        }
        formData.append("encrypted_key", encKey);
        formData.append("d", d);
        formData.append("n", n);
      }
    } else if (cat === "verify") {
      const exp = (state.fileExpectedHash || "").trim();
      if (!exp) {
        statusSpan.textContent = "Fill in: Expected checksum / hash";
        statusSpan.className = "tool-msg bad";
        return;
      }
      formData.append("expected_hash", exp);
    }

    runBtn.disabled = true; resetRaw();
    statusSpan.textContent = cat === "verify" ? "Verifying checksum…" : "Processing…";
    statusSpan.className = "tool-msg";

    try {
      const res = await T.file.transform(formData);
      if (cat === "verify") {
        if (res.match) {
          statusSpan.textContent = `✓ Checksum Match! The file matches the expected ${res.algo.toUpperCase()} hash.`;
          statusSpan.className = "tool-msg ok";
        } else {
          statusSpan.textContent = `✗ Checksum Mismatch! Actual file hash: ${res.actual_hash || "(different)"}`;
          statusSpan.className = "tool-msg bad";
        }
      } else {
        statusSpan.textContent = `✓ File restored and downloaded: ${res.filename || origName}`;
        statusSpan.className = "tool-msg ok";
      }
    } catch (err) {
      statusSpan.textContent = err.message || "Operation failed.";
      statusSpan.className = "tool-msg bad";
    } finally {
      renderRaw();
      runBtn.disabled = false;
    }
  });

  els.params.appendChild(container);
}

/* Text / Number switch for the RSA tool: same message, two readings of it. */
function rsaModeRow(){
  const wrap = document.createElement("div");
  wrap.className = "param-full";
  const lab = document.createElement("label");
  lab.textContent = "Input mode";
  lab.style.cssText = "margin:0;font-size:12.5px;color:var(--paper-dim)";
  const sw = document.createElement("div");
  sw.className = "mode-switch"; sw.id = "rsa-mode-switch"; sw.setAttribute("role", "tablist");
  sw.style.marginBottom = "0";
  [["text", "Text"], ["number", "Number"]].forEach(([value, label]) => {
    const b = document.createElement("button");
    b.type = "button"; b.textContent = label; b.setAttribute("role", "tab");
    b.className = state.rsaMode === value ? "on" : "";
    b.addEventListener("click", () => {
      if (state.rsaMode === value) return;
      state.rsaMode = value;
      renderParams(); renderMeta();
      const decrypting = state.tool.modes[state.mode] && state.tool.modes[state.mode].name === "Decrypt";
      setMsg(value === "number"
        ? (decrypting ? "Number mode: the input is the ciphertext integer c." : "Number mode: the input is the whole number m itself.")
        : "Text mode: the input is a message, read byte by byte.", "ok");
    });
    sw.appendChild(b);
  });
  const note = document.createElement("span");
  note.className = "pipe-note";
  note.textContent = state.rsaMode === "number"
    ? "c = m^e mod n, and c^d mod n gives m back. Try the slides: n = 3127, e = 3, m = 3 -> 27."
    : "The message's bytes become one integer, so keep it short.";
  wrap.append(lab, sw, note);
  return wrap;
}

/* ---------- the round trace switch ---------- */
/* DES and S-DES can print every intermediate value of their first block. It is
   off by default: sixteen rounds of bit strings is a lot of text, and most runs
   only want the ciphertext. The switch is a setting, so Clear leaves it alone. */
function roundTraceRow(){
  const wrap = document.createElement("div");
  wrap.className = "param param-full";
  const lab = document.createElement("label");
  lab.className = "param-check";
  lab.htmlFor = "round-trace";
  const box = document.createElement("input");
  box.type = "checkbox";
  box.id = "round-trace";
  box.checked = !!state.showRounds;
  box.addEventListener("change", () => {
    state.showRounds = box.checked;
    setMsg(box.checked ? "The intermediate rounds will be printed under the form." : "", box.checked ? "ok" : "");
  });
  const text = document.createElement("span");
  text.textContent = "Show the intermediate rounds (every step of the first block, bit by bit)";
  lab.append(box, text);
  wrap.appendChild(lab);
  return wrap;
}

function renderParams(){
  const defs = currentParams();
  els.params.innerHTML = "";
  els.params.style.display = (defs.length || state.tool.custom === "rsa") ? "" : "none";
  if (state.tool.custom === "rsa") els.params.appendChild(rsaModeRow());
  defs.forEach(p => {
    const wrap = document.createElement("div"); wrap.className = "param";
    const lab = document.createElement("label"); lab.textContent = p.label; lab.htmlFor = "p-" + p.id;
    let inp;
    if (p.type === "select"){
      inp = document.createElement("select"); inp.id = "p-" + p.id;
      p.options.forEach(([v, l]) => { const o = document.createElement("option"); o.value = v; o.textContent = l; inp.appendChild(o); });
      inp.value = state.values[p.id] != null ? state.values[p.id] : p.options[0][0];
      state.values[p.id] = inp.value;
      inp.addEventListener("change", () => { state.values[p.id] = inp.value; });
    } else {
      inp = document.createElement(p.area ? "textarea" : "input");
      inp.id = "p-" + p.id; inp.placeholder = p.placeholder || ""; inp.spellcheck = false;
      if (!p.area) inp.type = p.type || "text";
      if (p.min != null) inp.min = p.min; if (p.max != null) inp.max = p.max;
      if (p.area) inp.rows = 2;
      // "persist" params (e.g. a Hashes.com API key) are remembered in this
      // browser between visits, so the person doesn't retype it every time.
      const owner = window.CryptoAPI.auth.getUser();
      const storageKey = p.persist && owner ? `yaoguai:tool:${owner.id}:${p.id}` : null;
      const stored = storageKey ? localStorage.getItem(storageKey) : null;
      inp.value = state.values[p.id] != null ? state.values[p.id] : (stored || p.value || "");
      if (stored != null) state.values[p.id] = stored;
      inp.addEventListener("input", () => {
        state.values[p.id] = inp.value;
        const currentOwner = window.CryptoAPI.auth.getUser();
        if (storageKey && currentOwner && currentOwner.id === owner.id)
          localStorage.setItem(storageKey, inp.value);
      });
    }
    wrap.append(lab, inp);
    // A key field gets a Generate key button beside it. One press fills every
    // field the key belongs to: 3DES fills all three keys at once.
    if (p.gen) addKeyButton(inp, p.gen, (made) => fillParamFields(p.genFields || [p.id], made));
    els.params.appendChild(wrap);
  });
  if (state.tool.custom === "rsa"){
    const row = document.createElement("div"); row.className = "param param-full";
    const bits = document.createElement("select"); bits.id = "rsa-bits";
    [[128, "128-bit (instant)"], [256, "256-bit"], [512, "512-bit"], [1024, "1024-bit (slow)"]].forEach(([v, l]) => { const o = document.createElement("option"); o.value = v; o.textContent = l; if (v === 256) o.selected = true; bits.appendChild(o); });
    const b = document.createElement("button"); b.className = "btn btn-ghost btn-sm"; b.type = "button"; b.textContent = "Generate keys";
    b.addEventListener("click", async () => {
      b.disabled = true; setMsg("Generating keys…"); resetRaw();
      try {
        const k = await T.encryption.rsaGenerateKeys(parseInt(bits.value, 10));
        ["n", "e", "d"].forEach(f => { state.values[f] = String(k[f]); const el = $("p-" + f); if (el) el.value = String(k[f]); });
        // Every value the backend computed is printed, not just the three the
        // fields need: p, q and phi(n) used to be thrown away.
        showDetail([`p = ${k.p}`,
                    `q = ${k.q}`,
                    `n = p * q = ${k.n}`,
                    `phi(n) = (p-1)(q-1) = ${k.phi}`,
                    `e = ${k.e} (coprime with phi(n))`,
                    `d = e^-1 mod phi(n) = ${k.d}`, "",
                    `${k.bits}-bit demo key pair. n, e and d are filled in below;`,
                    "encrypt with (e, n), decrypt with (d, n)."].join("\n"));
        // The output box shows the same six lines the key generation tool prints,
        // so the values are readable even before the next Encrypt replaces them.
        els.output.value = RSA_KEYGEN_FIELDS.map(([id, label]) => `${label}: ${k[id]}`).join("\n");
        setMsg("Key pair generated.", "ok");
      } catch (err){ setMsg(err.message, "bad"); }
      renderRaw();
      b.disabled = false;
    });
    row.append(bits, b); els.params.appendChild(row);
  }
  // DES and S-DES only: the round trace switch belongs to their Encrypt mode.
  const mode = state.tool.modes && state.tool.modes[state.mode];
  if ((state.tool.id === "des" || state.tool.id === "sdes") && mode && mode.name === "Encrypt")
    els.params.appendChild(roundTraceRow());
}

function renderModes(){
  els.modes.innerHTML = "";
  els.modes.style.display = state.tool.modes.length > 1 ? "" : "none";
  state.tool.modes.forEach((m, i) => {
    const b = document.createElement("button"); b.type = "button"; b.textContent = m.name;
    b.className = i === state.mode ? "on" : ""; b.setAttribute("role", "tab");
    b.addEventListener("click", () => { state.mode = i; renderModes(); renderParams(); renderMeta(); });
    els.modes.appendChild(b);
  });
}

function renderMeta(){
  const m = state.tool.modes[state.mode];
  els.endpoint.textContent = "POST " + m.endpoint;
  els.run.textContent = m.runLabel || (m.name === "Hash" ? "Hash" : (m.name === "Identify algorithm" ? "Identify" : m.name));
  const defaultLabel = (state.tool.id === "bcrypt" && m.name === "Verify") ? "Password"
    : (state.tool.id === "crack" && m.name === "Identify algorithm") ? "Hash to identify"
    : state.tool.id === "crack" ? "Hash to crack" : "Input";
  const defaultPlaceholder = (state.tool.id === "crack" && m.name === "Identify algorithm")
    ? "paste any unknown hash (e.g. 5f4dcc3b5aa765d61d8327deb882cf99 or $2y$10$…)"
    : state.tool.id === "crack" ? "paste a hash, e.g. 5f4dcc3b5aa765d61d8327deb882cf99" : "Type or paste text here…";
  $("input-label").textContent = m.inputLabel || defaultLabel;
  els.input.placeholder = m.placeholder || defaultPlaceholder;
  // Number mode reads the same box as a whole number, so say so.
  if (state.tool.id === "rsa" && state.rsaMode === "number"){
    $("input-label").textContent = m.name === "Decrypt" ? "Ciphertext c (a whole number)" : "Message m (a whole number)";
    els.input.placeholder = m.name === "Decrypt" ? "e.g. 27" : "e.g. 3";
  }
  // Modes that take no input (key generation, parameters) hide the input box.
  const usesInput = m.needsInput !== false;
  els.input.style.display = usesInput ? "" : "none";
  $("input-label").style.display = usesInput ? "" : "none";
}

function selectTool(id){
  const t = byId(id) || byId("hex");
  state.tool = t; state.mode = 0; state.values = {}; state.rsaMode = "text"; state.chainable = null;
  resetRaw();
  els.title.textContent = t.name; els.desc.textContent = t.desc;
  els.list.querySelectorAll("a").forEach(a => a.classList.toggle("current", a.dataset.id === t.id));
  els.output.value = ""; setMsg(""); showDetail("");

  const isFileTool = t.id === "file-encrypt" || t.id === "file-decrypt";
  const hidesInput = isFileTool || t.custom === "rsa-keygen";
  const useBtn = $("use-btn");
  if (useBtn) useBtn.style.display = t.custom === "rsa-keygen" ? "none" : "";
  els.input.style.display = hidesInput ? "none" : "";
  const inLab = $("input-label");
  if (inLab) inLab.style.display = hidesInput ? "none" : "";
  const actions = document.querySelector(".tool-actions");
  if (actions) actions.style.display = isFileTool ? "none" : "";
  const outHead = document.querySelector(".out-head");
  if (outHead) outHead.style.display = isFileTool ? "none" : "";
  els.output.style.display = isFileTool ? "none" : "";

  if (t.id === "file-encrypt") {
    els.modes.style.display = "none";
    renderFileEncryptUI();
  } else if (t.id === "file-decrypt") {
    els.modes.style.display = "none";
    renderFileDecryptUI();
  } else if (t.custom === "pipeline") {
    els.modes.style.display = "none";
    renderCustomMeta("/api/pipeline/step", "Run all steps", "Plaintext input");
    renderPipelineUI();
  } else if (t.custom === "rsa-keygen") {
    els.modes.style.display = "none";
    renderCustomMeta("/api/encryption/rsa/generate-keys", "Generate keys", null);
    renderRsaKeygenUI();
  } else {
    renderModes();
    renderParams();
    renderMeta();
  }
}

async function run(){
  if (!state.tool || state.tool.id === "file-encrypt" || state.tool.id === "file-decrypt") return;
  if (state.tool.custom === "pipeline") return runAllSteps();
  if (state.tool.custom === "rsa-keygen") return runRsaKeygen();
  const t = state.tool, m = t.modes[state.mode];
  if (!m) return;
  const input = els.input.value;
  if (!input && m.needsInput !== false){ setMsg("Enter some input first.", "bad"); return; }
  const params = {};
  currentParams().forEach(p => { params[p.id] = (state.values[p.id] != null ? state.values[p.id] : (p.value || "")).toString(); });
  const missing = currentParams().filter(p => !p.optional && p.id !== "rounds" && !params[p.id].trim());
  if (missing.length){ setMsg("Fill in: " + missing.map(p => p.label).join(", "), "bad"); return; }
  els.run.disabled = true; setMsg("Working…"); resetRaw();
  try {
    const res = await m.run(input, params);
    // A mode may return { output, detail }: the output is the value you can chain,
    // the detail is the step-by-step working shown under the form.
    if (res && typeof res === "object" && !Array.isArray(res) && res.output !== undefined){
      els.output.value = asText(res.output);
      showDetail(res.detail || "");
      // A mode may say which part of its output can be chained (the DES tool
      // adds round keys under the ciphertext).
      state.chainable = res.chain != null ? String(res.chain) : null;
    } else {
      els.output.value = asText(res);
      showDetail("");
      state.chainable = null;
    }
    setMsg("Done.", "ok");
  } catch (err){
    els.output.value = ""; showDetail(""); state.chainable = null; setMsg(err.message || "Request failed.", "bad");
  }
  renderRaw();
  els.run.disabled = false;
}

async function checkApi(){
  const chip = $("api-status");
  try { await T.hashing.md5("ping"); chip.textContent = "API: online"; }
  catch (e){ chip.textContent = "API: offline"; }
  // The health check runs on its own; it is not a result of anything the
  // person asked for, so keep it out of the raw-response block.
  resetRaw();
}

/* ---------- detail panel (key schedules, block tables, pipeline log) ---------- */
function showDetail(text){
  const box = $("tool-detail");
  if (!box) return;
  box.textContent = text || "";
  box.hidden = !text;
  // New working starts at its first line: a long trace is read from the top, and
  // the panel would otherwise keep the scroll position of the run before it.
  box.scrollTop = 0;
}

/* ---------- S-DES ---------- */
function fmtSdesKey(k){
  const rows = [`key (binary):  ${k.key}`,
                `key (decimal): ${k.key_decimal}`,
                `P10: ${k.p10}  ->  C0: ${k.left0}   D0: ${k.right0}`];
  k.rounds.forEach(r => rows.push(`round ${r.round}: LS-${r.shift}  C: ${r.left}  D: ${r.right}  ->  K${r.round}: ${r.key}`));
  rows.push("", `K1 = ${k.k1}`, `K2 = ${k.k2}`, "", "Paste the key into the Key field, then Encrypt or Decrypt.");
  return { output: k.key, detail: rows.join("\n") };
}

function fmtSdesEncrypt(r){
  const rows = [`key: ${r.key}   K1: ${r.k1}   K2: ${r.k2}`, ""];
  if (r.mode === "binary"){
    rows.push(`plaintext  (binary): ${r.blocks[0].plain_bits}`);
    rows.push(`ciphertext (binary): ${r.ciphertext}`);
    rows.push(`ciphertext (hex):    ${r.ciphertext_hex}`);
  } else {
    r.blocks.forEach((b, i) => rows.push(`block ${i + 1}: ${b.plain_bits} -> ${b.cipher_bits}   (hex ${b.cipher_hex})`));
    rows.push("", `ciphertext (base64): ${r.ciphertext}`);
    rows.push(`ciphertext (hex):    ${r.ciphertext_hex}`);
  }
  return { output: r.ciphertext, detail: rows.join("\n") };
}

function fmtSdesDecrypt(r){
  const rows = [`key: ${r.key}   K1: ${r.k1}   K2: ${r.k2}`, ""];
  if (r.mode === "binary"){
    rows.push(`ciphertext (binary): ${r.blocks[0].cipher_bits}`);
    rows.push(`plaintext  (binary): ${r.plaintext}`);
    rows.push(`plaintext  (text):   ${r.plaintext_text}`);
  } else {
    r.blocks.forEach((b, i) => rows.push(`block ${i + 1}: ${b.cipher_bits} -> ${b.plain_bits}`));
    rows.push("", `plaintext: ${r.plaintext}`);
  }
  return { output: r.plaintext, detail: rows.join("\n") };
}

/* ---------- DES key schedule ---------- */
function fmtDesSchedule(r){
  const rows = [`key (hex):   ${r.key_hex}`,
                `key (bytes): ${r.key_bytes.join(" ")}`,
                "",
                `PC-1: ${r.pc1}`,
                `C0:   ${r.c0}`,
                `D0:   ${r.d0}`,
                ""];
  r.rounds.forEach(x => {
    rows.push(`round ${x.round < 10 ? " " : ""}${x.round}: left shift ${x.shift}`);
    rows.push(`  C: ${x.c}`);
    rows.push(`  D: ${x.d}`);
    rows.push(`  K: ${x.subkey}   (PC-2 of C + D)`);
  });
  rows.push("", "The 16 round keys are listed in the output box, one per line.");
  return { output: r.subkeys.map((key, i) => `K${i + 1}: ${key}`).join("\n"), detail: rows.join("\n") };
}

/* The DES tool shows the key schedule of the key it just used, so the 16 round
   keys on screen are the ones that built this ciphertext. The schedule comes
   from the same endpoint the standalone "DES round keys" tool calls and is
   printed by the same formatter, so the two tools can never disagree. The
   key-schedule call runs first, which leaves the DES response as the raw
   response block under the output. */
async function withDesSchedule(label, key, runCipher, runTrace){
  // The trace, when it is switched on, is fetched before the cipher runs so the
  // cipher's own response is the one left in the raw-response block.
  const trace = runTrace ? await runTrace() : null;
  const schedule = await T.encryption.desKeySchedule(key);
  const result = await runCipher();
  const fmt = fmtDesSchedule(schedule);
  // The trace goes first when it is on: it is what the switch asked for, and it
  // is read from the top, before the key schedule it belongs to.
  const rows = trace ? [fmtDesTrace(trace), "", `DES ${label.toLowerCase()}: the 16 round keys below are the ones this run used.`, "", fmt.detail]
                     : [`DES ${label.toLowerCase()}: the 16 round keys below are the ones this run used.`, "", fmt.detail];
  return {
    output: `${result}\n\n${fmt.output}`,
    detail: rows.join("\n"),
    // Only the ciphertext/plaintext is chainable: "Output -> Input" must not
    // paste the round keys into the input box.
    chain: result,
  };
}

/* ---------- the round trace: every intermediate value of the first block ---------- */
function fmtDesTrace(t){
  const blockHex = t.block_bytes.map(b => b.toString(16).padStart(2, "0")).join(" ");
  const rows = [
    `round trace - block ${t.block_index} of ${t.block_count} (bytes ${blockHex})`,
    "Each line is a bit string: 32 bits for a half, 48 for the expanded half, 4 per S-box.",
    "",
    `IP(block)  ${t.ip}`,
    `L0         ${t.l0}`,
    `R0         ${t.r0}`,
  ];
  t.rounds.forEach(r => {
    rows.push("");
    rows.push(`round ${String(r.round).padStart(2)}   K${r.round} = ${r.key}`);
    rows.push(`  L(${r.round - 1})      ${r.l_before}`);
    rows.push(`  R(${r.round - 1})      ${r.r_before}`);
    rows.push(`  E(R)       ${r.expanded}`);
    rows.push(`  E(R) ^ K   ${r.xored}`);
    // Four S-box lookups a line, so each box's bits stay readable.
    const boxes = r.sboxes.map(s => `S${s.box} ${s.output} (row ${s.row}, col ${s.column})`);
    rows.push(`  S-boxes    ${boxes.slice(0, 4).join("  ")}`);
    rows.push(`             ${boxes.slice(4).join("  ")}`);
    rows.push(`  S output   ${r.substituted}`);
    rows.push(`  f(R, K)    ${r.f}`);
    rows.push(`  L(${r.round})      ${r.l_after}`);
    rows.push(`  R(${r.round})      ${r.r_after}`);
  });
  rows.push("");
  rows.push(`R16 L16    ${t.preoutput}   (the halves swap one last time)`);
  rows.push(`IP^-1      ${t.cipher}   = ciphertext block ${t.block_index}`);
  return rows.join("\n");
}

/* ---------- S-DES: IP, fK1, SW, fK2, IP^-1 ---------- */
async function withSdesTrace(input, key){
  const trace = (state.showRounds && input.trim()) ? await T.encryption.sdesTrace(input, key) : null;
  const result = await T.encryption.sdes(input, key);
  const fmt = fmtSdesEncrypt(result);
  const rows = [fmt.detail];
  if (trace) rows.push("", fmtSdesTrace(trace));
  return { output: fmt.output, detail: rows.join("\n") };
}

function fmtSdesTrace(t){
  const boxLine = (f) => f.sboxes.map(s => `S${s.box} ${s.output} (row ${s.row}, col ${s.column})`).join("  ");
  const stage = (title, round, index) => [
    "",
    `${title}  (K${index} = ${round.key})`,
    `  R          ${round.r_before}`,
    `  E/P(R)     ${round.f.expanded}`,
    `  E/P ^ K    ${round.f.xored}`,
    `  S-boxes    ${boxLine(round.f)}  ->  ${round.f.substituted}`,
    `  P4         ${round.f.f}`,
    `  L ^ f      ${round.l_before} ^ ${round.f.f} = ${round.l_after}`,
    `  result     L ${round.l_after}   R ${round.r_after}`,
  ];
  const rows = [
    `round trace - block ${t.block_index} of ${t.block_count} (the first 8 bits)`,
    `key: ${t.key}   K1: ${t.k1}   K2: ${t.k2}`,
    "",
    `plaintext  ${t.plain}`,
    `IP         ${t.ip}   ->  L0 ${t.l0}   R0 ${t.r0}`,
  ];
  rows.push(...stage("fK1", t.round1, 1));
  rows.push("", `SW         ${t.sw.input}  ->  left ${t.sw.left}   right ${t.sw.right}   (the two halves swap)`);
  rows.push(...stage("fK2", t.round2, 2));
  rows.push("",
    `preoutput  L ${t.preoutput.slice(0, 4)}   R ${t.preoutput.slice(4)}`,
    `IP^-1      ${t.cipher}   = ciphertext block ${t.block_index}`);
  return rows.join("\n");
}

/* ---------- Diffie-Hellman ---------- */
function fmtDhParameters(r){
  return { output: `p = ${r.p}\ng = ${r.g}`,
    detail: `${r.bits}-bit prime p with generator g = ${r.g}.\nPaste p and g into the Public key step, or run the two-party demo to see a whole exchange.` };
}

function fmtDhPublic(r){
  return { output: `private key = ${r.private_key}\npublic key  = ${r.public_key}`,
    detail: [`public key = g^private mod p = ${r.g}^${r.private_key} mod ${r.p} = ${r.public_key}`,
             "Send the public key to the other side and keep the private key here."].join("\n") };
}

function fmtDhSecret(r){
  return { output: `shared secret = ${r.shared_secret}`,
    detail: [`shared secret = (their public key)^private mod p = ${r.peer_public_key}^${r.private_key} mod ${r.p} = ${r.shared_secret}`,
             "The other side reaches the same number with your public key and their private key."].join("\n") };
}

function fmtDhExchange(r){
  return { output: `shared secret = ${r.alice_secret}`,
    detail: [`p = ${r.p}   g = ${r.g}   (${r.bits}-bit prime)`, "",
             `Alice: private ${r.alice_private}  ->  public g^private mod p = ${r.alice_public}`,
             `Bob:   private ${r.bob_private}  ->  public g^private mod p = ${r.bob_public}`, "",
             `Alice computes ${r.bob_public}^${r.alice_private} mod ${r.p} = ${r.alice_secret}`,
             `Bob   computes ${r.alice_public}^${r.bob_private} mod ${r.p} = ${r.bob_secret}`, "",
             r.secrets_match ? "Both secrets match: the shared key is established." : "The secrets do not match."].join("\n") };
}

/* ---------- DSS ---------- */
function fmtDssParams(r){
  return { output: `p = ${r.p}\nq = ${r.q}\ng = ${r.g}`,
    detail: [`q is a ${r.q_bits}-bit prime, p is a ${r.p_bits}-bit prime with q dividing p-1, and g has order q.`,
             "Paste p, q and g into the Key pair step."].join("\n") };
}

function fmtDssKeygen(r){
  return { output: `x (private) = ${r.x}\ny (public)  = ${r.y}`,
    detail: [`p = ${r.p}`, `q = ${r.q}`, `g = ${r.g}`, `x = ${r.x}`, `y = g^x mod p = ${r.y}`, "",
             "Sign with p, q, g and x. Verify with p, q, g and y."].join("\n") };
}

function fmtDssSign(r){
  return { output: `r = ${r.r}\ns = ${r.s}`,
    detail: [`message: ${r.message}`,
             `SHA-1:   ${r.hash_hex}`,
             `hash mod q = ${r.hash}`,
             `random k = ${r.k}`,
             `r = (g^k mod p) mod q = ${r.r}`,
             `s = k^-1 (H(m) + x*r) mod q = ${r.s}`, "",
             "Send the message with r and s; anyone holding y can check it."].join("\n") };
}

function fmtDssVerify(r){
  if (r.reason) return { output: "signature NOT valid", detail: r.reason };
  const rows = [r.valid ? "v == r, so the signature is valid." : "v != r, so the message or the signature changed.",
                `hash mod q = ${r.hash}`, `w = s^-1 mod q = ${r.w}`,
                `u1 = ${r.u1}`, `u2 = ${r.u2}`, `v = ${r.v}`, `r = ${r.r}`];
  return { output: r.valid ? "signature valid" : "signature NOT valid", detail: rows.join("\n") };
}

/* ---------- RSA key generation screen ---------- */
const RSA_KEYGEN_FIELDS = [
  ["p", "p (first prime)"],
  ["q", "q (second prime)"],
  ["n", "n = p * q"],
  ["phi", "phi(n) = (p-1)(q-1)"],
  ["e", "e (public exponent)"],
  ["d", "d (private exponent)"],
];

function renderRsaKeygenUI(){
  els.params.innerHTML = "";
  els.params.style.display = "";

  // One row with the key size picker, then the six values as normal param cells.
  const row = document.createElement("div");
  row.className = "param-full";
  const bits = document.createElement("select");
  bits.id = "rsa-keygen-bits";
  [[64, "64-bit (instant)"], [128, "128-bit"], [256, "256-bit"], [512, "512-bit"], [1024, "1024-bit (slow)"]]
    .forEach(([value, label]) => {
      const option = document.createElement("option");
      option.value = value; option.textContent = label;
      if (value === 128) option.selected = true;
      bits.appendChild(option);
    });
  const note = document.createElement("span");
  note.className = "pipe-note";
  note.textContent = "Bigger keys take longer; 128-bit is the demo default.";
  row.append(bits, note);
  els.params.appendChild(row);

  RSA_KEYGEN_FIELDS.forEach(([id, label]) => {
    const wrap = document.createElement("div");
    wrap.className = "param";
    const lab = document.createElement("label");
    lab.textContent = label;
    lab.htmlFor = "rsa-keygen-" + id;
    const field = document.createElement("textarea");
    field.id = "rsa-keygen-" + id;
    field.readOnly = true;
    field.rows = 2;
    field.placeholder = "run Generate keys";
    wrap.append(lab, field);
    els.params.appendChild(wrap);
  });
}

async function runRsaKeygen(){
  const picker = $("rsa-keygen-bits");
  const bits = parseInt(picker ? picker.value : "128", 10);
  els.run.disabled = true; setMsg("Generating keys…"); resetRaw();
  try {
    const k = await T.encryption.rsaGenerateKeys(bits);
    RSA_KEYGEN_FIELDS.forEach(([id]) => {
      const field = $("rsa-keygen-" + id);
      if (field) field.value = k[id] != null ? String(k[id]) : "";
    });
    els.output.value = RSA_KEYGEN_FIELDS.map(([id, label]) => `${label}: ${k[id]}`).join("\n");
    showDetail([`n = p * q = ${k.n}`,
                `phi(n) = (p-1)(q-1) = ${k.phi}`,
                `e = ${k.e} is coprime with phi(n)`,
                `d = e^-1 mod phi(n) = ${k.d}`,
                "",
                "Encrypt with (e, n) in the RSA tool; decrypt with (d, n)."].join("\n"));
    setMsg("Key pair generated.", "ok");
  } catch (err){ setMsg(err.message || "Key generation failed.", "bad"); }
  renderRaw();
  els.run.disabled = false;
}

/* ---------- pipeline builder: one step at a time ---------- */
let PIPE_ALGORITHMS = null;
let PIPE_MAX_STAGES = 12;

/* Steps are grouped by kind in the picker, so encrypt and decrypt are never mixed up. */
const PIPE_KIND_BADGE = {
  encrypt: "ENCRYPT", decrypt: "DECRYPT", encode: "ENCODE", decode: "DECODE",
  symmetric: "SYMMETRIC", hash: "HASH",
};
const PIPE_GROUPS = [
  { label: "Decrypt / decode", kinds: ["decrypt", "decode"] },
  { label: "Encrypt / encode", kinds: ["encrypt", "encode"] },
  { label: "Symmetric - the same step both ways", kinds: ["symmetric"] },
  { label: "Hash - one-way", kinds: ["hash"] },
];

async function loadPipelineAlgorithms(){
  if (PIPE_ALGORITHMS) return PIPE_ALGORITHMS;
  const res = await T.pipeline.algorithms();
  PIPE_ALGORITHMS = res.algorithms || [];
  if (res.max_stages) PIPE_MAX_STAGES = res.max_stages;
  return PIPE_ALGORITHMS;
}

function pipeDef(algorithm){
  return (PIPE_ALGORITHMS || []).find(a => a.id === algorithm) || { name: algorithm, params: [], summary: "" };
}

function pipeNode(tag, className, text){
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}

function pipeButton(label, onClick, extraClass){
  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn btn-ghost btn-sm" + (extraClass ? " " + extraClass : "");
  button.textContent = label;
  button.addEventListener("click", onClick);
  return button;
}

/* ---------- a dropdown that wears the site's own colours ----------
   A native <select> paints its popup itself: white panel, pale text, the
   browser's blue highlight. This keeps the same listbox semantics but draws
   the panel, the border, the text and the highlight in the site's colours. */
function pipeSelect(spec, onPick){
  const wrap = pipeNode("div", "pipe-select" + (spec.className ? " " + spec.className : ""));
  const button = pipeNode("button", "pipe-select-button");
  button.type = "button";
  button.setAttribute("aria-haspopup", "listbox");
  button.setAttribute("aria-expanded", "false");
  if (spec.ariaLabel) button.setAttribute("aria-label", spec.ariaLabel);
  const valueEl = pipeNode("span", "pipe-select-value");
  button.append(valueEl, pipeNode("span", "pipe-select-caret"));

  const menu = pipeNode("div", "pipe-select-menu");
  menu.setAttribute("role", "listbox");
  menu.hidden = true;
  wrap.append(button, menu);

  let current = spec.value == null ? "" : spec.value;
  const items = [];

  spec.options.forEach(option => {
    if (option.group){ menu.appendChild(pipeNode("div", "pipe-select-group", option.group)); return; }
    const item = pipeNode("button", "pipe-select-option");
    item.type = "button";
    item.setAttribute("role", "option");
    item.dataset.value = option.value;
    item.appendChild(pipeNode("span", "pipe-select-label", option.label));
    if (option.badge) item.appendChild(pipeNode("span", "pipe-select-badge", option.badge));
    item.addEventListener("click", () => choose(option.value));
    menu.appendChild(item);
    items.push(item);
  });

  function labelFor(value){
    const found = spec.options.find(o => o.value === value && !o.group);
    return found ? found.label : (spec.placeholder || "");
  }
  function paint(){
    valueEl.textContent = labelFor(current);
    valueEl.classList.toggle("is-placeholder", current === "");
    wrap.dataset.value = current;
    items.forEach(item => {
      const on = item.dataset.value === current;
      item.classList.toggle("is-selected", on);
      item.setAttribute("aria-selected", on ? "true" : "false");
    });
  }
  function close(){
    menu.hidden = true;
    wrap.classList.remove("is-open");
    button.setAttribute("aria-expanded", "false");
  }
  function open(){
    document.querySelectorAll(".pipe-select.is-open").forEach(other => {
      if (other !== wrap){ other.classList.remove("is-open"); const m = other.querySelector(".pipe-select-menu"); if (m) m.hidden = true; }
    });
    menu.hidden = false;
    wrap.classList.add("is-open");
    button.setAttribute("aria-expanded", "true");
    paint();
    const active = items.find(item => item.dataset.value === current) || items[0];
    if (active) active.focus();
  }
  function choose(value){
    current = value;
    paint();
    close();
    button.focus();
    if (onPick) onPick(value);
  }

  button.addEventListener("click", (event) => { event.stopPropagation(); menu.hidden ? open() : close(); });
  button.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" || event.key === "Enter" || event.key === " "){ event.preventDefault(); open(); }
  });
  menu.addEventListener("keydown", (event) => {
    const at = items.indexOf(document.activeElement);
    if (event.key === "ArrowDown"){ event.preventDefault(); (items[at + 1] || items[0]).focus(); }
    else if (event.key === "ArrowUp"){ event.preventDefault(); (items[at - 1] || items[items.length - 1]).focus(); }
    else if (event.key === "Escape"){ event.preventDefault(); close(); button.focus(); }
  });

  paint();
  return { el: wrap, value: () => current, set: choose, close };
}

/* one listener for the whole page: a click outside an open dropdown closes it */
document.addEventListener("click", (event) => {
  document.querySelectorAll(".pipe-select.is-open").forEach(wrap => {
    if (wrap.contains(event.target)) return;
    wrap.classList.remove("is-open");
    const menu = wrap.querySelector(".pipe-select-menu");
    if (menu) menu.hidden = true;
  });
});

/* A new step starts with the last value used for the same parameter (the DES key, RSA n, ...),
   so adding a decrypt step after an encrypt step does not need the key typed twice. */
function pipeCarriedParam(id){
  for (let i = (state.pipe || []).length - 1; i >= 0; i--){
    const value = state.pipe[i].params && state.pipe[i].params[id];
    if (value) return value;
  }
  return "";
}

function pipeStepFor(algorithm){
  const params = {};
  (pipeDef(algorithm).params || []).forEach(p => { params[p.id] = pipeCarriedParam(p.id); });
  return { algorithm, params, source: "prev", output: null, error: "", busy: false };
}

function pipeClip(value, limit){
  const text = value == null ? "" : String(value);
  const max = limit || 300;
  return text.length > max ? text.slice(0, max) + " ...(+" + (text.length - max) + " chars)" : text;
}

/* ---------- the stage log: one block per executed stage, in the order they ran ---------- */
/* `full` keeps every value whole for the downloaded file; on screen each value
   is clipped so one long ciphertext cannot bury the rest of the log. */
function pipeStageLines(entry, full){
  const show = (value, limit) => full ? String(value == null ? "" : value) : pipeClip(value, limit);
  const rows = ["stage " + entry.stage + "  " + entry.name + "   [step " + (entry.step || entry.stage) + "]"];
  const params = Object.keys(entry.params || {}).filter(k => String(entry.params[k] || "").trim() !== "");
  rows.push("  params  : " + (params.length ? params.map(k => k + "=" + show(entry.params[k], 80)).join("   ") : "-"));
  rows.push("  input   : " + show(entry.input, 300));
  rows.push("  output  : " + show(entry.output, 300));
  const named = Object.keys(entry.outputs || {});
  if (named.length) rows.push("  outputs : " + named.map(k => k + " = " + show(entry.outputs[k], 120)).join("   "));
  const meta = Object.keys(entry.metadata || {});
  if (meta.length) rows.push("  metadata: " + meta.map(k => k + "=" + show(entry.metadata[k], 60)).join("   "));
  rows.push("  ms      : " + entry.ms);
  return rows;
}

/* The whole log as one block of text: shown under the form, and saved by the
   Download button so a pipeline exports every stage, not only the last one. */
function pipeLogText(full){
  const log = state.pipeLog || [];
  if (!log.length) return "";
  const rows = ["stage log - " + log.length + " stage" + (log.length === 1 ? "" : "s") + ", newest last", ""];
  log.forEach(entry => { rows.push(...pipeStageLines(entry, full)); rows.push(""); });
  const named = {};
  log.forEach(entry => Object.assign(named, entry.outputs || {}));
  const keys = Object.keys(named);
  if (keys.length) rows.push("named results: {" + keys.map(k => k + ": " + JSON.stringify(named[k])).join(", ") + "}");
  return rows.join("\n");
}

function renderPipeLog(){
  const text = pipeLogText(false);
  if (!text){ showDetail(""); return; }
  showDetail(text);
  // keep the newest stage in view as the log grows
  const box = $("tool-detail");
  if (box) box.scrollTop = box.scrollHeight;
}

function pipeLastStage(stepIndex){
  const log = state.pipeLog || [];
  for (let i = log.length - 1; i >= 0; i--) if (log[i].step === stepIndex + 1) return log[i];
  return null;
}

/* ---------- one card per step ---------- */
function pipeSourceSelect(index, step){
  const wrap = pipeNode("div", "pipe-source-wrap");
  wrap.appendChild(pipeNode("span", "pipe-source-label", "from"));
  if (index === 0){
    wrap.appendChild(pipeNode("span", "pipe-source-fixed", "the input box"));
    return wrap;
  }
  const options = [
    { value: "prev", label: "step " + index + " output" },
    { value: "input", label: "the input box" },
  ];
  for (let j = 0; j < index - 1; j++){
    options.push({ value: "step:" + j, label: "step " + (j + 1) + " output (" + pipeDef(state.pipe[j].algorithm).name + ")" });
  }
  const select = pipeSelect({ options, value: step.source || "prev", className: "pipe-source",
    ariaLabel: "Input for step " + (index + 1) }, (value) => { step.source = value; });
  wrap.appendChild(select.el);
  return wrap;
}

/* Pipeline steps that take a key get the same Generate key button as the tools
   page: which key to make, and the fields one press fills. The RSA steps are
   left alone, because their n, e and d come from RSA key generation. */
const PIPE_KEYGEN = {
  des_encrypt:   { algo: "des",  fields: ["key"] },
  des_decrypt:   { algo: "des",  fields: ["key"] },
  "3des_encrypt": { algo: "3des", fields: ["key1", "key2", "key3"] },
  "3des_decrypt": { algo: "3des", fields: ["key1", "key2", "key3"] },
  sdes_encrypt:  { algo: "sdes", fields: ["key"] },
  sdes_decrypt:  { algo: "sdes", fields: ["key"] },
  aes_encrypt:   { algo: "aes",  fields: ["key"] },
  aes_decrypt:   { algo: "aes",  fields: ["key"] },
  rc4:           { algo: "rc4",  fields: ["key"] },
  xor:           { algo: "xor",  fields: ["key"] },
};

function pipeCard(step, index){
  const def = pipeDef(step.algorithm);
  const card = pipeNode("div", "pipe-step" + (step.error ? " pipe-step-bad" : ""));
  const head = pipeNode("div", "pipe-step-head");
  head.append(pipeNode("span", "pipe-num", String(index + 1)), pipeNode("strong", null, def.name));
  const badge = PIPE_KIND_BADGE[def.kind || ""];
  if (badge) head.appendChild(pipeNode("span", "pipe-kind pipe-kind-" + def.kind, badge));

  const runBtn = pipeButton(step.busy ? "Running..." : "Run step", () => runPipelineStep(index), "btn-run-step");
  runBtn.disabled = !!step.busy;
  head.append(runBtn, pipeButton("Remove", () => { state.pipe.splice(index, 1); renderPipelineUI(); }));
  card.appendChild(head);

  if (def.summary) card.appendChild(pipeNode("p", "pipe-step-summary", def.summary));

  if ((def.params || []).length){
    const grid = pipeNode("div", "pipe-params");
    def.params.forEach(p => {
      const wrap = pipeNode("div");
      wrap.appendChild(pipeNode("label", null, p.label || p.id));
      const input = document.createElement("input");
      input.type = "text";
      input.value = step.params[p.id] != null ? step.params[p.id] : "";
      input.placeholder = p.placeholder || "";
      input.dataset.pipeParam = p.id;
      input.addEventListener("input", () => { step.params[p.id] = input.value; });
      wrap.appendChild(input);
      const gen = PIPE_KEYGEN[step.algorithm];
      if (gen && gen.fields[0] === p.id)
        addKeyButton(input, gen.algo, (made) => {
          gen.fields.forEach((field, i) => {
            const value = made.keys[i] != null ? made.keys[i] : made.key;
            step.params[field] = value;
            const fieldInput = card.querySelector('[data-pipe-param="' + field + '"]');
            if (fieldInput) fieldInput.value = value;
          });
        });
      grid.appendChild(wrap);
    });
    card.appendChild(grid);
  }

  const foot = pipeNode("div", "pipe-step-foot");
  foot.appendChild(pipeSourceSelect(index, step));
  const status = pipeNode("span", "pipe-status" + (step.error ? " bad" : ""));
  if (step.error) status.textContent = step.error;
  else if (step.busy) status.textContent = "running...";
  else if (step.output != null){
    const entry = pipeLastStage(index);
    status.textContent = (entry ? "stage " + entry.stage + " - " + entry.ms + " ms - " : "") + "output: " + pipeClip(step.output, 60);
  } else status.textContent = "not run yet";
  foot.appendChild(status);
  card.appendChild(foot);
  return card;
}

function pipePicker(algorithms){
  const options = [{ value: "", label: "Choose an algorithm..." }];
  const placed = new Set();
  PIPE_GROUPS.forEach(group => {
    const inGroup = algorithms.filter(a => group.kinds.indexOf(a.kind || "") !== -1 && !placed.has(a.id));
    if (!inGroup.length) return;
    options.push({ group: group.label });
    inGroup.forEach(a => {
      placed.add(a.id);
      options.push({ value: a.id, label: a.name, badge: PIPE_KIND_BADGE[a.kind || ""] || "" });
    });
  });
  algorithms.filter(a => !placed.has(a.id)).forEach(a => options.push({ value: a.id, label: a.name }));
  if (!state.pipePick) state.pipePick = "";
  const picker = pipeSelect({ options, value: state.pipePick, placeholder: "Choose an algorithm...",
    className: "pipe-picker", ariaLabel: "Algorithm to add" }, (value) => { state.pipePick = value; });
  picker.el.id = "pipe-picker";
  return picker;
}

async function renderPipelineUI(){
  els.params.innerHTML = "";
  els.params.style.display = "";
  const container = pipeNode("div", "param-full pipe-builder");
  els.params.appendChild(container);

  let algorithms;
  try { algorithms = await loadPipelineAlgorithms(); }
  catch (err){
    container.appendChild(pipeNode("p", "tool-msg bad", "Could not load the pipeline steps: " + (err.message || "request failed")));
    return;
  }
  if (!state.pipe) state.pipe = [];
  if (!state.pipeLog) state.pipeLog = [];

  const toolbar = pipeNode("div", "pipe-toolbar");
  const picker = pipePicker(algorithms);
  toolbar.append(picker.el,
    pipeButton("+ Add step", () => {
      const algorithm = state.pipePick || "";
      if (!algorithm){ setMsg("Pick an algorithm to add first.", "bad"); return; }
      if (state.pipe.length >= PIPE_MAX_STAGES){ setMsg("A pipeline can have at most " + PIPE_MAX_STAGES + " steps.", "bad"); return; }
      state.pipe.push(pipeStepFor(algorithm));
      setMsg("");
      renderPipelineUI();
    }),
    pipeButton("Load DES -> SHA-1 example", () => {
      state.pipe = [pipeStepFor("des_encrypt"), pipeStepFor("sha1")];
      state.pipe[0].params.key = "K1K1K1K1";
      state.pipeLog = [];
      els.input.value = "Hello Lab";
      els.output.value = "";
      setMsg("Example loaded. Press Run step on step 1, then on step 2.", "ok");
      renderPipelineUI();
    }),
    pipeButton("Clear log", () => { state.pipeLog = []; renderPipeLog(); setMsg("Stage log cleared."); }),
    pipeButton("Reset builder", () => { state.pipe = []; state.pipeLog = []; els.output.value = ""; setMsg(""); renderPipelineUI(); }));
  container.appendChild(toolbar);
  container.appendChild(pipeNode("p", "pipe-note",
    "Each step has its own Run button: it works on the output of the step above and adds one stage to the log. Nothing already logged is re-run."));

  const list = pipeNode("div", "pipe-steps");
  if (!state.pipe.length){
    list.appendChild(pipeNode("div", "pipe-empty",
      "No steps yet. Pick an algorithm above and add it - every step you add gets its own Run button."));
  }
  state.pipe.forEach((step, index) => list.appendChild(pipeCard(step, index)));
  container.appendChild(list);

  renderPipeLog();
}

/* ---------- running one step ---------- */
function pipeInputFor(index){
  const step = state.pipe[index];
  const source = step.source || "prev";
  if (source === "input") return els.input.value;
  if (source.indexOf("step:") === 0){
    const j = Number(source.slice(5));
    const other = state.pipe[j];
    if (!other || other.output == null) throw new Error("Step " + (j + 1) + " has no output yet. Run it first.");
    return other.output;
  }
  if (index === 0) return els.input.value;
  const above = state.pipe[index - 1];
  if (above.output == null) throw new Error("Step " + index + " has no output yet. Run step " + index + " first.");
  return above.output;
}

function pipeFail(index, message, quiet){
  const step = state.pipe[index];
  if (step){ step.busy = false; step.error = message; }
  if (!quiet) setMsg(message, "bad");
  renderPipelineUI();
  return false;
}

async function runPipelineStep(index, options){
  const quiet = !!(options && options.quiet);
  const step = state.pipe[index];
  if (!step || step.busy) return false;

  let input;
  try { input = pipeInputFor(index); }
  catch (err){ return pipeFail(index, err.message, quiet); }
  if (input == null || String(input).trim() === ""){
    return pipeFail(index, "There is no data for this step yet. Type an input, or run the step it takes its data from.", quiet);
  }

  step.error = ""; step.busy = true;
  if (!quiet) setMsg("Running step " + (index + 1) + ": " + pipeDef(step.algorithm).name + "...");
  renderPipelineUI();
  resetRaw();

  try {
    const res = await T.pipeline.step(
      input,
      { algorithm: step.algorithm, params: step.params },
      {},
      index + 1,
      (state.pipeLog || []).length + 1);
    const stage = res.stage;
    stage.step = index + 1;
    step.output = stage.output;
    state.pipeLog.push(stage);
    // Everything below this step now holds an out-of-date output, so make it run again.
    for (let j = index + 1; j < state.pipe.length; j++) state.pipe[j].output = null;
    els.output.value = asText(stage.output);
    if (!quiet) setMsg("Stage " + stage.stage + " logged: " + stage.name + ".", "ok");
  } catch (err){
    renderRaw();
    return pipeFail(index, err.message || "That step failed.", quiet);
  }

  renderRaw();
  step.busy = false;
  renderPipelineUI();
  return true;
}

/* ---------- running every step in order (the old whole-pipeline run) ---------- */
async function runAllSteps(){
  if (!state.pipe || !state.pipe.length){ setMsg("Add at least one step first.", "bad"); return; }
  els.run.disabled = true;
  for (let i = 0; i < state.pipe.length; i++){
    const ok = await runPipelineStep(i, { quiet: true });
    if (!ok){
      setMsg("Stopped at step " + (i + 1) + ".", "bad");
      els.run.disabled = false;
      return;
    }
  }
  els.run.disabled = false;
  setMsg("Ran all " + state.pipe.length + " steps; the log has " + (state.pipeLog || []).length + " stages.", "ok");
}

function renderCustomMeta(endpoint, runLabel, inputLabel){
  els.endpoint.textContent = "POST " + endpoint;
  els.run.textContent = runLabel;
  if (inputLabel) $("input-label").textContent = inputLabel;
}

buildList();
selectTool(location.hash.slice(1));
window.addEventListener("hashchange", () => selectTool(location.hash.slice(1)));
els.run.addEventListener("click", run);
els.input.addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") run(); });
$("use-btn").addEventListener("click", () => {
  // The DES tool's output carries its round keys under the ciphertext; only the
  // ciphertext itself belongs in the input box.
  const value = state.chainable != null ? state.chainable : els.output.value;
  if (!value) return;
  els.input.value = value; els.output.value = ""; state.chainable = null; setMsg("Output moved to input.");
});
$("clear-btn").addEventListener("click", clearTool);
$("raw-copy").addEventListener("click", async () => {
  const text = els.rawJson ? els.rawJson.textContent : "";
  if (!text) return;
  try { await navigator.clipboard.writeText(text); setMsg("Raw response copied.", "ok"); }
  catch (e){
    // Clipboard API needs a secure context; fall back to a temporary selection.
    const holder = document.createElement("textarea");
    holder.value = text;
    holder.style.position = "fixed"; holder.style.opacity = "0";
    document.body.appendChild(holder); holder.select();
    try { document.execCommand("copy"); setMsg("Raw response copied.", "ok"); }
    catch (err){ setMsg("Could not copy the raw response.", "bad"); }
    document.body.removeChild(holder);
  }
});
$("copy-btn").addEventListener("click", async () => {
  if (!els.output.value) return;
  try { await navigator.clipboard.writeText(els.output.value); setMsg("Copied.", "ok"); }
  catch (e){ els.output.select(); document.execCommand("copy"); setMsg("Copied.", "ok"); }
});

/* The Download button: exactly what the output box holds, saved through the
   API as a .txt file. The pipeline is the one exception: its result is the
   whole stage log, so that is what gets exported, not just the last output. */
function downloadPayload(){
  const tool = state.tool;
  if (!tool) return null;
  if (tool.custom === "pipeline"){
    const stages = (state.pipeLog || []).length;
    const text = stages ? pipeLogText(true) : els.output.value;
    if (!text || !text.trim()) return null;
    return { text, filename: (stages ? "pipeline-log" : "pipeline-output") + ".txt" };
  }
  const text = els.output.value;
  if (!text || !text.trim()) return null;
  return { text, filename: downloadFileName() };
}

async function downloadOutput(){
  const payload = downloadPayload();
  if (!payload){
    setMsg("Nothing to download yet: run the tool first.", "bad");
    return;
  }
  const btn = $("download-btn");
  if (btn) btn.disabled = true;
  try {
    const file = await T.download.text(payload.text, payload.filename);
    saveBlob(file.blob, file.filename || payload.filename);
    setMsg("Saved " + (file.filename || payload.filename) + ".", "ok");
  } catch (err){
    setMsg(err.message || "Could not prepare the download.", "bad");
  }
  if (btn) btn.disabled = false;
}

$("download-btn").addEventListener("click", downloadOutput);
checkApi();

document.querySelectorAll(".continue-link[data-copy]").forEach(a => {
  a.addEventListener("click", async () => {
    const text = els.input.value;
    if (!text) return;
    try { await navigator.clipboard.writeText(text); } catch (e) { /* clipboard not available — link still opens */ }
  });
});
