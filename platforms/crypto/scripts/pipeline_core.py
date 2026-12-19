"""
Pipeline mode: chain several algorithms in one run.

Every algorithm in the pipeline is a PipelineStep subclass with the same
interface. A step is handed the standard payload - the data produced by the
previous step, plus a metadata dict that carries the key and other context -
and it returns the next data plus metadata updates. Because the shape never
changes, the output of one step goes straight into the next with no glue code,
and the engine can log every intermediate stage.

Example from the project brief:
    "Hello Lab" -> DES encrypt with K1 -> SHA-1 over the ciphertext
    result: {"ciphertext": ..., "digest": ...}
"""
import time

import decryption
import encoding
import encryption
import hashing


class PipelineStep:
    """Base class for one pipeline stage.

    Subclasses set the class attributes and implement run(). The contract is:
        data in (str)  ->  (data out, metadata updates, named outputs)
    """

    id = ""
    name = ""
    summary = ""
    params = ()        # tuple of {"id", "label", "required", "placeholder", "default"}
    produces = None    # name the step's output is recorded under

    def run(self, data, meta):
        raise NotImplementedError

    def describe(self):
        return {
            "id": self.id,
            "name": self.name,
            "summary": self.summary,
            "params": [dict(p) for p in self.params],
            "produces": self.produces,
        }


def _param(step, meta, name):
    """Read one parameter: the step's own params first, then the run metadata."""
    value = str((meta.get("params") or {}).get(name, "") or "").strip()
    if not value:
        value = str(meta.get(name, "") or "").strip()
    if not value:
        raise ValueError(f"{step.name} needs '{name}'.")
    return value


def _int_param(step, meta, name):
    raw = _param(step, meta, name)
    try:
        return int(raw)
    except ValueError:
        raise ValueError(f"{step.name}: '{name}' must be a whole number.")


class HexEncodeStep(PipelineStep):
    id = "hex_encode"
    name = "Hex encode"
    summary = "Write the data as hexadecimal text."
    produces = "hex"

    def run(self, data, meta):
        return encoding.hex_encode(data), {}, {"hex": encoding.hex_encode(data)}


class HexDecodeStep(PipelineStep):
    id = "hex_decode"
    name = "Hex decode"
    summary = "Read hexadecimal text back into plain text."

    def run(self, data, meta):
        return encoding.hex_decode(data), {}, {}


class Base64EncodeStep(PipelineStep):
    id = "base64_encode"
    name = "Base64 encode"
    summary = "Write the data as Base64 text."
    produces = "base64"

    def run(self, data, meta):
        return encoding.base64_encode(data), {}, {"base64": encoding.base64_encode(data)}


class Base64DecodeStep(PipelineStep):
    id = "base64_decode"
    name = "Base64 decode"
    summary = "Read Base64 text back into plain text."

    def run(self, data, meta):
        return encoding.base64_decode(data), {}, {}


class DesEncryptStep(PipelineStep):
    id = "des_encrypt"
    name = "DES encrypt"
    summary = "Encrypt with DES (key padded or cut to 8 bytes). Output is Base64."
    params = ({"id": "key", "label": "DES key", "required": True, "placeholder": "8-byte key"},)
    produces = "ciphertext"

    def run(self, data, meta):
        key = _param(self, meta, "key")
        ciphertext = encryption.des_encrypt(data, key)
        return ciphertext, {"key": key}, {"ciphertext": ciphertext}


class DesDecryptStep(PipelineStep):
    id = "des_decrypt"
    name = "DES decrypt"
    summary = "Decrypt Base64, hex or decimal DES ciphertext."
    params = ({"id": "key", "label": "DES key", "required": True, "placeholder": "8-byte key"},)

    def run(self, data, meta):
        key = _param(self, meta, "key")
        return decryption.des_decrypt(data, key), {"key": key}, {}


class SdesEncryptStep(PipelineStep):
    id = "sdes_encrypt"
    name = "S-DES encrypt"
    summary = "Encrypt one 8-bit block (binary in, binary out) with a 10-bit key."
    params = ({"id": "key", "label": "10-bit key", "required": True, "placeholder": "1010000010"},)
    produces = "ciphertext"

    def run(self, data, meta):
        key = _param(self, meta, "key")
        ciphertext = encryption.sdes_encrypt(data, key)
        return ciphertext, {"key": key}, {"ciphertext": ciphertext}


class SdesDecryptStep(PipelineStep):
    id = "sdes_decrypt"
    name = "S-DES decrypt"
    summary = "Decrypt one 8-bit block with a 10-bit key."
    params = ({"id": "key", "label": "10-bit key", "required": True, "placeholder": "1010000010"},)

    def run(self, data, meta):
        key = _param(self, meta, "key")
        return decryption.sdes_decrypt(data, key), {"key": key}, {}


class AesEncryptStep(PipelineStep):
    id = "aes_encrypt"
    name = "AES-128 encrypt"
    summary = "Encrypt with AES-128 (key padded or cut to 16 bytes). Output is Base64."
    params = ({"id": "key", "label": "AES key", "required": True, "placeholder": "16-byte key"},)
    produces = "ciphertext"

    def run(self, data, meta):
        key = _param(self, meta, "key")
        ciphertext = encryption.aes_encrypt(data, key)
        return ciphertext, {"key": key}, {"ciphertext": ciphertext}


class AesDecryptStep(PipelineStep):
    id = "aes_decrypt"
    name = "AES-128 decrypt"
    summary = "Decrypt Base64, hex or decimal AES ciphertext."
    params = ({"id": "key", "label": "AES key", "required": True, "placeholder": "16-byte key"},)

    def run(self, data, meta):
        key = _param(self, meta, "key")
        return decryption.aes_decrypt(data, key), {"key": key}, {}


class Rc4Step(PipelineStep):
    id = "rc4"
    name = "RC4"
    summary = "RC4 is symmetric: the same step encrypts and decrypts."
    params = ({"id": "key", "label": "RC4 key", "required": True, "placeholder": "any key"},)
    produces = "ciphertext"

    def run(self, data, meta):
        key = _param(self, meta, "key")
        out = encryption.rc4_encrypt(data, key)
        return out, {"key": key}, {"ciphertext": out}


class XorStep(PipelineStep):
    id = "xor"
    name = "XOR"
    summary = "Repeating-key XOR. Symmetric: the same step encrypts and decrypts."
    params = ({"id": "key", "label": "XOR key", "required": True, "placeholder": "any key"},)
    produces = "ciphertext"

    def run(self, data, meta):
        key = _param(self, meta, "key")
        out = encryption.xor_encrypt(data, key)
        return out, {"key": key}, {"ciphertext": out}


class Md5Step(PipelineStep):
    id = "md5"
    name = "MD5 hash"
    summary = "Hash the data. A digest is one-way: nothing after it can undo it."
    produces = "digest"

    def run(self, data, meta):
        digest = hashing.md5_hash(data)
        return digest, {}, {"digest": digest}


class Sha1Step(PipelineStep):
    id = "sha1"
    name = "SHA-1 hash"
    summary = "Hash the data with SHA-1."
    produces = "digest"

    def run(self, data, meta):
        digest = hashing.sha1_hash(data)
        return digest, {}, {"digest": digest}


class Sha256Step(PipelineStep):
    id = "sha256"
    name = "SHA-256 hash"
    summary = "Hash the data with SHA-256."
    produces = "digest"

    def run(self, data, meta):
        digest = hashing.sha256_hash(data)
        return digest, {}, {"digest": digest}


class RsaEncryptStep(PipelineStep):
    id = "rsa_encrypt"
    name = "RSA encrypt"
    summary = "Encrypt a short message with the public exponent e and modulus n."
    params = ({"id": "e", "label": "e (public exponent)", "required": True, "placeholder": "65537"},
              {"id": "n", "label": "n (modulus)", "required": True, "placeholder": "from key generation"})
    produces = "ciphertext"

    def run(self, data, meta):
        e = _int_param(self, meta, "e")
        n = _int_param(self, meta, "n")
        ciphertext = encryption.rsa_encrypt(data, e, n)
        return ciphertext, {"n": str(n), "e": str(e)}, {"ciphertext": ciphertext}


class RsaDecryptStep(PipelineStep):
    id = "rsa_decrypt"
    name = "RSA decrypt"
    summary = "Decrypt an RSA ciphertext with the private exponent d and modulus n."
    params = ({"id": "d", "label": "d (private exponent)", "required": True, "placeholder": "from key generation"},
              {"id": "n", "label": "n (modulus)", "required": True, "placeholder": "from key generation"})

    def run(self, data, meta):
        d = _int_param(self, meta, "d")
        n = _int_param(self, meta, "n")
        return decryption.rsa_decrypt(data, d, n), {"n": str(n)}, {}


STEPS = (
    HexEncodeStep, HexDecodeStep, Base64EncodeStep, Base64DecodeStep,
    DesEncryptStep, DesDecryptStep, SdesEncryptStep, SdesDecryptStep,
    AesEncryptStep, AesDecryptStep, Rc4Step, XorStep,
    Md5Step, Sha1Step, Sha256Step,
    RsaEncryptStep, RsaDecryptStep,
)

REGISTRY = {step.id: step for step in STEPS}
MAX_STAGES = 12


def describe_steps():
    """Every algorithm the pipeline can run, for the builder UI."""
    return [step().describe() for step in STEPS]


def _check_step(index, entry):
    if not isinstance(entry, dict):
        raise ValueError(f"Step {index} must be an object with an 'algorithm' field.")
    algorithm = str(entry.get("algorithm", "") or "").strip()
    if algorithm not in REGISTRY:
        raise ValueError(f"Step {index}: unknown algorithm '{algorithm}'.")
    params = entry.get("params") or {}
    if not isinstance(params, dict):
        raise ValueError(f"Step {index}: 'params' must be an object.")
    step = REGISTRY[algorithm]()
    for spec in step.params:
        if spec.get("required") and not str(params.get(spec["id"], "") or "").strip():
            raise ValueError(f"Step {index} ({step.name}): '{spec['id']}' is required.")
    return algorithm, step, params


def run_pipeline(entries, data: str, meta=None) -> dict:
    """Run the steps in order and return the final output plus the stage log."""
    if not isinstance(entries, list) or not entries:
        raise ValueError("Add at least one step to the pipeline.")
    if len(entries) > MAX_STAGES:
        raise ValueError(f"A pipeline can have at most {MAX_STAGES} steps.")
    data = "" if data is None else str(data)
    if data == "":
        raise ValueError("Enter some input first.")

    context = dict(meta or {})
    context.setdefault("input", data)
    outputs = {}
    stages = []

    for index, entry in enumerate(entries, start=1):
        algorithm, step, params = _check_step(index, entry)
        context["params"] = params
        started = time.perf_counter()
        next_data, meta_updates, named = step.run(data, context)
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        context.update(meta_updates)
        outputs.update(named)
        stages.append({
            "stage": index,
            "algorithm": algorithm,
            "name": step.name,
            "summary": step.summary,
            "params": params,
            "input": data,
            "output": next_data,
            "outputs": named,
            "metadata": {key: value for key, value in meta_updates.items()},
            "ms": elapsed_ms,
        })
        data = next_data

    return {
        "input": str(context.get("input", "")),
        "output": data,
        "outputs": outputs,
        "metadata": {key: value for key, value in context.items() if key not in ("params", "input")},
        "stages": stages,
    }
