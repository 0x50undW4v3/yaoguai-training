"""Checks the hand-written crypto tools against known correct answers.
The standard library (hashlib, base64, urllib) is used ONLY here, as the
"answer key". Run:  python -m unittest platforms/crypto/tests/test_crypto_tools.py
"""
import base64, hashlib, os, sys, unittest, urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import encoding, md5_core, sha1_core, sha256_core, stream_core, aes_core, des_core, rsa_core
import sdes_core, dh_core, dss_core, pipeline_core

SAMPLES = [b"", b"a", b"ab", b"abc", b"Hello, World!", "yaoguai 妖怪 & co/?=".encode("utf-8"), bytes(range(256))]


class EncodingTests(unittest.TestCase):
    def test_hex(self):
        for s in SAMPLES:
            self.assertEqual(encoding.hex_encode_bytes(s), s.hex().encode())
            self.assertEqual(encoding.hex_decode_bytes(s.hex().encode()), s)

    def test_base64(self):
        for s in SAMPLES:
            self.assertEqual(encoding.base64_encode_bytes(s), base64.b64encode(s))
            self.assertEqual(encoding.base64_decode_bytes(base64.b64encode(s)), s)

    def test_url(self):
        for s in SAMPLES:
            self.assertEqual(encoding.url_encode_bytes(s), urllib.parse.quote_from_bytes(s).encode())
            self.assertEqual(encoding.url_decode_bytes(encoding.url_encode_bytes(s)), s)

    def test_ascii(self):
        self.assertEqual(encoding.ascii_encode("Hi"), [72, 105])
        self.assertEqual(encoding.ascii_decode("72, 105"), "Hi")


class HashTests(unittest.TestCase):
    def test_md5_sha1_sha256(self):
        for s in SAMPLES + [b"x" * 55, b"x" * 56, b"x" * 64, b"x" * 1000]:
            self.assertEqual(md5_core.md5_hexdigest(s), hashlib.md5(s).hexdigest())
            self.assertEqual(sha1_core.sha1_hexdigest(s), hashlib.sha1(s).hexdigest())
            self.assertEqual(sha256_core.sha256_hexdigest(s), hashlib.sha256(s).hexdigest())


class CipherTests(unittest.TestCase):
    def test_xor_roundtrip(self):
        self.assertEqual(stream_core.xor_crypt_bytes(stream_core.xor_crypt_bytes(b"secret", b"key"), b"key"), b"secret")

    def test_rc4_known_vector(self):
        # classic RC4 test: key "Key", plaintext "Plaintext"
        self.assertEqual(stream_core.rc4_crypt_bytes(b"Plaintext", b"Key").hex().upper(), "BBF316E8D940AF0AD3")

    def test_aes_fips197_block(self):
        # FIPS-197 appendix C.1 (AES-128): key 000102..0f, plaintext 00112233..ff
        key = bytes(range(16))
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        cipher = aes_core.aes_encrypt_bytes(plain, key)
        self.assertEqual(cipher[:16].hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(aes_core.aes_decrypt_bytes(cipher, key), plain)

    def test_des_known_vector(self):
        # classic DES vector: key 133457799BBCDFF1, plaintext 0123456789ABCDEF
        key = bytes.fromhex("133457799BBCDFF1")
        plain = bytes.fromhex("0123456789ABCDEF")
        cipher = des_core.des_encrypt_bytes(plain, key)
        self.assertEqual(cipher[:8].hex().upper(), "85E813540F0AB405")
        self.assertEqual(des_core.des_decrypt_bytes(cipher, key), plain)

    def test_rsa_textbook(self):
        # p=61, q=53 -> n=3233, e=17, d=2753; message 65 -> 2790
        self.assertEqual(rsa_core.rsa_encrypt_int(65, 17, 3233), 2790)
        self.assertEqual(rsa_core.rsa_decrypt_int(2790, 2753, 3233), 65)

    def test_rsa_generated_keys(self):
        k = rsa_core.generate_keypair(128)
        m = rsa_core.text_to_int("hi")
        self.assertEqual(rsa_core.rsa_decrypt_int(rsa_core.rsa_encrypt_int(m, k["e"], k["n"]), k["d"], k["n"]), m)


class SdesTests(unittest.TestCase):
    def test_published_vectors(self):
        # S-DES examples from the course material (Sandilands / Stallings)
        vectors = [
            ("1010000010", "01110010", "01110111"),
            ("0111010001", "11010101", "01110011"),
            ("1111111111", "01001100", "00100010"),
            ("0000000000", "00000000", "11110000"),
            ("1111111111", "11111111", "00001111"),
            ("0111111101", "10100010", "00111000"),
        ]
        for key, plain, cipher in vectors:
            self.assertEqual(sdes_core.encrypt_block(plain, key), cipher)
            self.assertEqual(sdes_core.decrypt_block(cipher, key), plain)

    def test_key_schedule(self):
        schedule = sdes_core.key_schedule("1010000010")
        self.assertEqual(schedule["p10"], "1000001100")
        self.assertEqual(schedule["k1"], "10100100")
        self.assertEqual(schedule["k2"], "01000011")

    def test_text_roundtrip(self):
        cipher = sdes_core.encrypt_block("00000000", "0000000000")
        self.assertEqual(cipher, "11110000")
        # every 8-bit block round-trips
        for value in range(256):
            block = f"{value:08b}"
            self.assertEqual(sdes_core.decrypt_block(sdes_core.encrypt_block(block, "1010101010"), "1010101010"), block)


class DesKeyScheduleTests(unittest.TestCase):
    def test_published_schedule(self):
        # classic DES worked example: key 133457799BBCDFF1
        schedule = des_core.key_schedule(des_core._bytes_to_bits(bytes.fromhex("133457799BBCDFF1")))
        self.assertEqual(schedule["c0"], "1111000011001100101010101111")
        self.assertEqual(schedule["d0"], "0101010101100110011110001111")
        self.assertEqual(schedule["subkeys"][0], "000110110000001011101111111111000111000001110010")

    def test_matches_encryption_subkeys(self):
        key_bits = des_core._bytes_to_bits(b"12345678")
        schedule = des_core.key_schedule(key_bits)
        self.assertEqual(len(schedule["subkeys"]), 16)
        self.assertEqual(schedule["subkeys"], des_core.generate_subkeys(key_bits))
        self.assertEqual([entry["shift"] for entry in schedule["rounds"]],
                         [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1])


class DiffieHellmanTests(unittest.TestCase):
    def test_both_sides_agree(self):
        result = dh_core.exchange(16)
        self.assertTrue(result["secrets_match"])
        self.assertEqual(result["alice_secret"], result["bob_secret"])
        self.assertEqual(dh_core.public_key(result["g"], result["alice_private"], result["p"]), result["alice_public"])

    def test_parameters_are_prime_with_a_generator(self):
        params = dh_core.generate_parameters(16)
        self.assertTrue(dh_core.is_prime(params["p"]))
        self.assertEqual(pow(params["g"], params["p"] - 1, params["p"]), 1)
        self.assertNotEqual(params["g"], 1)


class DssTests(unittest.TestCase):
    def test_sign_and_verify(self):
        params = dss_core.generate_parameters()
        keys = dss_core.generate_keypair(params["p"], params["q"], params["g"])
        signature = dss_core.sign("Hello Lab", params["p"], params["q"], params["g"], keys["x"])
        self.assertTrue(0 < signature["r"] < params["q"])
        self.assertTrue(0 < signature["s"] < params["q"])
        verdict = dss_core.verify("Hello Lab", params["p"], params["q"], params["g"],
                                  keys["y"], signature["r"], signature["s"])
        self.assertTrue(verdict["valid"])

    def test_tampered_message_fails(self):
        params = dss_core.generate_parameters()
        keys = dss_core.generate_keypair(params["p"], params["q"], params["g"])
        signature = dss_core.sign("Hello Lab", params["p"], params["q"], params["g"], keys["x"])
        verdict = dss_core.verify("Hello Lab!", params["p"], params["q"], params["g"],
                                  keys["y"], signature["r"], signature["s"])
        self.assertFalse(verdict["valid"])


class RsaKeygenTests(unittest.TestCase):
    def test_generated_values_are_consistent(self):
        keys = rsa_core.generate_keypair(128)
        self.assertEqual(keys["p"] * keys["q"], keys["n"])
        self.assertEqual(keys["phi"], (keys["p"] - 1) * (keys["q"] - 1))
        self.assertEqual((keys["e"] * keys["d"]) % keys["phi"], 1)


class PipelineTests(unittest.TestCase):
    def test_des_then_sha1_example(self):
        result = pipeline_core.run_pipeline(
            [{"algorithm": "des_encrypt", "params": {"key": "K1K1K1K1"}},
             {"algorithm": "sha1"}],
            "Hello Lab")
        ciphertext = result["outputs"]["ciphertext"]
        digest = result["outputs"]["digest"]
        self.assertEqual(digest, hashlib.sha1(ciphertext.encode("utf-8")).hexdigest())
        self.assertEqual(result["output"], digest)
        self.assertEqual(len(result["stages"]), 2)
        self.assertEqual(result["stages"][0]["input"], "Hello Lab")
        self.assertEqual(result["stages"][1]["input"], ciphertext)

    def test_metadata_flows_between_steps(self):
        # the key given to the first step is visible to the second one
        result = pipeline_core.run_pipeline(
            [{"algorithm": "des_encrypt", "params": {"key": "K1K1K1K1"}},
             {"algorithm": "des_decrypt", "params": {"key": "K1K1K1K1"}}],
            "Hello Lab")
        self.assertEqual(result["output"], "Hello Lab")

    def test_bad_steps_are_rejected(self):
        with self.assertRaises(ValueError):
            pipeline_core.run_pipeline([], "x")
        with self.assertRaises(ValueError):
            pipeline_core.run_pipeline([{"algorithm": "nope"}], "x")
        with self.assertRaises(ValueError):
            pipeline_core.run_pipeline([{"algorithm": "des_encrypt"}], "x")


if __name__ == "__main__":
    unittest.main()
