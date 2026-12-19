"""Checks the hand-written crypto tools against known correct answers.
The standard library (hashlib, base64, urllib) is used ONLY here, as the
"answer key". Run:  python -m unittest platforms/crypto/tests/test_crypto_tools.py
"""
import base64, hashlib, os, sys, unittest, urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import encoding, md5_core, sha1_core, sha256_core, stream_core, aes_core, des_core, rsa_core
import sdes_core, dh_core, dss_core, pipeline_core, encryption, decryption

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


class DesToolRouteTests(unittest.TestCase):
    """The DES tool prints the key schedule of the key it just used, so the route
    that shows it has to normalize the key exactly the way encryption does."""

    def setUp(self):
        import app as app_module
        self.client = app_module.app.test_client()

    def test_the_shown_schedule_is_the_one_encryption_uses(self):
        for typed in ("abc", "12345678", "a key much longer than eight bytes"):
            body = self.client.post("/api/encryption/des/key-schedule", json={"key": typed}).get_json()
            self.assertTrue(body["success"], body)
            key8 = encryption._normalize_key(typed, 8)
            self.assertEqual(body["result"]["key_hex"], key8.hex())
            self.assertEqual(len(body["result"]["subkeys"]), 16)
            self.assertEqual(body["result"]["subkeys"],
                             des_core.generate_subkeys(des_core._bytes_to_bits(key8)))

    def test_des_still_encrypts_and_decrypts(self):
        enc = self.client.post("/api/encryption/des", json={"data": "Hello Lab", "key": "12345678"}).get_json()
        self.assertTrue(enc["success"], enc)
        dec = self.client.post("/api/decryption/des", json={"data": enc["result"], "key": "12345678"}).get_json()
        self.assertTrue(dec["success"], dec)
        self.assertEqual(dec["result"], "Hello Lab")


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


class RsaNumberModeTests(unittest.TestCase):
    """Number mode: the input IS the integer m, the way the slides teach RSA."""

    def test_slide_example(self):
        # p=53, q=59 -> n=3127, phi=3016, e=3, d=2011; m=3 -> c=27 -> 3
        self.assertEqual(rsa_core.rsa_encrypt_number("3", 3, 3127), 27)
        self.assertEqual(rsa_core.rsa_decrypt_number("27", 2011, 3127), 3)

    def test_text_mode_is_unchanged(self):
        # "65" as text is 0x3635, not the number 65; text mode keeps that reading.
        self.assertEqual(rsa_core.text_to_int("65"), 0x3635)
        keys = rsa_core.generate_keypair(128)
        cipher = encryption.rsa_encrypt("hi", keys["e"], keys["n"])
        self.assertEqual(decryption.rsa_decrypt(cipher, keys["d"], keys["n"]), "hi")

    def test_generated_key_round_trip(self):
        keys = rsa_core.generate_keypair(128)
        cipher = rsa_core.rsa_encrypt_number("12345", keys["e"], keys["n"])
        self.assertEqual(rsa_core.rsa_decrypt_number(str(cipher), keys["d"], keys["n"]), 12345)

    def test_number_mode_result_is_a_number_not_characters(self):
        # 27^2011 mod 3127 = 3; text mode would turn 3 into a control character.
        self.assertEqual(decryption.rsa_decrypt_number("27", 2011, 3127), "3")
        self.assertNotEqual(decryption.rsa_decrypt("27", 2011, 3127), "3")

    def test_non_integers_are_rejected(self):
        for bad in ("abc", "6 5", "", "1_0", "27.0", "٣"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                rsa_core.rsa_encrypt_number(bad, 3, 3127)

    def test_message_must_be_smaller_than_n(self):
        with self.assertRaises(ValueError) as caught:
            rsa_core.rsa_encrypt_number("4000", 17, 3233)
        self.assertIn("smaller than the modulus", str(caught.exception))
        self.assertIn("4000", str(caught.exception))
        with self.assertRaises(ValueError):
            rsa_core.rsa_decrypt_number("3233", 2753, 3233)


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


class PipelineStepTests(unittest.TestCase):
    """One step at a time: what the builder's per-step Run buttons call."""

    def test_one_step_returns_one_stage(self):
        result = pipeline_core.run_step(
            {"algorithm": "des_encrypt", "params": {"key": "K1K1K1K1"}}, "Hello Lab",
            index=1, stage=1)
        stage = result["stage"]
        self.assertEqual(stage["stage"], 1)
        self.assertEqual(stage["algorithm"], "des_encrypt")
        self.assertEqual(stage["kind"], "encrypt")
        self.assertEqual(stage["input"], "Hello Lab")
        self.assertEqual(stage["output"], result["output"])
        self.assertEqual(stage["outputs"]["ciphertext"], result["output"])
        self.assertIn("ms", stage)

    def test_stages_chain_without_re_running_the_prefix(self):
        first = pipeline_core.run_step({"algorithm": "des_encrypt", "params": {"key": "K1K1K1K1"}},
                                        "Hello Lab", index=1, stage=1)
        second = pipeline_core.run_step({"algorithm": "sha1"}, first["output"], index=2, stage=2)
        third = pipeline_core.run_step({"algorithm": "des_decrypt", "params": {"key": "K1K1K1K1"}},
                                       first["output"], index=3, stage=3)
        self.assertEqual(second["stage"]["input"], first["output"])
        self.assertEqual(second["stage"]["output"], hashlib.sha1(first["output"].encode("utf-8")).hexdigest())
        self.assertEqual(third["output"], "Hello Lab")
        self.assertEqual(third["stage"]["stage"], 3)

    def test_the_page_decides_the_stage_number(self):
        result = pipeline_core.run_step({"algorithm": "sha1"}, "x", index=4, stage=9)
        self.assertEqual(result["stage"]["stage"], 9)

    def test_a_step_needs_data(self):
        with self.assertRaises(ValueError):
            pipeline_core.run_step({"algorithm": "sha1"}, "")

    def test_errors_name_the_step_position(self):
        with self.assertRaises(ValueError) as caught:
            pipeline_core.run_step({"algorithm": "des_decrypt", "params": {}}, "abc", index=3)
        self.assertIn("Step 3", str(caught.exception))
        self.assertIn("key", str(caught.exception))
        with self.assertRaises(ValueError):
            pipeline_core.run_step({"algorithm": "nope"}, "abc")
        with self.assertRaises(ValueError):
            pipeline_core.run_step(None, "abc")

    def test_rsa_number_steps(self):
        steps = {step["id"]: step for step in pipeline_core.describe_steps()}
        self.assertIn("rsa_encrypt_number", steps)
        self.assertIn("rsa_decrypt_number", steps)
        enc = pipeline_core.run_step(
            {"algorithm": "rsa_encrypt_number", "params": {"e": "3", "n": "3127"}}, "3", index=1)
        self.assertEqual(enc["output"], "27")
        dec = pipeline_core.run_step(
            {"algorithm": "rsa_decrypt_number", "params": {"d": "2011", "n": "3127"}}, enc["output"], index=2)
        self.assertEqual(dec["output"], "3")

    def test_three_des_round_trip(self):
        keys = {"key1": "K1K1K1K1", "key2": "K2K2K2K2"}
        enc = pipeline_core.run_step({"algorithm": "3des_encrypt", "params": dict(keys)}, "Hello Lab")
        dec = pipeline_core.run_step({"algorithm": "3des_decrypt", "params": dict(keys)}, enc["output"])
        self.assertEqual(dec["output"], "Hello Lab")

    def test_every_decrypt_and_decode_step_is_offered(self):
        steps = {step["id"]: step for step in pipeline_core.describe_steps()}
        for step_id in ("des_decrypt", "3des_decrypt", "sdes_decrypt", "aes_decrypt", "rsa_decrypt",
                        "hex_decode", "base64_decode"):
            self.assertIn(step_id, steps)
            self.assertIn(steps[step_id]["kind"], ("decrypt", "decode"))
        self.assertEqual(steps["rc4"]["kind"], "symmetric")
        self.assertEqual(steps["xor"]["kind"], "symmetric")
        self.assertEqual(steps["sha1"]["kind"], "hash")


class PipelineStepRouteTests(unittest.TestCase):
    """POST /api/pipeline/step, the endpoint the per-step Run buttons use."""

    def setUp(self):
        import app as app_module
        self.client = app_module.app.test_client()

    def test_single_step(self):
        res = self.client.post("/api/pipeline/step", json={
            "step": {"algorithm": "des_encrypt", "params": {"key": "K1K1K1K1"}},
            "data": "Hello Lab", "index": 1, "stage": 1})
        body = res.get_json()
        self.assertTrue(body["success"])
        self.assertEqual(body["result"]["stage"]["stage"], 1)
        self.assertEqual(body["result"]["output"], body["result"]["stage"]["output"])

    def test_flat_body_is_accepted(self):
        res = self.client.post("/api/pipeline/step", json={"algorithm": "sha1", "data": "Hello Lab"})
        body = res.get_json()
        self.assertTrue(body["success"])
        self.assertEqual(body["result"]["output"], hashlib.sha1(b"Hello Lab").hexdigest())

    def test_errors_come_back_as_json(self):
        res = self.client.post("/api/pipeline/step", json={"step": {"algorithm": "des_decrypt"}, "data": "abc"})
        body = res.get_json()
        self.assertFalse(body["success"])
        self.assertIn("key", body["error"])

    def test_the_run_route_still_works(self):
        res = self.client.post("/api/pipeline/run", json={"input": "Hello Lab", "steps": [
            {"algorithm": "des_encrypt", "params": {"key": "K1K1K1K1"}}, {"algorithm": "sha1"}]})
        body = res.get_json()
        self.assertTrue(body["success"])
        self.assertEqual(len(body["result"]["stages"]), 2)


class DownloadRouteTests(unittest.TestCase):
    """POST /api/download, the endpoint behind every tool's Download button."""

    def setUp(self):
        import app as app_module
        self.client = app_module.app.test_client()

    def test_saves_the_output_as_a_txt_file(self):
        res = self.client.post("/api/download", json={"text": "C0D0 16 round keys\nK1 = 00011011",
                                                      "filename": "des-round-keys.txt"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.mimetype, "text/plain")
        self.assertIn("attachment", res.headers["Content-Disposition"])
        self.assertIn("des-round-keys.txt", res.headers["Content-Disposition"])
        self.assertEqual(res.data.decode("utf-8"), "C0D0 16 round keys\nK1 = 00011011")

    def test_txt_is_added_when_the_name_has_no_extension(self):
        res = self.client.post("/api/download", json={"text": "digest", "filename": "sha256-digest"})
        self.assertEqual(res.status_code, 200)
        self.assertIn("sha256-digest.txt", res.headers["Content-Disposition"])

    def test_a_name_without_a_useful_filename_still_downloads(self):
        res = self.client.post("/api/download", json={"text": "x"})
        self.assertEqual(res.status_code, 200)
        self.assertIn("yaoguai-output.txt", res.headers["Content-Disposition"])

    def test_a_path_like_name_cannot_escape(self):
        res = self.client.post("/api/download", json={"text": "x", "filename": "../../etc/passwd"})
        self.assertEqual(res.status_code, 200)
        disposition = res.headers["Content-Disposition"]
        self.assertNotIn("/", disposition.split("filename=")[1])
        self.assertTrue(disposition.endswith("etc_passwd.txt"))

    def test_the_text_keeps_its_characters(self):
        text = "مرحبا يا يوجي 妖怪\nK1 = 00011011\t✓\n"
        res = self.client.post("/api/download", json={"text": text, "filename": "dh-shared-secret.txt"})
        self.assertEqual(res.data.decode("utf-8"), text)

    def test_empty_text_is_an_error_not_an_empty_file(self):
        for empty in ("", "   \n\t"):
            res = self.client.post("/api/download", json={"text": empty, "filename": "x.txt"})
            self.assertEqual(res.status_code, 400)
            body = res.get_json()
            self.assertFalse(body["success"])
            self.assertIn("empty", body["error"])

    def test_missing_text_is_an_error(self):
        res = self.client.post("/api/download", json={"filename": "x.txt"})
        self.assertEqual(res.status_code, 400)
        self.assertIn("nothing to download", res.get_json()["error"])

    def test_a_body_that_is_not_json_is_an_error(self):
        res = self.client.post("/api/download", data="just text", content_type="text/plain")
        self.assertEqual(res.status_code, 400)
        self.assertFalse(res.get_json()["success"])

    def test_text_that_is_not_a_string_is_refused(self):
        res = self.client.post("/api/download", json={"text": {"a": 1}})
        self.assertEqual(res.status_code, 400)
        self.assertIn("must be a string", res.get_json()["error"])

    def test_it_is_a_post(self):
        self.assertEqual(self.client.get("/api/download").status_code, 405)

    def test_the_other_routes_still_answer_with_json(self):
        # Adding the download route must not change what any existing route returns.
        hashed = self.client.post("/api/hashing/sha256", json={"data": "Hello Lab"}).get_json()
        self.assertTrue(hashed["success"])
        self.assertEqual(hashed["result"], hashlib.sha256(b"Hello Lab").hexdigest())
        enc = self.client.post("/api/encryption/des", json={"data": "Hello Lab", "key": "12345678"}).get_json()
        self.assertTrue(enc["success"])
        self.assertIsInstance(enc["result"], str)


if __name__ == "__main__":
    unittest.main()
