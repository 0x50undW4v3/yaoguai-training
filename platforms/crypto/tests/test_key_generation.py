"""Every tool that takes a key can be handed one: the keys are made on the
server, in the exact shape each cipher needs.

These tests check the shape the page relies on (DES odd parity, AES 16 bytes,
S-DES 10 bits, XOR hex, 3DES three independent keys), that each generated key
actually works with the cipher it is made for, and that the route the Generate
key button calls answers with those keys.

Run:  python -m unittest discover -s platforms/crypto/tests
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import keygen_core, encryption, decryption

TEXT = "Yaoguai 妖怪 key test"


def bits(byte):
    return bin(byte).count("1")


class KeyShapeTests(unittest.TestCase):
    """The shape each tool needs, checked on every key a run makes."""

    def test_des_key_is_eight_text_bytes_with_odd_parity(self):
        for _ in range(100):
            key = keygen_core.des_key()
            raw = key.encode("utf-8")
            self.assertEqual(len(raw), 8, "a DES key is 8 bytes")
            for byte in raw:
                self.assertEqual(bits(byte) % 2, 1,
                                 "every DES key byte has odd parity: %r" % key)
            self.assertTrue(all(0x21 <= ord(ch) <= 0x7E for ch in key),
                            "the key stays printable text so the field can hold it")

    def test_aes_key_is_sixteen_bytes(self):
        for _ in range(100):
            key = keygen_core.aes_key()
            self.assertEqual(len(key.encode("utf-8")), 16)

    def test_rc4_key_is_not_empty_and_is_text(self):
        for _ in range(50):
            key = keygen_core.rc4_key()
            self.assertGreaterEqual(len(key.encode("utf-8")), 8)

    def test_xor_key_is_hex(self):
        for _ in range(50):
            key = keygen_core.xor_key()
            self.assertEqual(len(key) % 2, 0)
            self.assertGreaterEqual(len(key), 8)
            int(key, 16)   # raises when it is not hex

    def test_sdes_key_is_ten_bits(self):
        for _ in range(100):
            key = keygen_core.sdes_key()
            self.assertEqual(len(key), 10)
            self.assertTrue(set(key) <= {"0", "1"})

    def test_three_des_keys_are_three_independent_keys(self):
        made = keygen_core.generate("3des")
        self.assertEqual(made["count"], 3)
        self.assertEqual(len(made["keys"]), 3)
        for key in made["keys"]:
            self.assertEqual(len(key.encode("utf-8")), 8)
            self.assertTrue(keygen_core.odd_parity(key))
        self.assertEqual(len(set(made["keys"])), 3, "the three keys are independent")

    def test_two_calls_give_different_keys(self):
        self.assertNotEqual(keygen_core.des_key(), keygen_core.des_key())
        self.assertNotEqual(keygen_core.aes_key(), keygen_core.aes_key())
        self.assertNotEqual(keygen_core.sdes_key(), keygen_core.sdes_key())


class GeneratedKeyWorksTests(unittest.TestCase):
    """A generated key has to do the job, not just look right."""

    def test_des_round_trip(self):
        for _ in range(10):
            key = keygen_core.des_key()
            cipher = encryption.des_encrypt(TEXT, key)
            self.assertEqual(decryption.des_decrypt(cipher, key), TEXT)

    def test_3des_round_trip(self):
        for _ in range(10):
            keys = keygen_core.generate("3des")["keys"]
            cipher = encryption.triple_des_encrypt(TEXT, keys[0], keys[1], keys[2])
            self.assertEqual(decryption.triple_des_decrypt(cipher, keys[0], keys[1], keys[2]), TEXT)

    def test_aes_round_trip(self):
        for _ in range(10):
            key = keygen_core.aes_key()
            cipher = encryption.aes_encrypt(TEXT, key)
            self.assertEqual(decryption.aes_decrypt(cipher, key), TEXT)

    def test_rc4_round_trip(self):
        for _ in range(10):
            key = keygen_core.rc4_key()
            cipher = encryption.rc4_encrypt(TEXT, key)
            self.assertEqual(decryption.rc4_decrypt(cipher, key), TEXT)

    def test_xor_round_trip(self):
        for _ in range(10):
            key = keygen_core.xor_key()
            cipher = encryption.xor_encrypt(TEXT, key)
            self.assertEqual(decryption.xor_decrypt(cipher, key), TEXT)

    def test_sdes_round_trip(self):
        for _ in range(10):
            key = keygen_core.sdes_key()
            cipher = encryption.sdes_encrypt("01110010", key)
            self.assertEqual(decryption.sdes_decrypt(cipher, key), "01110010")

    def test_generated_keys_are_not_padded_or_cut(self):
        """The page sends the key back as text: it must arrive at the cipher whole."""
        for _ in range(20):
            des = keygen_core.des_key()
            self.assertEqual(encryption._normalize_key(des, 8), des.encode("utf-8"))
            aes = keygen_core.aes_key()
            self.assertEqual(encryption._normalize_key(aes, 16), aes.encode("utf-8"))


class KeyGenerationRouteTests(unittest.TestCase):
    def setUp(self):
        import app as app_module
        self.client = app_module.app.test_client()

    def post(self, algorithm):
        return self.client.post("/api/keys/generate", json={"algorithm": algorithm})

    def test_des_key_from_the_route(self):
        res = self.post("des")
        self.assertEqual(res.status_code, 200)
        body = res.get_json()
        self.assertTrue(body["success"])
        made = body["result"]
        self.assertEqual(made["algorithm"], "des")
        self.assertEqual(len(made["key"].encode("utf-8")), 8)
        self.assertTrue(keygen_core.odd_parity(made["key"]))
        self.assertEqual(made["note"], "DES key: 8 bytes, odd parity on every byte.")

    def test_3des_route_returns_three_keys(self):
        made = self.post("3des").get_json()["result"]
        self.assertEqual(len(made["keys"]), 3)
        self.assertEqual(len(set(made["keys"])), 3)

    def test_every_tool_that_takes_a_key_has_an_answer(self):
        for algorithm, length in (("des", 8), ("aes", 16), ("rc4", 16), ("xor", 16), ("sdes", 10)):
            made = self.post(algorithm).get_json()["result"]
            self.assertEqual(len(made["key"]), length, algorithm)

    def test_aliases_the_page_may_use(self):
        for alias, expected in (("AES-128", "aes"), ("S-DES", "sdes"), ("Triple DES", "3des"),
                                ("des3", "3des"), (" DES ", "des")):
            made = self.post(alias).get_json()["result"]
            self.assertEqual(made["algorithm"], expected)

    def test_unknown_algorithm_is_a_readable_error(self):
        res = self.post("rot13")
        self.assertEqual(res.status_code, 400)
        body = res.get_json()
        self.assertFalse(body["success"])
        self.assertIn("Unknown key type", body["error"])

    def test_missing_algorithm_is_a_readable_error(self):
        res = self.client.post("/api/keys/generate", json={})
        self.assertEqual(res.status_code, 400)
        self.assertFalse(res.get_json()["success"])


if __name__ == "__main__":
    unittest.main()
