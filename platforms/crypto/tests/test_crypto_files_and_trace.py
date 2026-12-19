"""Binary files through the DES / hybrid file routes, and the DES / S-DES
round trace.

The file routes used to accept only .txt; they now take any file as raw bytes,
carry the original name inside the encrypted file and report a wrong key or a
damaged file instead of handing back garbage. The trace endpoints show every
intermediate value of the first block, so these tests check the trace against
the ciphertext the ordinary route produces.

Run:  python -m unittest discover -s platforms/crypto/tests
"""
import base64, io, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import des_core, sdes_core, rsa_core, encryption

# A PNG-ish payload: every byte value, including the ones a text round trip
# would eat (nulls, CR/LF, 0x1a, high bytes) and a length that is not a multiple
# of the DES block size.
BINARY = bytes(range(256)) * 3 + bytes([0x89]) + b"PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(range(200, 256))
TINY = b"\x00"
SEVEN = b"%PDF-1."
NINE = b"\x00\xff\x00\xff\x00\xff\x00\xff\x00"


def sha(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


class FileRouteCase(unittest.TestCase):
    def setUp(self):
        import app as app_module
        self.client = app_module.app.test_client()

    def encrypt(self, data, name, key, algo="des"):
        return self.client.post("/api/file/transform",
                                data={"file": (io.BytesIO(data), name), "action": "encrypt",
                                      "algo": algo, "key": key},
                                content_type="multipart/form-data")

    def decrypt(self, data, name, key, original_filename="", algo="des"):
        body = {"file": (io.BytesIO(data), name), "action": "decrypt", "algo": algo, "key": key}
        if original_filename:
            body["original_filename"] = original_filename
        return self.client.post("/api/file/transform", data=body, content_type="multipart/form-data")


class BinaryFileRoundTripTests(FileRouteCase):
    """A .pdf, .png or .docx is encrypted as raw bytes and comes back unchanged."""

    def test_a_binary_file_round_trips_byte_for_byte(self):
        for data, name in ((BINARY, "scan.png"), (TINY, "empty.bin"), (SEVEN, "brief.pdf"),
                           (NINE, "odd.docx")):
            enc = self.encrypt(data, name, "secret8k")
            self.assertEqual(enc.status_code, 200, enc.get_json())
            self.assertIn(f"filename={name}.des.enc", enc.headers["Content-Disposition"])
            dec = self.decrypt(enc.data, f"{name}.des.enc", "secret8k")
            self.assertEqual(dec.status_code, 200, dec.get_json())
            self.assertIn(f"filename={name}", dec.headers["Content-Disposition"])
            self.assertEqual(dec.data, data, name)
            self.assertEqual(sha(dec.data), sha(data))

    def test_the_original_name_is_kept_inside_the_encrypted_file(self):
        enc = self.encrypt(BINARY, "quarterly report.pdf", "secret8k")
        # Whatever the page's field says, the name the file had wins.
        dec = self.decrypt(enc.data, "renamed.des.enc", "secret8k", original_filename="restored_file.txt")
        self.assertEqual(dec.status_code, 200, dec.get_json())
        self.assertIn("filename=quarterly_report.pdf", dec.headers["Content-Disposition"])
        self.assertEqual(dec.data, BINARY)

    def test_the_name_is_not_sitting_in_the_clear_in_the_encrypted_file(self):
        enc = self.encrypt(BINARY, "secret-plan.pdf", "secret8k")
        self.assertNotIn(b"secret-plan", enc.data)
        self.assertNotIn(b"YGDESF1", enc.data)

    def test_a_wrong_key_is_reported_not_guessed(self):
        enc = self.encrypt(BINARY, "scan.png", "secret8k")
        bad = self.decrypt(enc.data, "scan.png.des.enc", "otherkey")
        self.assertEqual(bad.status_code, 400)
        self.assertFalse(bad.get_json()["success"])
        self.assertIn("Wrong key", bad.get_json()["error"])
        self.assertIn("damaged", bad.get_json()["error"])

    def test_a_damaged_file_is_reported(self):
        enc = self.encrypt(BINARY, "scan.png", "secret8k")
        cut = self.decrypt(enc.data[:-3], "scan.png.des.enc", "secret8k")
        self.assertEqual(cut.status_code, 400)
        self.assertIn("not a whole number of 8-byte DES blocks", cut.get_json()["error"])
        flipped = bytearray(enc.data)
        flipped[-1] ^= 0xFF
        broken = self.decrypt(bytes(flipped), "scan.png.des.enc", "secret8k")
        self.assertEqual(broken.status_code, 400)
        self.assertIn("does not check out", broken.get_json()["error"])

    def test_a_file_that_was_never_encrypted_is_refused(self):
        res = self.decrypt(b"just some text", "notes.des.enc", "secret8k")
        self.assertEqual(res.status_code, 400)
        self.assertIn("not a DES-encrypted file", res.get_json()["error"])

    def test_a_file_encrypted_before_this_change_still_decrypts(self):
        # The old format: raw DES blocks, no header and no stored name.
        legacy = des_core.des_encrypt_bytes(BINARY, b"secret8k")
        res = self.decrypt(legacy, "scan.png.des.enc", "secret8k", original_filename="scan.png")
        self.assertEqual(res.status_code, 200, res.get_json())
        self.assertEqual(res.data, BINARY)
        self.assertIn("filename=scan.png", res.headers["Content-Disposition"])

    def test_the_txt_path_still_works(self):
        res = self.encrypt(b"Hello Lab", "notes.txt", "12345678")
        self.assertEqual(res.status_code, 200)
        back = self.decrypt(res.data, "notes.txt.des.enc", "12345678")
        self.assertEqual(back.status_code, 200, back.get_json())
        self.assertEqual(back.data, b"Hello Lab")
        self.assertIn("filename=notes.txt", back.headers["Content-Disposition"])

    def test_an_empty_upload_is_still_refused(self):
        res = self.encrypt(b"", "empty.png", "secret8k")
        self.assertEqual(res.status_code, 400)
        self.assertIn("empty", res.get_json()["error"])

    def test_a_missing_key_is_still_refused(self):
        res = self.encrypt(BINARY, "scan.png", "")
        self.assertEqual(res.status_code, 400)
        self.assertIn("Key is required", res.get_json()["error"])

    def test_the_size_limit_is_unchanged(self):
        import app as app_module
        self.assertEqual(app_module.app.config["MAX_CONTENT_LENGTH"], 3 * 1024 * 1024)
        big = self.client.post("/api/file/transform",
                               data={"file": (io.BytesIO(b"0" * (4 * 1024 * 1024)), "big.bin"),
                                     "action": "hash", "algo": "sha256"},
                               content_type="multipart/form-data")
        self.assertEqual(big.status_code, 413)

    def test_the_standalone_des_file_routes_take_binary_too(self):
        enc = self.client.post("/api/file/encrypt/des",
                               data={"file": (io.BytesIO(BINARY), "photo.png"), "key": "secret8k"},
                               content_type="multipart/form-data")
        self.assertEqual(enc.status_code, 200, enc.get_json())
        self.assertIn("filename=photo.png.des.enc", enc.headers["Content-Disposition"])
        dec = self.client.post("/api/file/decrypt/des",
                               data={"file": (io.BytesIO(enc.data), "photo.png.des.enc"), "key": "secret8k"},
                               content_type="multipart/form-data")
        self.assertEqual(dec.status_code, 200, dec.get_json())
        self.assertEqual(dec.data, BINARY)
        self.assertIn("filename=photo.png", dec.headers["Content-Disposition"])


class HybridBinaryFileTests(FileRouteCase):
    """The hybrid route wraps an 8-byte session key; the file itself is any bytes."""

    def setUp(self):
        super().setUp()
        self.keys = rsa_core.generate_keypair(256)

    def test_a_binary_file_round_trips_through_the_hybrid_scheme(self):
        enc = self.client.post("/api/file/encrypt/hybrid",
                               data={"file": (io.BytesIO(BINARY), "report.docx"),
                                     "e": str(self.keys["e"]), "n": str(self.keys["n"])},
                               content_type="multipart/form-data")
        self.assertEqual(enc.status_code, 200, enc.get_json())
        body = enc.get_json()["result"]
        self.assertEqual(body["original_filename"], "report.docx")
        self.assertTrue(body["encrypted_key"].isdigit())
        dec = self.client.post("/api/file/decrypt/hybrid",
                               json={"encrypted_file_b64": body["encrypted_file_b64"],
                                     "encrypted_key": body["encrypted_key"],
                                     "d": str(self.keys["d"]), "n": str(self.keys["n"]),
                                     "original_filename": "wrong-name.txt"})
        self.assertEqual(dec.status_code, 200, dec.get_json())
        self.assertEqual(dec.data, BINARY)
        self.assertIn("filename=report.docx", dec.headers["Content-Disposition"])

    def test_the_session_key_wrapping_is_unchanged(self):
        enc = self.client.post("/api/file/encrypt/hybrid",
                               data={"file": (io.BytesIO(BINARY), "report.docx"),
                                     "e": str(self.keys["e"]), "n": str(self.keys["n"])},
                               content_type="multipart/form-data").get_json()["result"]
        session_key_int = rsa_core.rsa_decrypt_int(int(enc["encrypted_key"]), self.keys["d"], self.keys["n"])
        session_key = session_key_int.to_bytes(8, "big")
        self.assertEqual(len(session_key), 8)
        plain = encryption.des_decrypt_file_bytes(base64.b64decode(enc["encrypted_file_b64"]),
                                                  session_key.hex())
        self.assertEqual(plain, BINARY)

    def test_a_key_too_small_to_wrap_the_session_key_is_still_refused(self):
        res = self.client.post("/api/file/encrypt/hybrid",
                               data={"file": (io.BytesIO(BINARY), "report.docx"),
                                     "e": "65537", "n": str(2**32)},
                               content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("RSA key too small", res.get_json()["error"])


class DesTraceTests(unittest.TestCase):
    def setUp(self):
        import app as app_module
        self.client = app_module.app.test_client()

    def trace(self, data, key):
        res = self.client.post("/api/encryption/des/trace", json={"data": data, "key": key})
        self.assertEqual(res.status_code, 200, res.get_json())
        body = res.get_json()
        self.assertTrue(body["success"], body)
        return body["result"]

    def cipher_bytes(self, data, key):
        res = self.client.post("/api/encryption/des", json={"data": data, "key": key})
        return base64.b64decode(res.get_json()["result"])

    def test_the_trace_ends_on_the_real_first_ciphertext_block(self):
        for data, key in (("Hello Lab", "12345678"), ("a", "k"), ("yaoguai 妖怪", "secret8k")):
            t = self.trace(data, key)
            expected = self.cipher_bytes(data, key)[:8]
            self.assertEqual(int(t["cipher"], 2).to_bytes(8, "big"), expected)
            self.assertEqual(int(t["ip"], 2).to_bytes(8, "big"),
                             int(des_core._permute(t["plain"], des_core.IP), 2).to_bytes(8, "big"))

    def test_every_round_carries_every_value_the_brief_asks_for(self):
        t = self.trace("Hello Lab", "12345678")
        self.assertEqual(len(t["rounds"]), 16)
        for index, r in enumerate(t["rounds"]):
            self.assertEqual(r["round"], index + 1)
            self.assertEqual(len(r["l_before"]), 32)
            self.assertEqual(len(r["r_before"]), 32)
            self.assertEqual(len(r["expanded"]), 48)
            self.assertEqual(len(r["key"]), 48)
            self.assertEqual(len(r["xored"]), 48)
            self.assertEqual(len(r["substituted"]), 32)
            self.assertEqual(len(r["f"]), 32)
            self.assertEqual(len(r["l_after"]), 32)
            self.assertEqual(len(r["r_after"]), 32)
            self.assertEqual(len(r["sboxes"]), 8)
            # The round really is the DES round: E(R), the XOR, f, and the swap.
            self.assertEqual(r["expanded"], des_core._permute(r["r_before"], des_core.E))
            self.assertEqual(r["xored"], des_core._xor(r["expanded"], r["key"]))
            self.assertEqual(r["f"], des_core._permute(r["substituted"], des_core.P))
            self.assertEqual(r["l_after"], r["r_before"])
            self.assertEqual(r["r_after"], des_core._xor(r["l_before"], r["f"]))
            if index:
                self.assertEqual(r["l_before"], t["rounds"][index - 1]["l_after"])
                self.assertEqual(r["r_before"], t["rounds"][index - 1]["r_after"])

    def test_each_s_box_lookup_is_the_real_table_entry(self):
        t = self.trace("Hello Lab", "12345678")
        for r in t["rounds"]:
            self.assertEqual("".join(b["output"] for b in r["sboxes"]), r["substituted"])
            for box in r["sboxes"]:
                self.assertEqual(box["value"], des_core.S_BOXES[box["box"] - 1][box["row"]][box["column"]])
                self.assertEqual(box["output"], f"{box['value']:04b}")
                self.assertEqual(box["input"], r["xored"][(box["box"] - 1) * 6:box["box"] * 6])

    def test_the_round_keys_are_the_ones_that_built_the_ciphertext(self):
        t = self.trace("Hello Lab", "12345678")
        schedule = self.client.post("/api/encryption/des/key-schedule",
                                    json={"key": "12345678"}).get_json()["result"]
        self.assertEqual(t["subkeys"], schedule["subkeys"])
        self.assertEqual([r["key"] for r in t["rounds"]], schedule["subkeys"])
        self.assertEqual(t["key_hex"], schedule["key_hex"])

    def test_only_the_first_block_is_traced_and_the_count_says_how_many_there_are(self):
        for data, blocks in (("a", 1), ("12345678", 2), ("x" * 8, 2), ("x" * 16, 3)):
            t = self.trace(data, "12345678")
            self.assertEqual(t["block_index"], 1)
            self.assertEqual(t["block_count"], blocks)
            # The traced block is the padded block, so a short input shows its PKCS#7 padding.
            self.assertEqual(t["plain"], "".join(f"{b:08b}" for b in des_core._pad(data.encode())[:8]))
            self.assertEqual(t["block_bytes"], list(des_core._pad(data.encode())[:8]))

    def test_a_key_that_needs_padding_traces_the_key_encryption_uses(self):
        for key in ("abc", "a key much longer than eight bytes", "12345678"):
            t = self.trace("Hello Lab", key)
            self.assertEqual(t["key_hex"], encryption._normalize_key(key, 8).hex())

    def test_the_route_needs_input_and_a_key(self):
        self.assertEqual(self.client.post("/api/encryption/des/trace", json={"data": "x"}).status_code, 400)
        self.assertEqual(self.client.post("/api/encryption/des/trace", json={"key": "x"}).status_code, 400)
        self.assertEqual(self.client.get("/api/encryption/des/trace").status_code, 405)


class SdesTraceTests(unittest.TestCase):
    def setUp(self):
        import app as app_module
        self.client = app_module.app.test_client()

    def trace(self, data, key):
        body = self.client.post("/api/encryption/sdes/trace", json={"data": data, "key": key}).get_json()
        self.assertTrue(body["success"], body)
        return body["result"]

    def test_the_trace_reaches_the_textbook_answer(self):
        t = self.trace("01110010", "1010000010")
        self.assertEqual(t["cipher"], "01110111")
        self.assertEqual(t["cipher"], sdes_core.encrypt_block("01110010", "1010000010"))
        self.assertEqual(t["k1"], "10100100")
        self.assertEqual(t["k2"], "01000011")

    def test_every_stage_is_the_real_stage(self):
        t = self.trace("01110010", "1010000010")
        self.assertEqual(t["ip"], sdes_core._permute(t["plain"], sdes_core.IP))
        self.assertEqual(t["l0"], t["ip"][:4])
        self.assertEqual(t["r0"], t["ip"][4:])
        for stage, key in ((t["round1"], t["k1"]), (t["round2"], t["k2"])):
            f = stage["f"]
            self.assertEqual(stage["key"], key)
            self.assertEqual(len(f["expanded"]), 8)
            self.assertEqual(len(f["xored"]), 8)
            self.assertEqual(len(f["substituted"]), 4)
            self.assertEqual(len(f["f"]), 4)
            self.assertEqual(f["expanded"], sdes_core._permute(stage["r_before"], sdes_core.EP))
            self.assertEqual(f["xored"], sdes_core._xor(f["expanded"], key))
            self.assertEqual(len(f["sboxes"]), 2)
            for box in f["sboxes"]:
                table = (sdes_core.S0, sdes_core.S1)[box["box"]]
                self.assertEqual(box["value"], table[box["row"]][box["column"]])
                self.assertEqual(box["output"], f"{box['value']:02b}")
            self.assertEqual(stage["l_after"], sdes_core._xor(stage["l_before"], f["f"]))
        self.assertEqual(t["sw"]["input"], t["round1"]["l_after"] + t["round1"]["r_after"])
        self.assertEqual(t["sw"]["output"], t["round1"]["r_after"] + t["round1"]["l_after"])
        self.assertEqual(t["round2"]["r_before"], t["round1"]["l_after"])
        self.assertEqual(t["preoutput"], t["round2"]["l_after"] + t["round2"]["r_after"])
        self.assertEqual(t["cipher"], sdes_core._permute(t["preoutput"], sdes_core.IP_INV))

    def test_text_input_is_traced_byte_by_byte(self):
        t = self.trace("Hello", "1010000010")
        self.assertEqual(t["mode"], "text")
        self.assertEqual(t["block_count"], 5)
        self.assertEqual(t["plain"], f"{ord('H'):08b}")
        full = self.client.post("/api/encryption/sdes",
                                json={"data": "Hello", "key": "1010000010"}).get_json()["result"]
        self.assertEqual(full["blocks"][0]["cipher_bits"], t["cipher"])

    def test_the_route_refuses_a_bad_block_and_a_bad_key(self):
        self.assertEqual(self.client.post("/api/encryption/sdes/trace",
                                          json={"data": "011", "key": "1010000010"}).status_code, 200)
        bad_key = self.client.post("/api/encryption/sdes/trace", json={"data": "01110010", "key": "101"})
        self.assertEqual(bad_key.status_code, 400)
        self.assertIn("10 bits", bad_key.get_json()["error"])
        self.assertEqual(self.client.get("/api/encryption/sdes/trace").status_code, 405)


if __name__ == "__main__":
    unittest.main()
