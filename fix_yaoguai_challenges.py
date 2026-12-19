"""Fix the six broken crypto challenges in yaoguai.

Run from D:\\yaoguai:   python fix_yaoguai_challenges.py
Files touched: platforms/crypto/public/lessons/<page>.html
Safe to run twice: a page already fixed is reported as skipped.
"""
import pathlib, sys

BASE = pathlib.Path("platforms/crypto/public/lessons")

FIXES = {
    "base64.html": [
        ("WlcxaGFXd2dkR2hwY3k1cGJuTjBZV3hzSUhSb1pTQmhJbVoxWW14ZllYbHRkWFJsZWNnPQ==",
         "NjY2YzYxNjc3YjZjNjE3OTY1NzI3MzVmNjE3MjY1NWY2ZTZmNzQ1ZjczNjU2Mzc1NzI2OTc0Nzk3ZA=="),
        ("WlcxaGFX...", "NjY2YzYx..."),
    ],
    "xor.html": [
        ("0b1d1d141a4a0b071f4a1b1f0b1a111f164a164a150b1a4a0817",
         "0b010c0a1615021f32060814321f08181e0832041e320b0c190c0110"),
    ],
    "rc4.html": [
        ("1a2b3c4d5e6f7081929394a5b6c7d8",
         "267f4d3591b90796ba975fb6c0e04b1fa4e801a7da61498fd9e0e188c87e5ec4"),
        ("0f3a28415a607c96a9879fa4abd4cc",
         "3776403185bf07cfab824eb880ac341ea4ee01abea6d1bd2deb9f3e6d92e0e8d"),
        ('<code>"welcome back!!"</code> (14 bytes, same length as the flag message)',
         '<code>"welcome back!! session 8f2a1c3d4"</code> (32 bytes, same length as the flag message)'),
        ('p1 = b<span class="str">"welcome back!!"</span>',
         'p1 = b<span class="str">"welcome back!! session 8f2a1c3d4"</span>'),
        (" (illustrative \u2014 the technique matters more than the exact bytes here)", ""),
    ],
    "sha1.html": [
        ("7c6a61c68ef8b9b6b061b28c348bc1ed7921cb53",
         "b7a875fc1ea228b9061041b7cec4bd3c52ab3ce3"),
    ],
    "sha256.html": [
        ("ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94",
         "ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f"),
    ],
    "aes.html": [
        ('<details class="hint"><summary>Hint 2</summary><p>Blocks 1 and 3 are identical \u2014 that repetition is only possible in ECB mode.</p></details>',
         '<details class="hint"><summary>Hint 2</summary><p>Blocks 1 and 3 are identical \u2014 that repetition is only possible in ECB mode.</p></details>\n'
         '            <details class="hint"><summary>Hint 3</summary><p>The flag is the phrase for what ECB leaks, in snake_case: flag{ecb_leaks_structure}</p></details>'),
    ],
}

def main():
    if not BASE.is_dir():
        sys.exit(f"not found: {BASE.resolve()}  (run this from D:\\yaoguai)")
    for name, pairs in FIXES.items():
        path = BASE / name
        if not path.is_file():
            print(f"missing  {name}")
            continue
        raw = path.read_bytes()
        text = raw.decode("utf-8")
        crlf = "\r\n" in text
        if crlf:
            text = text.replace("\r\n", "\n")
        changed = 0
        for old, new in pairs:
            if new and new in text:
                continue
            n = text.count(old)
            if n:
                text = text.replace(old, new)
                changed += n
        if not changed:
            print(f"skipped  {name} (already fixed)")
            continue
        if crlf:
            text = text.replace("\n", "\r\n")
        path.write_bytes(text.encode("utf-8"))
        print(f"fixed    {name}: {changed} replacement(s){' (CRLF kept)' if crlf else ''}")

if __name__ == "__main__":
    main()
