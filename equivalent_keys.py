#!/usr/bin/env python3
"""
equivalent_keys.py - show that 32 different keys decrypt flag.enc identically.

R1's rightmost 5 bits and R2's rightmost 8 bits are shifted out before they
ever reach a tap, so they only affect the first output byte. Only the SUM of
the two first bytes matters, so raising R1 by 1 and lowering R2 by 1 gives
the same keystream. The effective key is 26 bits, not 31.

Usage: python3 equivalent_keys.py [flag.enc] [flag.png]
"""
import hashlib
import sys

from lfsr_crack import (PNG_HEADER, R1_LEN, R1_TAPS, R2_TAPS, bits_to_str,
                        int_to_bits, lfsr_stream, png_is_valid, recover_r2)


def main(enc_path, ref_png):
    enc = open(enc_path, "rb").read()
    ks = [c ^ p for c, p in zip(enc, PNG_HEADER)]
    reference = open(ref_png, "rb").read()

    print(f"{'R1 start':<14}{'R2 start':<22}{'valid PNG':<11}same as flag.png")
    total = same = 0
    for v in range(1, 1 << R1_LEN):
        r1 = int_to_bits(v, R1_LEN)
        a = lfsr_stream(r1, R1_TAPS, len(ks))
        for r2 in recover_r2(ks, a):
            b = lfsr_stream(r2, R2_TAPS, len(ks))
            if not all((x + y) % 255 == k for x, y, k in zip(a, b, ks)):
                continue
            A = lfsr_stream(r1, R1_TAPS, len(enc))
            B = lfsr_stream(r2, R2_TAPS, len(enc))
            plain = bytes(c ^ ((x + y) % 255) for c, x, y in zip(enc, A, B))
            ok, _ = png_is_valid(plain)
            identical = plain == reference
            total += 1
            same += identical
            print(f"{bits_to_str(r1):<14}{bits_to_str(r2):<22}{str(ok):<11}{identical}")
    print(f"\n{total} keys match the PNG header; {same} give a byte-identical flag.png")
    print(f"SHA-256 of flag.png: {hashlib.sha256(reference).hexdigest()}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "flag.enc",
         sys.argv[2] if len(sys.argv) > 2 else "flag.png")
