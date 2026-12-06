#!/usr/bin/env python3
"""
find_conventions.py - work out the LFSR details the lab diagram leaves open.

The diagram does not say:
  * whether tap "bit 2" is counted from the left or right, from 0 or from 1
  * whether the first output bit is the byte's MSB or LSB
  * whether "mod 255" really means 255 (or 256)

This script tries every combination with the same CSS-style attack used in
lfsr_crack.py and prints the combinations that reproduce all 16 known
keystream bytes from the PNG header. Exactly one combination matches.

Usage: python3 find_conventions.py [flag.enc]
"""
import itertools
import sys

PNG_HEADER = bytes.fromhex("89504E470D0A1A0A0000000D49484452")


def lfsr_bytes(state, taps, nbytes, msb_first):
    s = list(state)
    out = []
    for _ in range(nbytes):
        bits = []
        for _ in range(8):
            bits.append(s[-1])
            fb = s[taps[0]] ^ s[taps[1]]
            s = [fb] + s[:-1]
        if msb_first:
            out.append(sum(b << (7 - i) for i, b in enumerate(bits)))
        else:
            out.append(sum(b << i for i, b in enumerate(bits)))
    return out


def byte_bits(v, msb_first):
    return [(v >> (7 - i)) & 1 for i in range(8)] if msb_first else [(v >> i) & 1 for i in range(8)]


def tap_variants(n, taps):
    """Four ways to read 'bit p': from left/right, 0- or 1-based -> list indices."""
    return {
        "left, 0-based": [p for p in taps],
        "left, 1-based": [p - 1 for p in taps],
        "right, 0-based": [n - 1 - p for p in taps],
        "right, 1-based": [n - p for p in taps],
    }


def main(path):
    enc = open(path, "rb").read()
    ks = [c ^ p for c, p in zip(enc, PNG_HEADER)]
    results = {}
    for mod in (255, 256):
        for msb in (True, False):
            for n1, t1 in tap_variants(12, [2, 7]).items():
                for n2, t2 in tap_variants(19, [5, 11]).items():
                    hits = 0
                    for v in range(1, 1 << 12):
                        r1 = [(v >> (11 - i)) & 1 for i in range(12)]
                        a = lfsr_bytes(r1, t1, 16, msb)
                        opts = []
                        for k, x in zip(ks[:3], a[:3]):
                            b = (k - x) % mod
                            opts.append([b, 255] if (mod == 255 and b == 0) else [b])
                        for combo in itertools.product(*opts):
                            r2 = [bit for b in combo for bit in byte_bits(b, msb)][:19][::-1]
                            if not any(r2):
                                continue
                            bb = lfsr_bytes(r2, t2, 16, msb)
                            if all((x + y) % mod == k for x, y, k in zip(a, bb, ks)):
                                hits += 1
                    label = (f"mod {mod}, {'MSB' if msb else 'LSB'} first, "
                             f"R1 taps {n1}, R2 taps {n2}")
                    results[label] = hits
                    if hits:
                        print(f"[MATCH] {label}: {hits} key(s)")
    print(f"\nTried {len(results)} conventions; "
          f"{sum(1 for h in results.values() if h)} produced a match.")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "flag.enc")
