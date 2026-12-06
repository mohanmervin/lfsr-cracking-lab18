#!/usr/bin/env python3
"""
Lab 18 - Breaking an LFSR PRNG (CSS-style divide-and-conquer attack)

Cipher model (from the lab diagram):
  * R1: 12-bit LFSR, taps at bits 2 and 7
  * R2: 19-bit LFSR, taps at bits 5 and 11
  * Each clock the rightmost bit is output, registers shift right and the
    XOR of the two taps is fed back in on the left.
  * 8 output bits from each register form one byte (first bit = LSB).
  * Keystream byte = (R1_byte + R2_byte) mod 255
  * flag.enc = flag.png XOR keystream

Attack (same idea as the DVD-CSS break):
  1. Known plaintext: every PNG starts with the same 16 bytes
     (8-byte signature + IHDR length + "IHDR"), so ks[i] = enc[i] ^ png[i].
  2. Guess only R1 (2^12 = 4096 states, not 2^31).
  3. For each guess, R2's output byte must be (ks - R1_byte) mod 255.
     The first 19 bits R2 outputs ARE its initial state (it just shifts out),
     so R2's state falls straight out of 3 keystream bytes.
  4. Run both registers forward and keep candidates matching all 16 known bytes.
  5. Decrypt the whole file and confirm with PNG chunk CRCs.
"""
import itertools
import struct
import sys
import zlib

R1_LEN, R1_TAPS = 12, (2, 7)     # taps as drawn: bit positions counted from 1 on the left
R2_LEN, R2_TAPS = 19, (5, 11)
PNG_HEADER = bytes.fromhex("89504E470D0A1A0A0000000D49484452")


def lfsr_stream(state, taps, nbytes):
    """Generate nbytes from an LFSR. state = list of bits, index 0 = leftmost."""
    s = list(state)
    t0, t1 = taps[0] - 1, taps[1] - 1          # convert 1-based taps to list indices
    out = []
    for _ in range(nbytes):
        byte = 0
        for i in range(8):
            byte |= s[-1] << i                 # rightmost bit is output, LSB first
            fb = s[t0] ^ s[t1]                 # feedback = XOR of the two taps
            s = [fb] + s[:-1]                  # shift right, insert feedback on the left
        out.append(byte)
    return out


def int_to_bits(v, n):
    return [(v >> (n - 1 - i)) & 1 for i in range(n)]


def bits_to_str(bits):
    return "".join(map(str, bits))


def recover_r2(ks, r1_bytes):
    """Given R1's first 3 bytes, return every possible R2 initial state."""
    options = []
    for k, a in zip(ks[:3], r1_bytes[:3]):
        b = (k - a) % 255
        options.append([b, 255] if b == 0 else [b])   # 0 and 255 are both 0 mod 255
    for combo in itertools.product(*options):
        out_bits = [(b >> i) & 1 for b in combo for i in range(8)][:R2_LEN]
        state = out_bits[::-1]      # first bit out was rightmost -> reverse
        if any(state):
            yield state


def png_is_valid(data):
    if not data.startswith(PNG_HEADER[:8]):
        return False, []
    pos, chunks = 8, []
    while pos < len(data):
        if pos + 12 > len(data):
            return False, chunks
        length, = struct.unpack(">I", data[pos:pos + 4])
        ctype = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + length]
        crc, = struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])
        if zlib.crc32(ctype + body) != crc:
            return False, chunks
        chunks.append(ctype.decode(errors="replace"))
        pos += 12 + length
        if ctype == b"IEND":
            break
    return chunks[-1:] == ["IEND"], chunks


def main(enc_path, out_path):
    enc = open(enc_path, "rb").read()
    ks = [c ^ p for c, p in zip(enc, PNG_HEADER)]
    print(f"[+] Ciphertext: {len(enc)} bytes")
    print(f"[+] Known keystream (16 bytes): {bytes(ks).hex()}")

    candidates, tried = [], 0
    for r1_val in range(1, 1 << R1_LEN):            # all-zero state is useless
        r1 = int_to_bits(r1_val, R1_LEN)
        a = lfsr_stream(r1, R1_TAPS, len(ks))
        for r2 in recover_r2(ks, a):
            tried += 1
            b = lfsr_stream(r2, R2_TAPS, len(ks))
            if all((x + y) % 255 == k for x, y, k in zip(a, b, ks)):
                candidates.append((r1, r2))
    print(f"[+] Tested {tried} (R1, R2) pairs; {len(candidates)} match all 16 known bytes")

    for r1, r2 in candidates:
        A = lfsr_stream(r1, R1_TAPS, len(enc))
        B = lfsr_stream(r2, R2_TAPS, len(enc))
        plain = bytes(c ^ ((x + y) % 255) for c, x, y in zip(enc, A, B))
        ok, chunks = png_is_valid(plain)
        if ok:
            print(f"[+] KEY FOUND  R1 = {bits_to_str(r1)}  R2 = {bits_to_str(r2)}")
            print(f"[+] PNG chunks verified by CRC: {chunks}")
            open(out_path, "wb").write(plain)
            print(f"[+] Wrote {out_path}")
            return r1, r2
    print("[-] No candidate produced a valid PNG")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "flag.enc",
         sys.argv[2] if len(sys.argv) > 2 else "flag.png")
