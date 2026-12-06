# Lab 18 – Breaking an LFSR PRNG

Secure Communication and Cryptography lab. `flag.enc` is a PNG image XOR-encrypted with a keystream from two
LFSRs. This repo recovers the LFSR start states with a known-plaintext, divide-and-conquer attack (the same idea
used to break DVD CSS) and decrypts the image.

**Flag:** `flag{LFSRs for the win - 312}`

## The cipher

| Register | Length | Taps (1-based, from the left) |
| --- | --- | --- |
| R1 | 12 bits | 2 and 7 |
| R2 | 19 bits | 5 and 11 |

Each clock a register outputs its rightmost bit, shifts right and feeds the XOR of its taps in on the left.
8 bits (first bit = LSB) form a byte. Keystream byte = `(R1 + R2) mod 255`; `flag.enc = flag.png XOR keystream`.

## The attack

1. The first 16 bytes of every PNG are fixed, so `keystream = flag.enc XOR PNG header` gives 16 keystream bytes.
2. Guess R1 (4,095 non-zero states).
3. For each guess, R2's bytes must be `(keystream - R1) mod 255`; the first 19 output bits *are* R2's start state.
4. Keep pairs that reproduce all 16 known bytes, decrypt the whole file and verify every PNG chunk CRC.

About 4,100 pairs are tested instead of 2^31 ≈ 2.1 billion; it runs in well under a second.

## Recovered key

| | Start state |
| --- | --- |
| R1 | `110010100000` |
| R2 | `0100101100001001001` |

32 equivalent key pairs decrypt the file identically (see `equivalent_keys.py`), so the effective key is 26 bits.

## Files

| File | Purpose |
| --- | --- |
| `lfsr_crack.py` | Main solver: recovers the key and writes the decrypted PNG |
| `find_conventions.py` | Tries every tap-numbering / bit-order / modulus reading of the diagram; exactly one matches |
| `equivalent_keys.py` | Lists the 32 equivalent keys and confirms they all give the same image |
| `flag.enc` | Encrypted challenge file (from Brightspace) |
| `flag.png` | Decrypted image |

## Running

Python 3.8+ and the standard library only.

```bash
python3 lfsr_crack.py flag.enc flag.png    # recover key and decrypt (~0.2 s)
python3 equivalent_keys.py flag.enc flag.png
python3 find_conventions.py flag.enc       # ~20 s, tries 64 conventions
```

On Windows use `python` instead of `python3`.
