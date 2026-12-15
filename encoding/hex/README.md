# hex

Bytes as hexadecimal text and back, as Go's encoding/hex: two lowercase
digits for each byte, high nibble first (RFC 4648 §8's base16, whose own
digits are uppercase), read back in either case. Digests, keys, test
vectors, fingerprints and protocol traces are all shown and read this way.

`encode` and `decode` were written for a proposal to Goose's standard
library ([aardappel/goose#445](https://github.com/aardappel/goose/pull/445),
closed: hex stays a library); the other functions are gslib's from before,
written over those two.

```goose
import gslib from "SorinS/gslib@v0.9.8";
import crypto from "SorinS/goose-crypto@v0.9.9";
import gslib.encoding.hex;
import os;

fn main() {
    var key: u8[32] = [0; 32];
    assert(::random_bytes(key));
    var shown: u8[>..] = [];
    hex::encode_ct(shown, key);                // a secret: digits computed, no table
    print("key: ", shown);                     // print alone would write the raw bytes

    var bytes: u8[>..] = [];
    if !hex::decode(bytes, "DEADbeef") { abort("not hex"); }

    var d: u8[>..] = [];
    hex::dump(d, bytes);
    write_stdout(d);                           // 00000000  de ad be ef    |....|
}
```

| Function | What |
|---|---|
| `encode(out: u8[>..]&, src: const u8[:])` | Appends two lowercase digits per byte: `"00ff1a"` |
| `decode(out: u8[>..]&, src: const u8[:]) -> bool` | Appends the bytes; false if `src` is not an even number of hex digits, and then `out` is as it was |
| `encode_upper(out: u8[>..]&, src: const u8[:])` | The same as `encode` in uppercase: `"00FF1A"` |
| `encode_ct(out: u8[>..]&, src: const u8[:])` | `encode` with every digit computed, never looked up: for keys and other secrets |
| `to_str(src: const u8[:]) -> u8[>..]` | The lowercase hex of `src`, returned |
| `dump(out: u8[>..]&, src: const u8[:])` | Appends `hexdump -C`'s lines (less its final offset line), as Go's `hex.Dump` |
| `value(c: u8) -> u8` | A digit's value, either case; `hex::INVALID` for anything else |

`decode` is strict, as std's base64 is: digits only, in either case and
mixed, with no spaces, colons or `0x`. A caller that takes fingerprints
like `AB:CD:EF` drops the separators first.

`encode` and `decode` are the module the pull request above proposes, and
the rest is gslib's interface up to v0.9.8 written over them, so code written
for it keeps working: `encode_upper` is `encode` and std's `to_upper`,
`to_str` a builder and `encode`, and `dump` writes its lines with the
module's `digit`. `encode_ct` takes the same blocks as `encode` and
computes the digits of the bytes left over instead of taking them from
the table, so no load's address depends on the bytes; whether the C
compiler makes a branch of that computation is its own choice, and
nothing is promised about timing. One thing did change: `hex::INVALID` is
16 now, where it was 255, so compare `value`'s result with the name.

`encode` and `decode` take whole blocks first, 64 bytes a step and then
16 (`decode` then 8 as well), and what does not fill a block one at a time.
A block's digits and values are computed rather than looked up, as std's
base64's are, in a loop of a fixed length that fills a local array, so the
C compiler has no count to test and no remainder to run when it
vectorizes it. clang does, and gcc 13 to 16 at -O2 nearly always (13 not
the 8-byte step). The block loops are `simd fn`s (goose spec §7.12): where
clang builds for x86-64 they run as AVX2 or AVX-512 code on a CPU that has
it. What is left of `encode`'s input takes its digits from a 16-character
table, which for a few bytes is quicker than computing them. What is left
of `decode`'s goes through `value` a pair at a time.

Nanoseconds a call against the two loops a program writes for itself (a
table and `push` to encode, `ascii::hex_value` per pair to decode), each
call on the next bytes of a pool of random ones, `goose build -O2`. The
arrow goes from the plain loop to `hex`.

| encode, bytes | Apple M1, Apple clang | i7-8700, clang 17 (AVX2) | i7-8700, gcc 14 |
|---:|---|---|---|
| 1 | 1.4 → 1.4 | 2.4 → 2.4 | 2.7 → 2.7 |
| 8 | 4.7 → 4.6 | 7.4 → 6.0 | 8.3 → 7.4 |
| 15 | 8.1 → 7.9 | 11.8 → 9.5 | 15.6 → 12.3 |
| 16 | 8.6 → 2.8 | 12.7 → 6.5 | 15.3 → 4.3 |
| 31 | 16.0 → 10.1 | 22.3 → 16.3 | 28.3 → 14.6 |
| 32 | 16.7 → 4.1 | 23.2 → 7.0 | 29.3 → 5.8 |
| 64 | 36.4 → 4.7 | 44.2 → 6.7 | 57.1 → 21.6 |
| 1 KiB | 519 → 56 | 678 → 58 | 902 → 138 |
| 64 KiB | 32,257 → 3,562 | 42,942 → 3,683 | 57,164 → 7,679 |

| decode, bytes | Apple M1, Apple clang | i7-8700, clang 17 (AVX2) | i7-8700, gcc 14 |
|---:|---|---|---|
| 1 | 2.8 → 3.1 | 9.0 → 4.8 | 8.2 → 9.7 |
| 8 | 16.0 → 5.8 | 60.1 → 12.0 | 56.3 → 10.5 |
| 15 | 28.7 → 16.7 | 107 → 27.4 | 99.8 → 58.8 |
| 16 | 30.8 → 4.1 | 113 → 8.6 | 106 → 10.2 |
| 31 | 58.2 → 18.8 | 214 → 33.5 | 198 → 66.3 |
| 32 | 60.3 → 6.2 | 221 → 12.3 | 204 → 16.9 |
| 64 | 124 → 9.4 | 433 → 12.5 | 402 → 27.2 |
| 1 KiB | 1,881 → 121 | 6,875 → 144 | 6,303 → 375 |
| 64 KiB | 119,085 → 7,671 | 439,014 → 9,015 | 390,774 → 23,808 |

## Tests

```bash
python3 scripts/run_tests.py            # under the JIT at -O0, -O2 and --debug, plus examples/hex
python3 scripts/run_tests.py --native   # also built with the C compiler
```

The test makes 173,859 checks against RFC 4648 §10's base16 vectors and a
plain codec of its own: every byte value; round trips at every length to
200 and some long ones, back from lowercase, uppercase and mixed case,
after a prefix the builder holds; each of the 256 bytes at every position
of texts either side of each step (0 to 6, 8, 15, 16, 17, 24, 32, 64 and
89 bytes); random texts of digits with other bytes among them; and
refusals by hand (odd lengths, a space, a colon, `0x`, a newline, a bad
digit first and last of 2,000), each with `out` left as it was. What it
prints is compared with `test/expected/hex.txt`. `test/compat.goose` is
the test of the interface up to v0.9.8, unchanged but for its lengths,
which now run to 140: every function of it, `dump` against `hexdump -C`'s
output. The example (`examples/hex/tour.goose`) shows a nonce, checks a
SHA-256 digest against its published hex, reads a key, and dumps bytes,
or a file given as its argument.
