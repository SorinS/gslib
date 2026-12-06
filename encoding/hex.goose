// hex: bytes as hexadecimal text and back: two lowercase digits for each
// byte, high nibble first, as Go's encoding/hex writes them, which is RFC
// 4648 §8's base16 but for the case. decode takes either case.
//
//   var text: u8[>..] = [];
//   hex::encode(text, digest);                   // "00ff1a..."
//   var bytes: u8[>..] = [];
//   if !hex::decode(bytes, "DEADbeef") { abort("not hex"); }
//
// Both work in blocks, 64 bytes a step and then 16 (decode then 8 as well),
// and take the few bytes that do not fill a block one at a time. A block's
// digits and values are computed, as base64's are, rather than looked up in
// a table, and a block is a loop of a fixed length that fills a local array:
// the C compiler has no count to test and no remainder to run when it
// vectorizes it. The block loops are `simd fn`s (goose spec §7.12): where
// clang builds for x86-64 they run as AVX2 or AVX-512 code on a CPU that has
// it.
//
// Up to the line that says so below, the code is that of the `hex` module
// proposed for Goose's standard library (aardappel/goose#445), and is kept
// the same as it. After that line come the functions gslib's hex had up to
// v0.9.8 (encode_upper, encode_ct, to_str and dump), written over it, so
// that code written for them keeps working.

namespace hex;

// What `value` gives for a byte that is not a hex digit: one more than any
// digit's value. base64 has 255 there, but anything ORed with 255 is 255,
// and GCC, making use of that, may no longer vectorize the loop that ORs the
// values together.
let INVALID: u8 = 16;

// The lowercase digit of a nibble: '0' + n, and from 10 on 39 more for
// 'a'-'f'. 9 - n wraps to 128 or more exactly when n > 9, so its top bit,
// spread to a mask, chooses the gap.
fn digit(n: u8) -> u8 {
    let over: u8 = 0 - ((9 - n) >> 7);
    return n + '0' + (over & 39);
}

// The value of a hex digit, either case, INVALID for anything else. A range
// test is one wrapping subtraction and compare; `| 0x20` folds 'A'-'F' onto
// 'a'-'f'.
fn value(c: u8) -> u8 {
    var v = INVALID;
    if c - '0' < 10 { v = c - '0'; }
    if (c | 0x20) - 'a' < 6 { v = (c | 0x20) - 'a' + 10; }
    return v;
}

// Appends the digits of the whole blocks of `src` and returns the bytes
// left. T is a block of text, twice the bytes of a step: u8[32] takes 16.
simd fn encode_blocks<T>(out: u8[>..]&, src: const u8[:]) -> const u8[:] {
    var s = src;
    var text = default<T>();
    let n = text.len / 2;
    while s.len >= n {
        for i in n {
            text[2 * i] = digit(s[i] >> 4);
            text[2 * i + 1] = digit(s[i] & 15);
        }
        out.append(text);
        s = s[n..];
    }
    return s;
}

// Appends the digits of `src` a byte at a time, from a table. For a few
// bytes that is quicker than computing them, and in scalar code clang on x86
// makes a branch of `digit`'s choice, which bytes that vary mispredict.
inline fn encode_bytes(out: u8[>..]&, src: const u8[:]) {
    let digits = "0123456789abcdef";
    for c in src { out.push(digits[c >> 4]); out.push(digits[c & 15]); }
}

// Appends the hex of `src` to `out`, two lowercase digits for every byte:
// "00ff1a".
fn encode(out: u8[>..]&, src: const u8[:]) {
    // An input shorter than a block does not go by way of the blocks: under
    // clang on x86 a `push` costs twice as much once `out` has been passed
    // to another function, since its length then stays in memory.
    if src.len < 16 {
        encode_bytes(out, src);
    } else {
        var s = src;
        if s.len >= 64 { s = encode_blocks<u8[128]>(out, s); }
        if s.len >= 16 { s = encode_blocks<u8[32]>(out, s); }
        encode_bytes(out, s);
    }
}

// Appends the bytes of the whole blocks of `src` and returns the digits
// left, and `seen` with every digit's value ORed into it. T is a block of
// bytes, half the digits of a step: u8[16] takes 32.
simd fn decode_blocks<T>(out: u8[>..]&, src: const u8[:], seen: u8) -> const u8[:], u8 {
    var s = src;
    var bytes = default<T>();
    let n = bytes.len;
    var all = seen;
    while s.len >= 2 * n {
        // A step ORs its own values and adds them to the rest once: ORed
        // straight into `all`, each step would wait for the one before.
        var step: u8 = 0;
        for i in n {
            let a = value(s[2 * i]);
            let b = value(s[2 * i + 1]);
            step |= a | b;
            // `& 15` takes nothing off a digit's value. With it the byte is
            // one arm64 instruction (shift left and insert) instead of two.
            bytes[i] = a << 4 | (b & 15);
        }
        all |= step;
        out.append(bytes);
        s = s[2 * n..];
    }
    return s, all;
}

// Appends the bytes `src` spells to `out`, and returns whether `src` is
// valid: an even number of hex digits, in either case, and nothing else (no
// spaces, colons or "0x"). Invalid input leaves `out` as it was.
fn decode(out: u8[>..]&, src: const u8[:]) -> bool {
    if src.len % 2 != 0 { return false; }
    let start = out.len;
    var s = src;
    // Validity is accumulated rather than tested digit by digit, which keeps
    // the loops free of exits: a digit's value is under 16, so the values
    // ORed together are too, unless an INVALID is among them.
    var seen: u8 = 0;
    if s.len >= 128 { s, seen = decode_blocks<u8[64]>(out, s, seen); }
    if s.len >= 32 { s, seen = decode_blocks<u8[16]>(out, s, seen); }
    // A step of 8 bytes too, which encode does without: there is no table
    // for the digits left, and `value` one at a time is slow.
    if s.len >= 16 { s, seen = decode_blocks<u8[8]>(out, s, seen); }
    while s.len >= 2 {
        let a = value(s[0]);
        let b = value(s[1]);
        seen |= a | b;
        out.push(a << 4 | (b & 15));
        s = s[2..];
    }
    let valid = seen < INVALID;
    if !valid { out.resize(start); }
    return valid;
}

// ---- Up to here, aardappel/goose#445's hex. What follows is the rest of
// ---- gslib's interface up to v0.9.8, over the functions above.

// Appends the uppercase hex of `src` to `out`: "00FF1A".
fn encode_upper(out: u8[>..]&, src: const u8[:]) {
    let at = out.len;
    encode(out, src);
    to_upper(out[at..]);
}

// encode with every digit computed, never looked up in a table: the hex of
// a key or another secret. Whether the C compiler makes a branch of a
// digit's computation is its own choice, so nothing is promised about
// timing; what this avoids is a load whose address the bytes choose.
fn encode_ct(out: u8[>..]&, src: const u8[:]) {
    var s = src;
    if s.len >= 64 { s = encode_blocks<u8[128]>(out, s); }
    if s.len >= 16 { s = encode_blocks<u8[32]>(out, s); }
    for c in s { out.push(digit(c >> 4)); out.push(digit(c & 15)); }
}

// The lowercase hex of `src`, returned.
fn to_str(src: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    encode(out, src);
    return out;
}

// Appends `src` as hexdump -C (and Go's hex.Dump) shows it: lines of 16
// bytes, each with its offset in eight digits, the bytes in hex in two
// groups of eight, and the printable ones between bars, '.' for the rest.
//
//   00000000  47 6f 6f 73 65 0a                                 |Goose.|
fn dump(out: u8[>..]&, src: const u8[:]) {
    var off = 0;
    while off < src.len {
        let line = src[off..min(off + 16, src.len)];
        format_uint(out, off as u64, 16, 8, '0');
        out.append("  ");
        for i in 16 {
            if i < line.len {
                out.push(digit(line[i] >> 4));
                out.push(digit(line[i] & 15));
                out.push(' ');
            } else {
                out.append("   ");
            }
            if i == 7 { out.push(' '); }
        }
        out.append(" |");
        for c in line { out.push(if c >= 0x20 && c < 0x7f { c } else { '.' }); }
        out.append("|\n");
        off += 16;
    }
}
