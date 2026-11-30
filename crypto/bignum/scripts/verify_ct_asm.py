#!/usr/bin/env python3
"""Verify constant-time primitives compile to branchless machine code.

Emits C for fixed-width constant-time probes via `goose -o out.c`, compiles
to assembly at -O2 and -O3 (-S), and checks that the generated bodies of:
  - gsl_ct_probe_select   (ct_mask + ct_select_u32)
  - gsl_ct_probe_lt       (ct_lt_u32)
  - gsl_ct_probe_eq16     (ct_eq_bytes on 16-byte tags)
  - gsl_ct_probe_eq32     (ct_eq_bytes on 32-byte tags)
contain zero secret-dependent conditional branch instructions (x86-64 and arm64).
Permitted branches:
  - Goose `export fn` runtime entry guard (`gs_entry_state` -> `gs_export_refused`).
  - Public constant-bound backward loop counter in `eq16`/`eq32` if a compiler
    chooses not to fully unroll the 16/32-byte loop.

    python3 scripts/verify_ct_asm.py [--goose PATH] [--cc gcc|clang] [--dump]
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), ".."))

COND_BRANCHES = {
    # x86-64 conditional jumps
    "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle",
    "ja", "jae", "jb", "jbe", "js", "jns", "jo", "jno", "jp", "jnp",
    # arm64 conditional branches
    "b.eq", "b.ne", "b.lt", "b.ge", "b.gt", "b.le",
    "b.lo", "b.hs", "b.hi", "b.ls", "b.mi", "b.pl", "b.vs", "b.vc",
    "cbz", "cbnz", "tbz", "tbnz",
}

PROBES = [
    ("gsl_ct_probe_select", False),
    ("gsl_ct_probe_lt", False),
    ("gsl_ct_probe_eq16", True),
    ("gsl_ct_probe_eq32", True),
]

LABEL_RE = re.compile(r"^\s*(\.?L[A-Za-z0-9_]+):(?:\s*(?:[#;@//].*)?)?$")
CONST_CMP_RE = re.compile(
    r"^(?:cmp[bwlq]?|sub[bwlq]?|subs|add[bwlq]?|adds|inc[bwlq]?|dec[bwlq]?)\b.*(?:\$|#)"
)


def find_goose(arg):
    for cand in [arg, os.environ.get("GOOSE"), shutil.which("goose"),
                 os.path.join(ROOT, "..", "..", "..", "goose.git", "build", "goose")]:
        if cand and os.path.isfile(cand):
            return cand
    sys.exit("no goose compiler found: pass --goose or set GOOSE")


def find_cc(arg):
    for cand in [arg, os.environ.get("GOOSE_CC"), shutil.which("clang"), shutil.which("gcc")]:
        if cand and shutil.which(cand):
            return cand
    sys.exit("no C compiler found: pass --cc or set GOOSE_CC")


def probe_source(is_monorepo):
    if is_monorepo:
        imports = (
            'import std;\n'
            'import gslib from "../../..";\n'
            'import gslib.crypto.bignum.ct;\n'
        )
    else:
        imports = (
            'import std;\n'
            'import bignum from "..";\n'
            'import bignum.ct;\n'
        )
    return imports + """
export fn gsl_ct_probe_select(bit: u32, a: u32, b: u32) -> u32 {
    return bignum::ct_select_u32(bignum::ct_mask(bit), a, b);
}

export fn gsl_ct_probe_lt(a: u32, b: u32) -> u32 {
    return bignum::ct_lt_u32(a, b);
}

export fn gsl_ct_probe_eq16(a: const u8[16]&, b: const u8[16]&) -> u32 {
    return bignum::ct_eq_bytes(a[..], b[..]);
}

export fn gsl_ct_probe_eq32(a: const u8[32]&, b: const u8[32]&) -> u32 {
    return bignum::ct_eq_bytes(a[..], b[..]);
}

fn main() {
    var a16: u8[16] = [1; 16];
    var b16: u8[16] = [2; 16];
    var a32: u8[32] = [3; 32];
    var b32: u8[32] = [4; 32];
    let r = gsl_ct_probe_select(1, 10, 20)
        ^ gsl_ct_probe_lt(10, 20)
        ^ gsl_ct_probe_eq16(a16, b16)
        ^ gsl_ct_probe_eq32(a32, b32);
    if r == 999999 { print(r); }
}
"""


def extract_fn_raw(asm_text, name):
    lines = asm_text.splitlines()
    start_re = re.compile(rf"^(_?{re.escape(name)}(?:_[A-Za-z0-9_]+)?):(?:\s*(?:[#;@//].*)?)?$")
    end_re = re.compile(
        r"^\s*\.(cfi_endproc|seh_endproc)\b|^[A-Za-z_][A-Za-z0-9_.]*:(?:\s*(?:[#;@//].*)?)?$"
    )
    in_fn = False
    sym = ""
    raw = []
    for line in lines:
        if not in_fn:
            m = start_re.match(line)
            if m:
                in_fn = True
                sym = m.group(1)
        else:
            if not LABEL_RE.match(line) and end_re.match(line):
                break
            raw.append(line)
    return sym, raw


def refused_labels(raw_lines):
    """Return local labels whose basic block immediately calls gs_export_refused."""
    allowed = set()
    for idx, line in enumerate(raw_lines):
        m = LABEL_RE.match(line)
        if not m:
            continue
        lbl = m.group(1)
        for follow in raw_lines[idx + 1:idx + 10]:
            if LABEL_RE.match(follow):
                break
            if "gs_export_refused" in follow:
                allowed.add(lbl)
                break
    return allowed


def strip_asm_comment(line):
    for sep in ("#", ";", "//"):
        if sep in line:
            # Keep immediate `#N` in arm64 instructions (preceded by comma or space before digit/minus).
            if sep == "#":
                m = re.search(r"(?:^|\s)#(?![0-9\-])", line)
                if m:
                    line = line[:m.start()]
            else:
                line = line.split(sep, 1)[0]
    return line.strip()


def check_probe(asm_text, name, allow_const_loop, dump):
    sym, raw = extract_fn_raw(asm_text, name)
    insns = []
    label_pos = {}
    for line in raw:
        m = LABEL_RE.match(line)
        if m:
            label_pos[m.group(1)] = len(insns)
            continue
        s = strip_asm_comment(line)
        if not s or s.startswith("."):
            continue
        insns.append(s)

    if not insns:
        print(f"FAIL  {name}: symbol not found in assembly")
        return False

    allowed_targets = refused_labels(raw)
    bad = []
    for idx, ins in enumerate(insns):
        parts = ins.split(None, 1)
        mnem = parts[0].lower()
        if mnem not in COND_BRANCHES:
            continue
        target = parts[1].split(",")[-1].strip() if len(parts) > 1 else ""
        if target in allowed_targets:
            continue
        window = " ".join(insns[max(0, idx - 3):idx + 4])
        if "gs_entry_state" in window and "gs_export_refused" in window:
            continue
        # Public constant-bound loop counter backward jump (only for eq16/eq32).
        if allow_const_loop and target in label_pos and label_pos[target] <= idx:
            prev = insns[idx - 1] if idx > 0 else ""
            prev2 = insns[idx - 2] if idx > 1 else ""
            if CONST_CMP_RE.match(prev.lower()) or CONST_CMP_RE.match(prev2.lower()):
                continue
        bad.append(ins)

    if bad:
        print(f"FAIL  {sym}: secret-dependent conditional branches: {bad}")
        if dump:
            for ins in insns:
                print("      ", ins)
        return False
    print(f"ok    {sym}: {len(insns)} instructions, 0 secret branches")
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--goose")
    ap.add_argument("--cc")
    ap.add_argument("--dump", action="store_true")
    args = ap.parse_args()

    goose = find_goose(args.goose)
    cc = find_cc(args.cc)
    is_monorepo = os.path.isfile(os.path.join(ROOT, "..", "..", "gslib.build"))
    include_dir = os.path.join(ROOT, "..", "..") if is_monorepo else ROOT

    probe_path = os.path.join(ROOT, "test", "_ct_asm_probe.goose")
    with tempfile.TemporaryDirectory() as tmp:
        out_c = os.path.join(tmp, "probe.c")
        try:
            with open(probe_path, "w", encoding="utf-8") as f:
                f.write(probe_source(is_monorepo))
            p = subprocess.run([goose, "-O2", "-o", out_c, probe_path],
                               cwd=ROOT, capture_output=True, text=True)
            if p.returncode != 0:
                sys.stderr.write(p.stdout + p.stderr)
                sys.exit(f"goose C emit failed (exit {p.returncode})")
        finally:
            if os.path.exists(probe_path):
                os.remove(probe_path)

        failed = 0
        for opt in ("-O2", "-O3"):
            out_s = os.path.join(tmp, f"probe_{opt[1:]}.s")
            p = subprocess.run([cc, opt, "-S", f"-I{include_dir}", out_c, "-o", out_s],
                               capture_output=True, text=True)
            if p.returncode != 0:
                sys.stderr.write(p.stdout + p.stderr)
                sys.exit(f"{cc} {opt} -S failed (exit {p.returncode})")

            asm_text = open(out_s, encoding="utf-8", errors="replace").read()
            print(f"--- {cc} {opt} ---")
            for name, allow_loop in PROBES:
                if not check_probe(asm_text, name, allow_loop, args.dump):
                    failed += 1

    if failed:
        sys.exit(1)
    print(f"verify_ct_asm: all {len(PROBES)} probes verified branchless across -O2/-O3 ({cc})")


if __name__ == "__main__":
    main()
