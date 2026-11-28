"""Every primitive's speed against Rust, OpenSSL and Go on this machine.

Runs examples/bignum/speed.goose twice, as it is and with --soft (the software
AES, GHASH and SHA whatever the CPU has), then the Rust, OpenSSL and Go
figures for the same operations on the same inputs, and prints one
Markdown table with four ratios (above 1 is Goose faster):

- Goose --soft / RustCrypto without the CPU's crypto instructions or SIMD
  (tools/rustbench, software build): software against software;
- Goose / the fastest Rust: RustCrypto with them, ring and aws-lc-rs
  (BoringSSL's and AWS-LC's assembly), whichever is fastest;
- Goose / OpenSSL (`openssl speed`, its assembly and the CPU's
  instructions; see speed_vs_openssl.py);
- Goose / Go (tools/gobench: the standard library, x/crypto for BLAKE2,
  ChaCha20, scrypt and Argon2).

    python3 scripts/speed_compare.py [--goose PATH] [--cc CC] [--seconds S] [prefix]

The openssl and go found on PATH are the ones measured.
"""

import argparse
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import speed_vs_openssl  # noqa: E402
import speed_vs_rust  # noqa: E402

ROOT = speed_vs_rust.ROOT
GOBENCH = os.path.join(ROOT, "tools", "gobench")


def go(secs, prefix, tmp):
    exe = os.path.join(tmp, "gobench")
    subprocess.run(["go", "build", "-o", exe, "."], cwd=GOBENCH, check=True)
    out = subprocess.run([exe, "--seconds", str(secs), prefix], check=True, capture_output=True, text=True).stdout
    return {name: value for name, value, _ in speed_vs_rust.figures(out)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--goose", default=os.path.join(ROOT, "..", "..", "..", "goose.git", "build", "goose"))
    ap.add_argument("--seconds", type=float, default=1)
    ap.add_argument("--cc", default="",
                    help="the C compiler goose builds with (its --cc: a name or a path)")
    ap.add_argument("prefix", nargs="?", default="")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        exe = os.path.join(tmp, "speed")
        subprocess.run([args.goose, "build"] + (["--cc", args.cc] if args.cc else [])
                       + ["-o", exe, os.path.join(ROOT, "..", "..", "examples", "bignum", "speed.goose")], check=True, capture_output=True)
        goose = speed_vs_rust.figures(subprocess.run([exe, args.prefix], check=True, capture_output=True,
                                                     text=True).stdout)
        gsoft = {n: v for n, v, _ in speed_vs_rust.figures(
            subprocess.run([exe, "--soft", args.prefix], check=True, capture_output=True, text=True).stdout)}
        golang = go(args.seconds, args.prefix, tmp)
    soft = speed_vs_rust.rust("soft", speed_vs_rust.SOFT, args.seconds, args.prefix)
    hw = speed_vs_rust.rust("hw", speed_vs_rust.HW, args.seconds, args.prefix)
    fast = [("RustCrypto", hw)] + [(lib, speed_vs_rust.rust_fast(lib, args.seconds, args.prefix))
                                   for lib in ("ring", "aws-lc-rs")]
    speed_vs_openssl.SECS = args.seconds
    ours = {g[0] for g in goose}
    ossl = speed_vs_openssl.openssl_figures(lambda n: any(o.startswith(n) or n.startswith(o) for o in ours))
    ver = lambda cmd, i: subprocess.run(cmd, capture_output=True, text=True).stdout.split()[i]
    rustc, openssl, golang_v = ver(["rustc", "--version"], 1), ver(["openssl", "version"], 1), ver(["go", "version"], 2)
    print(f"| Operation | Goose | Goose, software | RustCrypto {rustc}, software | Fastest Rust | by "
          f"| OpenSSL {openssl} | {golang_v} "
          f"| Goose sw / Rust sw | Goose / fastest Rust | Goose / OpenSSL | Goose / Go |")
    print("|---|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|")
    for name, value, unit in goose:
        fmt = (lambda v: f"{v:,.0f} {unit}") if unit == "op/s" and value >= 100 else (lambda v: f"{v:,.1f} {unit}")
        cell = lambda v: fmt(v) if v else "-"
        ratio = lambda a, b: f"{a / b:.2f}" if a and b else "-"
        gs = gsoft.get(name)
        got = [(t[name], lib) for lib, t in fast if t.get(name)]
        f, by = max(got) if got else (None, "")
        s, o, g = soft.get(name), ossl.get(name), golang.get(name)
        print(f"| {name} | {fmt(value)} | {cell(gs)} | {cell(s)} | {cell(f)} | {by} | {cell(o)} | {cell(g)} "
              f"| {ratio(gs, s)} | {ratio(value, f)} | {ratio(value, o)} | {ratio(value, g)} |")


if __name__ == "__main__":
    main()
