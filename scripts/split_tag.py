#!/usr/bin/env python3
"""Release gslib at a version and carry it into the split repositories.

    python3 scripts/split_tag.py vX.Y.Z [--goose PATH] [--native] [--no-tests]
                                 [--no-split-tests] [--quick | --full]
                                 [--dependents ../goose-examples.git,...]
                                 [--dest DIR] [--dry-run]

Run from gslib's top. It pushes nothing: scripts/split_push.py does, and
the last line printed says how. The steps:

1. Preflight, before anything changes. gslib and every repository in
   split.py's table must be on main with no tracked changes; untracked
   files are allowed, and never staged. A repository is new (missing:
   split.py makes it with git init), done (vX.Y.Z is its tag at HEAD:
   skipped) or to do (no vX.Y.Z); vX.Y.Z anywhere else stops it, as a tag
   is never moved. Every problem found is listed.
2. gslib's pins to vX.Y.Z: "SorinS/gslib@v..." and "SorinS/<repo>@v..."
   wherever they are, the README's "use v... or a later one" and split.py's
   usage line. No other version string is touched.
3. gslib's tests: scripts/run_all.py (--no-tests skips them).
4. The split repositories' tests, before anything is tagged: split.py
   --mode local into a temporary directory, then in each repository
   `goose check` of every root file, one that declares the repository's
   package (--quick, the default), or its scripts/run_tests.py (--full).
   --no-split-tests skips them.
5. gslib's commit of the pins, "Version vX.Y.Z", and its tag, annotated
   "Version vX.Y.Z"; nothing when vX.Y.Z is gslib's tag at HEAD already.
6. Each repository in split.py's --graph order: split.py --mode pinned
   --tag vX.Y.Z --only <lib>, a commit of what it changed, "Version
   vX.Y.Z" (none when it changed nothing), and the tag.
7. --dependents, other repositories pinning SorinS/gslib: those pins to
   vX.Y.Z, committed on their own as "Version vX.Y.Z", whatever else is
   uncommitted there.

The compiler is --goose, else $GOOSE, else `goose` on PATH, else
../goose.git/build/goose beside gslib.git. --dest is the directory with
the repositories, gslib.git's parent by default. --dry-run says what each
step would do, and any problems (exit status 1 then), and changes nothing.

A rerun after a failure goes on from where it stopped: a repository
already tagged is skipped, one with nothing new is only tagged, and what
the failed run left uncommitted (gslib's pins, a repository's sync) is
taken as its own when it is exactly that.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

GSLIB = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
SPLIT = os.path.join(GSLIB, "scripts", "split.py")
OWNER = "SorinS"                       # split.py's: the pins' GitHub owner
VERSION_RE = re.compile(r"v(\d+)\.(\d+)\.(\d+)$")
# A version in a pin, and not the start of a longer one (v0.9.41, v0.9.4.1, v0.9.4-rc1).
PIN_V = r"(v\d+\.\d+\.\d+)(?![\w-]|\.\d)"
# Lines that may hold a pin, for git grep to find the files.
PIN_GREP = r"@v[0-9]|use[[:space:]]+v[0-9]|--tag[[:space:]]+v[0-9]"


def die(msg):
    sys.exit(f"{os.path.basename(sys.argv[0])}: {msg}")


def rel(path):
    """A path as the commands printed give it: from the current directory."""
    return os.path.relpath(path)


def run(cmd, cwd, input=None):
    p = subprocess.run(cmd, cwd=cwd, input=input, capture_output=True,
                       encoding="utf-8", errors="surrogateescape")
    return p.returncode, p.stdout, p.stderr


def git(args, cwd, check=True, input=None):
    rc, out, err = run(["git", *args], cwd, input)
    if check and rc != 0:
        die(f"git {' '.join(args)} in {rel(cwd)}: {err.strip()}")
    return out


def rev(repo, ref):
    """The object ref names in repo, or None."""
    return git(["rev-parse", "-q", "--verify", ref], repo, check=False).strip() or None


def branch(repo):
    return git(["symbolic-ref", "--short", "-q", "HEAD"], repo, check=False).strip() or None


def is_repo(path):
    """A git repository's top (not a directory inside one)."""
    if not os.path.isdir(path):
        return False
    rc, out, _ = run(["git", "rev-parse", "--show-toplevel"], path)
    return rc == 0 and os.path.realpath(out.strip()) == os.path.realpath(path)


def changes(repo):
    """Tracked paths with changes, staged or not: {path: git status's two letters}."""
    out, fields = {}, git(["status", "--porcelain=v1", "-z", "--untracked-files=no"], repo).split("\0")
    i = 0
    while i < len(fields):
        if fields[i]:
            out[fields[i][3:]] = fields[i][:2]
            if fields[i][0] in "RC":            # a rename's source follows
                i += 1
        i += 1
    return out


def untracked(repo):
    """Untracked files that are not ignored."""
    return {p for p in git(["ls-files", "-z", "--others", "--exclude-standard"], repo).split("\0") if p}


def kept_out(repo, made):
    """The untracked files that are not split.py's, as git status shows them
    (a directory with only untracked files as one "dir/")."""
    files = untracked(repo) - made
    shown = [f[3:] for f in git(["status", "--porcelain=v1", "-z"], repo).split("\0") if f.startswith("?? ")]
    return [e for e in shown if (any(f.startswith(e) for f in files) if e.endswith("/") else e in files)]


def read(repo, path):
    with open(os.path.join(repo, path), "rb") as f:
        return f.read().decode("utf-8", "surrogateescape")


def write(repo, path, text):
    with open(os.path.join(repo, path), "wb") as f:
        f.write(text.encode("utf-8", "surrogateescape"))


def show(repo, rev_, path):
    p = subprocess.run(["git", "show", f"{rev_}:{path}"], cwd=repo, capture_output=True)
    if p.returncode != 0:
        die(f"git show {rev_}:{path} in {rel(repo)}: {p.stderr.decode(errors='replace').strip()}")
    return p.stdout.decode("utf-8", "surrogateescape")


def vkey(v):
    return tuple(int(x) for x in VERSION_RE.match(v).groups())


def n(count, word):
    return f"{count} {word}" + ("" if count == 1 else "s")


def versions(vs):
    return " and ".join(sorted(vs, key=vkey))


# --------------------------------------------------------------------------
# split.py
# --------------------------------------------------------------------------

def split_py(args):
    rc, out, err = run([sys.executable, SPLIT, *args], GSLIB)
    if rc != 0:
        die(f"split.py {' '.join(args)}:\n{(out + err).strip()}")
    return out


def graph(tag):
    """[(library, repository)] in split.py --graph's order: each after what it needs."""
    out = split_py(["--graph", "--tag", tag])
    lib = {r: l for l, r in re.findall(r"^(\w+)\s+(\S+)\.git\s+needs\b", out, re.M)}
    m = re.search(r"^tag and push in this order: (.+)$", out, re.M)
    if not m or any(r not in lib for r in m.group(1).split(", ")):
        die("split.py --graph: no order found in what it printed")
    return [(lib[r], r) for r in m.group(1).split(", ")]


def split_report(out):
    """split.py's report -> {repository: {"lines": [...], "added": [...], "changed": [...], "deleted": [...]}}."""
    rep, cur = {}, None
    for line in out.splitlines():
        m = re.match(r"== (\S+)\.git \(", line)
        if m:
            cur = rep[m.group(1)] = {"lines": [], "added": [], "changed": [], "deleted": []}
            continue
        if cur is not None and not line.startswith("(dry run"):
            cur["lines"].append(line)
            m = re.match(r"\s+(added|changed|deleted) \d+: (.*)$", line)
            if m:
                cur[m.group(1)] = m.group(2).split(", ")
    return rep


def produced(tag):
    """Repository -> every path split.py writes there: into a directory with
    no repositories yet, a dry run lists them all as added."""
    with tempfile.TemporaryDirectory(prefix="split_tag-") as tmp:
        out = split_py(["--dry-run", "--mode", "pinned", "--tag", tag, "--dest", os.path.join(tmp, "none")])
    return {r: set(v["added"]) for r, v in split_report(out).items()}


# --------------------------------------------------------------------------
# Pins
# --------------------------------------------------------------------------

def pin_res(repos):
    """(the one file it applies to, or None for any; regex) for each kind of
    pin: group 1 is the text before the version, group 2 the version."""
    names = "|".join(re.escape(n) for n in ["gslib", *repos])
    return [
        (None, re.compile(rf"(\b{OWNER}/(?:{names})@){PIN_V}")),
        (None, re.compile(rf"(\buse\s+){PIN_V}(?=\s+or\s+a\s+later\s+one\b)")),
        ("scripts/split.py", re.compile(rf"(\[--tag\s+){PIN_V}(?=\])")),
    ]


# A dependent's pins: gslib's only.
GSLIB_PIN_RES = [(None, re.compile(rf"(\b{OWNER}/gslib@){PIN_V}"))]


def pin_files(repo, res, tag):
    """Pins in repo's tracked files at HEAD: ({path: (text, text with the pins
    at tag)} for the files where that differs, the versions seen)."""
    rc, out, err = run(["git", "grep", "-l", "-z", "-I", "-E", "-e", PIN_GREP, "HEAD", "--"], repo)
    if rc not in (0, 1):
        die(f"git grep in {rel(repo)}: {err.strip()}")
    files, seen = {}, set()
    for name in out.split("\0"):
        if not name:
            continue
        path = name[len("HEAD:"):]
        text = new = show(repo, "HEAD", path)
        for only, r in res:
            if only in (None, path):
                seen.update(m.group(2) for m in r.finditer(text))
                new = r.sub(lambda m: m.group(1) + tag, new)
        if new != text:
            files[path] = (text, new)
    return files, seen


def own_bump(repo, files, ch):
    """The changed paths that are exactly the pin bump: what an earlier run left."""
    return {p for p, st in ch.items()
            if p in files and set(st) <= {"M", " "} and read(repo, p) == files[p][1]}


def count_pins(files, res, tag):
    total = 0
    for path, (text, _) in files.items():
        for only, r in res:
            if only in (None, path):
                total += sum(1 for m in r.finditer(text) if m.group(2) != tag)
    return total


# --------------------------------------------------------------------------
# Preflight
# --------------------------------------------------------------------------

def check_gslib(tag, res, problems):
    """gslib: {"state": "tagged" (tag at HEAD) or "todo", "files": pin files, ...}; None when it cannot go on."""
    name = os.path.basename(GSLIB)
    b = branch(GSLIB)
    if b != "main":
        problems.append(f"{name}: on {b or 'a detached HEAD'}, not main")
    head, t = rev(GSLIB, "HEAD^{commit}"), rev(GSLIB, f"refs/tags/{tag}^{{commit}}")
    files, seen = pin_files(GSLIB, res, tag)
    ch = changes(GSLIB)
    g = {"name": name, "files": files, "seen": seen, "own": set()}
    if t and t != head:
        problems.append(f"{name}: {tag} is at {t[:7]}, not HEAD ({head[:7]}); a tag is never moved")
        return None
    if t:
        g["state"] = "tagged"
        if files:
            problems.append(f"{name}: {tag} is at HEAD, but pins there are at {versions(seen - {tag})}")
        if ch:
            problems.append(f"{name}: tracked changes: {', '.join(sorted(ch))}")
        return g
    g["state"] = "todo"
    newer = {v for v in seen if vkey(v) > vkey(tag)}
    if newer:
        problems.append(f"{name}: pins at {versions(newer)}, later than {tag}")
    g["own"] = own_bump(GSLIB, files, ch)
    other = sorted(set(ch) - g["own"])
    if other:
        problems.append(f"{name}: tracked changes: {', '.join(other)}")
    return g


def check_repo(repo, path, tag, made, problems):
    """A split repository: {"state": "new", "tagged" or "todo", ...}; None when it cannot go on."""
    name = repo + ".git"
    if not os.path.exists(path):
        return {"state": "new", "changes": {}, "untracked": []}
    if not is_repo(path):
        problems.append(f"{name}: there, but not a git repository")
        return None
    b = branch(path)
    if b != "main":
        problems.append(f"{name}: on {b or 'a detached HEAD'}, not main")
    head, t = rev(path, "HEAD^{commit}"), rev(path, f"refs/tags/{tag}^{{commit}}")
    if t and t != head:
        problems.append(f"{name}: {tag} is at {t[:7]}, not HEAD ({head[:7] if head else 'no commit'}); "
                        "a tag is never moved")
        return None
    st = {"state": "tagged" if t else "todo", "changes": changes(path), "untracked": kept_out(path, made)}
    if t and st["changes"]:
        problems.append(f"{name}: tracked changes: {', '.join(sorted(st['changes']))}")
    return st


def check_leftovers(states, order, tag, dest, made, problems):
    """Split repositories with tracked changes: fine when they are exactly what
    split.py writes for this tag (a run that failed before committing), else a problem."""
    dirty = [(l, r) for l, r in order if states[r] and states[r]["state"] == "todo" and states[r]["changes"]]
    if not dirty:
        return
    rep = split_report(split_py(["--dry-run", "--mode", "pinned", "--tag", tag, "--dest", dest,
                                 "--only", ",".join(l for l, _ in dirty)]))
    for _, r in dirty:
        st, ch = states[r], states[r]["changes"]
        synced = not any(rep[r][k] for k in ("added", "changed", "deleted"))
        if synced and all(s.strip() in ("M", "MM", "A", "AM") and p in made[r] for p, s in ch.items()):
            st["leftover"] = True
        else:
            problems.append(f"{r}.git: tracked changes: {', '.join(sorted(ch))}")


def check_dependent(path, tag, problems):
    name = os.path.basename(path)
    if not is_repo(path):
        problems.append(f"{name}: not a git repository" if os.path.exists(path) else f"{name}: missing")
        return None
    if not rev(path, "HEAD^{commit}"):
        problems.append(f"{name}: no commit yet")
        return None
    if not branch(path):
        problems.append(f"{name}: a detached HEAD")
    files, seen = pin_files(path, GSLIB_PIN_RES, tag)
    newer = {v for v in seen if vkey(v) > vkey(tag)}
    if newer:
        problems.append(f"{name}: pins at {versions(newer)}, later than {tag}")
    ch = changes(path)
    own = own_bump(path, files, ch)
    busy = sorted(p for p in files if p in ch and p not in own)
    if busy:
        problems.append(f"{name}: uncommitted changes in files with pins to bump: {', '.join(busy)}")
    return {"name": name, "path": path, "files": files, "seen": seen, "own": own}


def find_goose(arg):
    if arg:
        return os.path.abspath(arg) if os.path.isfile(arg) else None
    for cand in [os.environ.get("GOOSE"), shutil.which("goose"),
                 os.path.join(os.path.dirname(GSLIB), "goose.git", "build", "goose")]:
        if cand and os.path.isfile(cand):
            return os.path.abspath(cand)
    return None


# --------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------

def root_files(repo_dir, lib):
    """The files that declare the repository's package: its tests, tools and
    examples. A library's own modules (its entry file too) are not roots."""
    decl = re.compile(rf'^\s*import\s+{re.escape(lib)}\s+from\s+"[^"]*"\s*;', re.M)
    out = []
    for d, dirs, files in os.walk(repo_dir):
        dirs[:] = sorted(x for x in dirs if x != ".git")
        for f in sorted(files):
            p = os.path.join(d, f)
            if f.endswith(".goose") and decl.search(read(d, f)):
                out.append(os.path.relpath(p, repo_dir))
    return out


def split_tests(order, tag, goose, full, native):
    """split.py --mode local into a temporary directory, then each repository's
    roots checked or its tests run. The names of those that failed."""
    tmp = tempfile.mkdtemp(prefix="split_tag-")
    split_py(["--mode", "local", "--tag", tag, "--dest", tmp])
    bad = []
    for lib, repo in order:
        d, t0 = os.path.join(tmp, repo + ".git"), time.time()
        if full:
            rc, out, err = run([sys.executable, os.path.join("scripts", "run_tests.py"), "--goose", goose,
                                *(["--native"] if native else [])], d)
            out += err
            m = re.search(r"(\d+) passed, (\d+) failed", out)
            ok = rc == 0 and m is not None
            what = f"{m.group(1):>4} passed, {m.group(2)} failed" if m else f"exit status {rc}"
            shown = [l for l in out.splitlines() if l.startswith("FAIL") or "error" in l]
            if not ok and (not m or not shown):
                shown = out.strip().splitlines()[-8:]
        else:
            roots, shown = root_files(d, lib), []
            for f in roots:
                rc, out, err = run([goose, "check", f], d)
                if rc != 0:
                    shown.append(f"FAIL {f}: " + ((err or out).strip().splitlines() or [f"exit status {rc}"])[-1])
            ok = not shown
            what = f"{len(roots):>4} roots checked, {len(shown)} failed"
        print(f"{'ok  ' if ok else 'FAIL'}  {repo:16} {what}  ({time.time() - t0:.0f} s)", flush=True)
        if not ok:
            bad.append(repo)
            for line in shown:
                print("      " + line)
    if bad:
        print(f"   the split stays in {tmp}")
    else:
        shutil.rmtree(tmp)
    return bad


# --------------------------------------------------------------------------
# Committing
# --------------------------------------------------------------------------

def stage(repo, keep_out):
    """What `git add -A` stages, less the untracked paths in keep_out, which
    are not even read (bigmongoose keeps 780 MB of Rust builds untracked)."""
    git(["add", "-u"], repo)
    new = sorted(untracked(repo) - keep_out)
    if new:
        git(["--literal-pathspecs", "add", "--pathspec-from-file=-", "--pathspec-file-nul"], repo,
            input="\0".join(new))


def staged(repo):
    return run(["git", "diff", "--cached", "--quiet"], repo)[0] != 0


def commit(repo, msg, paths=None):
    """A commit of what is staged, or with paths, of only those files as they are."""
    rc, out, err = run(["git", "commit", "-q", "-m", msg, *(["--", *paths] if paths else [])], repo)
    if rc != 0:
        die(f"git commit in {rel(repo)} failed: {(err or out).strip()}\n"
            "What it was to commit stays there uncommitted, and a rerun takes it up.")
    return rev(repo, "HEAD")[:7]


def tag_head(repo, tag):
    git(["tag", "-a", tag, "-m", f"Version {tag}"], repo)


# --------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("version", help="the release, vX.Y.Z")
    ap.add_argument("--goose", help="the compiler")
    ap.add_argument("--native", action="store_true", help="tests also built with the C compiler")
    ap.add_argument("--no-tests", action="store_true", help="skip gslib's tests")
    ap.add_argument("--no-split-tests", action="store_true", help="skip the split repositories' tests")
    how = ap.add_mutually_exclusive_group()
    how.add_argument("--quick", dest="full", action="store_false",
                     help="split tests: goose check each root file (the default)")
    how.add_argument("--full", dest="full", action="store_true",
                     help="split tests: each repository's scripts/run_tests.py")
    ap.set_defaults(full=False)
    ap.add_argument("--dependents", help="comma-separated repositories whose SorinS/gslib pins follow")
    ap.add_argument("--dest", default=os.path.dirname(GSLIB), help="the directory with the split repositories")
    ap.add_argument("--dry-run", action="store_true", help="say what would be done, and do nothing")
    args = ap.parse_args()
    tag, dry = args.version, args.dry_run
    if not VERSION_RE.match(tag):
        die(f"{tag}: not a version such as v0.9.5")
    dest = os.path.abspath(args.dest)
    deps = [os.path.abspath(d) for d in (args.dependents or "").split(",") if d]
    would = "would " if dry else ""
    print(f"split_tag.py {tag}" + ("  (dry run: nothing is changed)" if dry else ""), flush=True)

    # 1. Preflight: every check, then stop on any problem.
    order = graph(tag)
    res = pin_res([r for _, r in order])
    made = produced(tag)
    problems = []
    g = check_gslib(tag, res, problems)
    states = {r: check_repo(r, os.path.join(dest, r + ".git"), tag, made[r], problems) for _, r in order}
    check_leftovers(states, order, tag, dest, made, problems)
    ours = {os.path.realpath(GSLIB)} | {os.path.realpath(os.path.join(dest, r + ".git")) for _, r in order}
    for d in deps:
        if os.path.realpath(d) in ours:
            problems.append(f"{os.path.basename(d)}: gslib or a split repository, not a dependent")
    dstates = [check_dependent(d, tag, problems) for d in deps]
    tests = not args.no_tests or not args.no_split_tests
    goose = find_goose(args.goose) if tests else None
    if tests and not goose:
        problems.append(f"--goose {args.goose}: no such file" if args.goose else
                        "no goose compiler: pass --goose, set GOOSE, or skip the tests")

    print("== preflight")
    if g is None:
        print(f"   {os.path.basename(GSLIB):18} see the problems")
    elif g["state"] == "tagged":
        print(f"   {g['name']:18} {tag} at HEAD already: nothing to commit or tag")
    elif g["files"]:
        print(f"   {g['name']:18} {n(count_pins(g['files'], res, tag), 'pin')} at {versions(g['seen'] - {tag})} "
              f"in {n(len(g['files']), 'file')} to {tag}, then commit and tag"
              + (" (bumped already by an earlier run)" if g["own"] else ""))
    else:
        print(f"   {g['name']:18} pins at {tag} already: to tag")
    for _, r in order:
        st = states[r]
        if st is None:
            what = "see the problems"
        elif st["state"] == "new":
            what = "new: split.py makes it (git init), then commit and tag"
        elif st["state"] == "tagged":
            what = f"{tag} at HEAD already: skipped"
        else:
            what = "to sync, commit what changed, and tag"
            if st.get("leftover"):
                what += "; an earlier run's sync is there uncommitted"
        if st and st["untracked"]:
            what += f"; untracked, never staged: {', '.join(st['untracked'])}"
        print(f"   {r + '.git':18} {what}")
    for d in dstates:
        if d:
            print(f"   {d['name']:18} " + (f"{n(count_pins(d['files'], GSLIB_PIN_RES, tag), 'gslib pin')} in "
                                           f"{n(len(d['files']), 'file')} to {tag}, then commit them"
                                           if d["files"] else
                                           f"gslib pins at {tag} already" if d["seen"] else "no gslib pins"))
    if problems:
        # In the order of the lines above.
        at = {name: i for i, name in enumerate([os.path.basename(GSLIB)] + [r + ".git" for _, r in order]
                                               + [os.path.basename(d) for d in deps])}
        problems.sort(key=lambda p: at.get(p.split(":")[0], len(at)))
        print("   problems:")
        for p in problems:
            print("     " + p)
        if not dry:
            die("stopped before changing anything")
        print("   (a real run stops here)")

    # 2. gslib's pins.
    print("== pins")
    if g is None:
        print("   skipped: see the problems")
    elif g["state"] == "todo" and g["files"]:
        for p, (_, new) in sorted(g["files"].items()):
            if not dry and read(GSLIB, p) != new:
                write(GSLIB, p, new)
        print(f"   {'would bump' if dry else 'bumped'} {n(count_pins(g['files'], res, tag), 'pin')} in "
              f"{n(len(g['files']), 'file')}: {', '.join(sorted(g['files']))}")
    else:
        print(f"   at {tag} already")

    # 3. gslib's tests.
    print("== gslib's tests", flush=True)
    cmd = [sys.executable, os.path.join("scripts", "run_all.py"), "--goose", goose or "GOOSE",
           *(["--native"] if args.native else [])]
    if args.no_tests:
        print("   skipped (--no-tests)")
    elif dry:
        print("   would run: " + " ".join(cmd[1:]))
    elif subprocess.run(cmd, cwd=GSLIB).returncode != 0:
        die("gslib's tests failed: nothing is committed or tagged (the bumped pins stay; a rerun takes them)")

    # 4. The split repositories' tests.
    print("== split tests", flush=True)
    if args.no_split_tests:
        print("   skipped (--no-split-tests)")
    elif dry:
        print(f"   would run split.py --mode local into a temporary directory, then in each repository "
              + ("scripts/run_tests.py" if args.full else "goose check of its root files"))
    else:
        bad = split_tests(order, tag, goose, args.full, args.native)
        if bad:
            die(f"split tests failed in {', '.join(bad)}: nothing is committed or tagged "
                "(gslib's bumped pins stay; a rerun takes them)")

    # 5. gslib's commit and tag.
    print(f"== {os.path.basename(GSLIB)}")
    if g is None:
        print("   skipped: see the problems")
    elif g["state"] == "tagged":
        print(f"   {tag} at HEAD already")
    else:
        if g["files"]:
            if dry:
                print(f"   would commit {n(len(g['files']), 'file')}: Version {tag}")
            else:
                print(f"   committed {commit(GSLIB, f'Version {tag}', sorted(g['files']))}: Version {tag}")
        else:
            print("   nothing to commit")
        if not dry:
            tag_head(GSLIB, tag)
        print(f"   {would}tag {tag}" if dry else f"   tagged {tag}")

    # 6. Each repository: sync, commit, tag.
    for lib, r in order:
        st, path = states[r], os.path.join(dest, r + ".git")
        print(f"== {r}.git ({lib})", flush=True)
        if st is None:
            print("   skipped: see the problems")
            continue
        if st["state"] == "tagged":
            print(f"   {tag} at HEAD already")
            continue
        before = untracked(path) if st["state"] == "todo" else set()
        rep = split_report(split_py(["--mode", "pinned", "--tag", tag, "--dest", dest, "--only", lib]
                                    + (["--dry-run"] if dry else [])))[r]
        for line in rep["lines"]:
            print(line)
        if dry:
            changed = st["state"] == "new" or st.get("leftover") or any(rep[k] for k in ("added", "changed", "deleted"))
            print(f"   would commit: Version {tag}" if changed else "   nothing to commit")
            print(f"   would tag {tag}")
            continue
        # The files untracked before the sync stay out, but for those the sync writes.
        stage(path, before - made[r])
        missing = made[r] - set(git(["ls-files", "-z"], path).split("\0"))
        if missing:
            die(f"{r}.git: split.py wrote files git does not stage (its .gitignore?): {', '.join(sorted(missing))}")
        if staged(path):
            print(f"   committed {commit(path, f'Version {tag}')}: Version {tag}")
        else:
            print("   nothing to commit")
        tag_head(path, tag)
        print(f"   tagged {tag}")

    # 7. Dependents: their gslib pins.
    for d in dstates:
        if d is None:
            continue
        print(f"== {d['name']}")
        if not d["files"]:
            print(f"   gslib pins at {tag} already" if d["seen"] else "   no gslib pins")
            continue
        for p, (_, new) in sorted(d["files"].items()):
            if not dry and read(d["path"], p) != new:
                write(d["path"], p, new)
        if dry:
            print(f"   would bump {n(count_pins(d['files'], GSLIB_PIN_RES, tag), 'pin')} and commit "
                  f"{', '.join(sorted(d['files']))}: Version {tag}")
        else:
            print(f"   committed {commit(d['path'], f'Version {tag}', sorted(d['files']))} "
                  f"({', '.join(sorted(d['files']))}): Version {tag}")

    hint = f"python3 {rel(os.path.join(GSLIB, 'scripts', 'split_push.py'))} {tag}"
    if dest != os.path.dirname(GSLIB):
        hint += f" --dest {rel(dest)}"
    if deps:
        hint += " --dependents " + ",".join(rel(d) for d in deps)
    print(f"next, to push it: {hint}" + (" --dry-run" if dry else ""))
    if problems:
        sys.exit(1)


if __name__ == "__main__":
    main()
