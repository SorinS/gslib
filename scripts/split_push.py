#!/usr/bin/env python3
"""Push a release that scripts/split_tag.py made: gslib first, then each
split repository in split.py's --graph order, `git push origin main
vX.Y.Z` (with -u where main has no upstream), then each --dependents
repository's branch.

    python3 scripts/split_push.py vX.Y.Z [--dependents ../goose-examples.git,...]
                                  [--dest DIR] [--dry-run]

Nothing is pushed until every repository passes: an origin remote and
vX.Y.Z (a dependent: its branch pinning SorinS/gslib at vX.Y.Z) first,
before origin is asked anything; then on origin, no other vX.Y.Z and no
commits that main lacks, and vX.Y.Z at main's tip. A repository whose
main and tag are on origin already is skipped, so a rerun after a failed
push goes on from there. --dry-run makes the same checks, asking origin
with git ls-remote instead of fetching, and prints the commands.
--dest is the directory with the repositories, gslib.git's parent by
default.
"""

import argparse
import os
import sys

from split_tag import (GSLIB, GSLIB_PIN_RES, OWNER, VERSION_RE, die, git, graph, is_repo, rel,
                       rev, run, branch, versions, show)


def pinned_at(repo, ref):
    """The versions of the SorinS/gslib pins in ref's tracked files."""
    rc, out, err = run(["git", "grep", "-l", "-z", "-I", "-e", f"{OWNER}/gslib@v", ref, "--"], repo)
    if rc not in (0, 1):
        die(f"git grep in {rel(repo)}: {err.strip()}")
    seen = set()
    for name in out.split("\0"):
        if name:
            text = show(repo, ref, name[len(ref) + 1:])
            for _, r in GSLIB_PIN_RES:
                seen.update(m.group(2) for m in r.finditer(text))
    return seen


def ls_remote(repo, ref):
    """What ref is on origin, or None."""
    rc, out, err = run(["git", "ls-remote", "origin", ref], repo)
    if rc != 0:
        die(f"git ls-remote origin in {rel(repo)} (nothing pushed): {err.strip()}")
    for line in out.splitlines():
        sha, name = line.split("\t", 1)
        if name == ref:
            return sha
    return None


def is_ancestor(repo, a, b):
    """a is b or an ancestor of it (False too when a is not here: not fetched)."""
    return run(["git", "merge-base", "--is-ancestor", a, b], repo)[0] == 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("version", help="the release, vX.Y.Z")
    ap.add_argument("--dependents", help="comma-separated repositories to push after the split ones")
    ap.add_argument("--dest", default=os.path.dirname(GSLIB), help="the directory with the split repositories")
    ap.add_argument("--dry-run", action="store_true", help="check, print the commands, push nothing")
    args = ap.parse_args()
    tag, dry = args.version, args.dry_run
    if not VERSION_RE.match(tag):
        die(f"{tag}: not a version such as v0.9.5")
    dest = os.path.abspath(args.dest)
    print(f"split_push.py {tag}" + ("  (dry run: nothing is pushed)" if dry else ""), flush=True)

    # (name, path, GitHub name, dependent) in the order to push.
    repos = [(os.path.basename(GSLIB), GSLIB, "gslib", False)]
    repos += [(r + ".git", os.path.join(dest, r + ".git"), r, False) for _, r in graph(tag)]
    repos += [(os.path.basename(d), os.path.abspath(d), None, True)
              for d in (args.dependents or "").split(",") if d]

    # Here: origin, the tag, the pins. Origin is not asked anything until these pass.
    problems, ready = [], []
    for name, path, gh, dependent in repos:
        if not is_repo(path):
            problems.append(f"{name}: not a git repository" if os.path.exists(path) else f"{name}: missing")
            continue
        bad = len(problems)
        if "origin" not in git(["remote"], path).split():
            problems.append(f"{name}: no origin remote" + (
                f" (git -C {rel(path)} remote add origin https://github.com/{OWNER}/{gh}.git)" if gh else ""))
        if dependent:
            ref = branch(path)
            if not ref:
                problems.append(f"{name}: a detached HEAD")
            else:
                seen = pinned_at(path, ref)
                if seen != {tag}:
                    problems.append(f"{name}: {ref} pins gslib at {versions(seen) if seen else 'nothing'}, "
                                    f"not {tag} (split_tag.py --dependents moves them)")
        else:
            ref = "main"
            if not rev(path, "refs/heads/main"):
                problems.append(f"{name}: no main branch")
            if not rev(path, f"refs/tags/{tag}"):
                problems.append(f"{name}: no tag {tag} (split_tag.py {tag} makes it)")
        if len(problems) == bad:
            ready.append((name, path, ref, dependent))
    if problems:
        die("nothing pushed:\n  " + "\n  ".join(problems))

    # Origin: what is there already, and whether main only moves forward.
    # plan: (name, path, the push's arguments, or None and what origin has already)
    plan = []
    for name, path, ref, dependent in ready:
        local = rev(path, f"refs/heads/{ref}^{{commit}}")
        if dry:
            there = ls_remote(path, f"refs/heads/{ref}")
        else:
            rc, _, err = run(["git", "fetch", "-q", "--no-tags", "origin"], path)
            if rc != 0:
                die(f"git fetch origin in {rel(path)} (nothing pushed): {err.strip()}")
            there = rev(path, f"refs/remotes/origin/{ref}^{{commit}}")
        tag_there = None if dependent else ls_remote(path, f"refs/tags/{tag}")
        tag_here = None if dependent else rev(path, f"refs/tags/{tag}")
        if tag_there and tag_there != tag_here:
            problems.append(f"{name}: origin has another {tag} ({tag_there[:7]}; here {tag_here[:7]})")
            continue
        if there and is_ancestor(path, local, there) and tag_there == tag_here:
            plan.append((name, path, None, ref if dependent else f"main and {tag}"))
            continue
        if not dependent:
            at = rev(path, f"refs/tags/{tag}^{{commit}}")
            if at != local:
                problems.append(f"{name}: {tag} is at {at[:7]}, main at {local[:7]}")
                continue
        if there and not is_ancestor(path, there, local):
            problems.append(f"{name}: origin's {ref} ({there[:7]}) has commits that {ref} lacks"
                            + (" (or is not fetched)" if dry else ""))
            continue
        up = rev(path, f"{ref}@{{upstream}}")
        plan.append((name, path, ["push", *([] if up else ["-u"]), "origin", ref, *([] if dependent else [tag])], None))
    if problems:
        die("nothing pushed:\n  " + "\n  ".join(problems))

    pushed, skipped = [], 0
    for name, path, cmd, there in plan:
        if cmd is None:
            print(f"# {name}: {there} on origin already")
            skipped += 1
            continue
        print(f"git -C {rel(path)} {' '.join(cmd)}", flush=True)
        if dry:
            continue
        rc, out, err = run(["git", *cmd], path)
        if rc != 0:
            die(f"{name}: push failed: {(err or out).strip()}\n"
                f"pushed before it: {', '.join(pushed) or 'nothing'}; a rerun skips what origin has")
        for line in (err + out).strip().splitlines():
            print("   " + line)
        pushed.append(name)
    if not dry:
        print(f"pushed {len(pushed)}; {skipped} on origin already")


if __name__ == "__main__":
    main()
