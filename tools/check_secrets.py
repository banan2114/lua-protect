#!/usr/bin/env python3
"""Refuse to commit a secret that is already in the working tree.

`native/secret.key` is ignored, so it cannot leak by accident -- but the whole
point of `server/secret.key` is that someone copies the module key next to the
backend, and a copy is exactly the file nobody ignores. This check is meant to
run before a commit (a git hook) and to fail loudly.

It is deliberately about *this* repo's secrets, not a generic scanner: a file
matches when it is 32 bytes and sits at a path that means "activation key", or
when it is a lease cache / activation store (machine ids and issued leases).

    python3 tools/check_secrets.py            # scan the working tree
    git diff --cached --name-only | python3 tools/check_secrets.py --staged

Exit code 0 means clean, 1 means something that must not be committed.
"""

import os
import subprocess
import sys

# Paths that hold a key or a per-machine artefact, wherever they are copied to.
SECRET_NAMES = {"secret.key", "activate.key", "master.key"}
SECRET_SUFFIXES = (".key",)


def is_secret_path(path: str) -> bool:
    base = os.path.basename(path)
    if base in SECRET_NAMES:
        return True
    if base.endswith(SECRET_SUFFIXES) and not base.startswith("."):
        return True
    return False


def looks_like_key(path: str) -> bool:
    """A 32-byte file next to a key-shaped name: the module's own secret format."""
    try:
        if os.path.getsize(path) != 32:
            return False
        with open(path, "rb") as handle:
            return bool(handle.read())
    except OSError:
        return False


# Paths that are *meant* to exist on a developer's disk: the module key every
# build reads. They are in .gitignore, so they cannot be committed -- scanning
# the tree and shouting about them would train everyone to ignore the tool.
EXPECTED_LOCAL = {"native/secret.key"}


def tracked(paths):
    hard, soft = [], []
    for path in paths:
        if not os.path.exists(path):
            continue
        if is_secret_path(path):
            (soft if path in EXPECTED_LOCAL else hard).append(
                (path, "the name says it is a key"))
        elif looks_like_key(path) and "secret" in os.path.basename(path):
            (soft if path in EXPECTED_LOCAL else hard).append(
                (path, "32 bytes, key-shaped name"))
    return hard, soft


def committed_paths():
    """Everything git tracks: the check CI can run, and the one that matters."""
    out = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=False)
    return [line for line in out.stdout.splitlines() if line.strip()]


def staged_paths():
    out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
                         capture_output=True, text=True, check=False)
    return [line for line in out.stdout.splitlines() if line.strip()]


def walk(root="."):
    skip = {".git", "node_modules", "__pycache__", "builds", "out"}
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for name in files:
            yield os.path.relpath(os.path.join(base, name), root)


def main(argv):
    staged = "--staged" in argv
    if "--tracked" in argv:
        # CI mode: the tree is a fresh clone, so the index proves nothing. What
        # matters is whether a key ever got into a commit.
        hard, soft = tracked(committed_paths())
    elif staged:
        # Only files that would actually enter the index. This is the mode a
        # pre-commit hook runs, and the only one that can say "no".
        candidates = [p for p in staged_paths() if not p.endswith((".lua", ".md", ".py"))]
        hard, soft = tracked(candidates)
    else:
        # A working-tree scan is advice: native/secret.key is supposed to be
        # there, and a copy elsewhere is a mistake worth naming, not a reason to
        # fail a build that has nothing to do with it.
        hard, soft = tracked(list(walk()))
    for path, why in soft:
        print("check_secrets: note: %s (%s) -- a local key, ignored by git, "
              "never commit it" % (path, why), file=sys.stderr)
    if not hard:
        return 0
    for path, why in hard:
        print("check_secrets: %s (%s)" % (path, why), file=sys.stderr)
    print("check_secrets: refusing -- a key belongs in a secret store, not in a commit.\n"
          "  A copy that exists only on this disk is fine; staging it is not.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
