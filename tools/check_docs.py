#!/usr/bin/env python3
"""Check every relative markdown link in the repository resolves.

Usage: python3 tools/check_docs.py    (or: make docs)

Exits non-zero and names each broken target. Absolute URLs are skipped: the
point of the check is that a file we own is still where we say it is, not that
the internet is up.
"""
import glob
import os
import re
import sys

LINK = re.compile(r"\]\(([^)#\s]+?)(#[^)]*)?\)")


def main():
    broken = []
    total = 0
    files = sorted(f for f in glob.glob("**/*.md", recursive=True) if ".git" not in f)
    for path in files:
        base = os.path.dirname(path)
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        for match in LINK.finditer(text):
            target = match.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            total += 1
            if not (os.path.exists(os.path.normpath(os.path.join(base, target)))
                    or os.path.exists(target)):
                broken.append((path, target))
    for path, target in broken:
        print(f"broken: {path} -> {target}")
    print(f"{len(files)} documents, {total} links, {len(broken)} broken")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
