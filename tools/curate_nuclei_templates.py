#!/usr/bin/env python3
"""
curate_nuclei_templates.py — CLI to build the curated, safe nuclei template set.

Thin wrapper over core.nuclei_curate.curate(). Copies ONLY quality,
network-pentest-relevant templates into <dest>, dropping printer templates that
trigger physical prints, DoS/intrusive/fuzzing/brute-force templates, and other
noisy categories. Nuclei is then run with `-t <dest>` ONLY.

Usage:
    curate_nuclei_templates.py --src ~/nuclei-templates --dest <proj>/nuclei-templates/curated
                               [--custom <proj>/nuclei-templates/custom]
"""
from __future__ import annotations

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))  # project root, so `core` is importable

from core import nuclei_curate  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="")
    ap.add_argument("--dest", required=True)
    ap.add_argument("--custom", default="")
    args = ap.parse_args()

    src = args.src or nuclei_curate.find_source()
    if not src or not os.path.isdir(src):
        print(f"[x] nuclei template source not found (looked in {src or nuclei_curate.SOURCE_CANDIDATES}).",
              file=sys.stderr)
        print("    Run `nuclei -update-templates` first (install.sh does this).", file=sys.stderr)
        return 1

    stats = nuclei_curate.curate(src, args.dest, args.custom)
    if not stats.get("ok"):
        print(f"[x] curation failed: {stats.get('error', 'no templates kept')}", file=sys.stderr)
        return 1

    r = stats["dropped"]
    print("=" * 60)
    print(" Nuclei template curation complete")
    print("=" * 60)
    print(f" Source       : {stats['src']}")
    print(f" Curated dest : {stats['dest']}")
    print(f" Kept         : {stats['kept']} (+{stats['custom']} custom)")
    print(f" Dropped      : printer={r.get('printer',0)} noisy-dir={r.get('noisy-dir',0)} "
          f"deny-tag={r.get('deny-tag',0)} other-category={r.get('category',0)}")
    print(" By severity  : " + "  ".join(f"{k}={v}" for k, v in sorted(stats["severity"].items())))
    print("=" * 60)
    return 0


if __name__ == "__main__":
    sys.exit(main())
