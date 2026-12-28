#!/usr/bin/env python3
"""按 data/raw/MANIFEST.json 重新下载并校验 InjecAgent 原始数据（用于复现/备份）。

用法：python scripts/fetch_injecagent.py [--check-only]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw" / "injecagent"
MANIFEST = ROOT / "data" / "raw" / "MANIFEST.json"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    ok = True
    for rel, meta in manifest["raw_files"].items():
        dst = RAW / rel
        if args.check_only:
            if not dst.exists() or sha256(dst) != meta["sha256"]:
                print(f"[MISSING/CHANGED] {rel}")
                ok = False
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists() and sha256(dst) == meta["sha256"]:
            print(f"[OK] {rel}")
            continue
        print(f"[DOWNLOAD] {rel} <- {meta['url']}")
        with urllib.request.urlopen(meta["url"], timeout=120) as r:
            dst.write_bytes(r.read())
        got = sha256(dst)
        if got != meta["sha256"]:
            print(f"[SHA MISMATCH] {rel}: {got} != {meta['sha256']}")
            ok = False
        else:
            print(f"[OK] {rel}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
