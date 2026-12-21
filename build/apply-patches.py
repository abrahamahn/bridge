#!/usr/bin/env python3
"""Apply, check, or revert UAB quilt-style patches against a Chromium src checkout.

Usage:
  python3 build/apply-patches.py --chromium-src /path/to/chromium/src [--check | --revert]
"""

import argparse
import pathlib
import subprocess
import sys


def load_series(series_file: pathlib.Path) -> list[pathlib.Path]:
    patches: list[pathlib.Path] = []
    if not series_file.exists():
        return patches
    for raw in series_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        p = series_file.parent / line
        if not p.exists():
            raise FileNotFoundError(f"Patch listed in series does not exist: {p}")
        patches.append(p)
    return patches


def run_git_apply(chromium_src: pathlib.Path, patch: pathlib.Path, check: bool, revert: bool) -> None:
    cmd = ["git", "-C", str(chromium_src), "apply"]
    if revert:
        cmd.append("-R")
    if check:
        cmd.append("--check")
    cmd.append(str(patch))
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"git apply failed for {patch.name}:\n{res.stderr.strip()}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Apply UAB patches/series to Chromium src.")
    parser.add_argument("--chromium-src", required=True, help="Path to chromium/src checkout")
    parser.add_argument("--check", action="store_true", help="Dry-run check only")
    parser.add_argument("--revert", action="store_true", help="Revert patches in reverse order")
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    series_file = repo_root / "patches" / "series"
    chromium_src = pathlib.Path(args.chromium_src).resolve()

    if not chromium_src.exists():
        print(f"Error: chromium src path does not exist: {chromium_src}", file=sys.stderr)
        return 1

    patches = load_series(series_file)
    if not patches:
        print("patches/series is empty — nothing to apply (expected for M0).")
        return 0

    order = list(reversed(patches)) if args.revert else patches
    action = "Checking" if args.check else ("Reverting" if args.revert else "Applying")
    for patch in order:
        print(f"{action} {patch.name}...")
        run_git_apply(chromium_src, patch, check=args.check, revert=args.revert)

    print(f"Done ({len(order)} patch(es)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
