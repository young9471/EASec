#!/usr/bin/env python3
"""Install the embodied-security skill into a local ARTEX-IOT checkout."""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--artex-root",
        default=str(Path(__file__).resolve().parents[2] / "third_party" / "ARTEX-IOT"),
        help="ARTEX-IOT checkout root",
    )
    parser.add_argument("--force", action="store_true", help="overwrite an existing skill")
    args = parser.parse_args()

    artex = Path(args.artex_root)
    if not (artex / "skills").exists():
        print(f"ARTEX-IOT skills 目录不存在: {artex / 'skills'}")
        return 2
    source = Path(__file__).resolve().parent / "skills" / "embodied-security"
    target = artex / "skills" / "embodied-security"
    if target.exists() and not args.force:
        print(f"技能已存在: {target}（使用 --force 覆盖）")
        return 1
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(source, target)
    print(f"已安装: {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())