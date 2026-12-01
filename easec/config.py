"""Runtime paths and small helpers shared across EASec."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = PACKAGE_DIR.parent
KNOWLEDGE_DIR = PACKAGE_DIR / "knowledge" / "packs"
SCHEMA_DIR = PACKAGE_DIR / "knowledge" / "schemas"
DEFAULT_PROFILES_DIR = PROJECT_DIR / "profiles"
DEFAULT_RUNS_DIR = PROJECT_DIR / "runs"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat(timespec="seconds")


def default_runs_dir() -> Path:
    raw = os.environ.get("EASEC_RUNS_DIR", "").strip()
    return Path(raw).expanduser() if raw else DEFAULT_RUNS_DIR


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def safe_slug(text: str, fallback: str = "item") -> str:
    """Filesystem-safe slug that keeps CJK characters out of generated paths."""
    allowed = []
    for ch in text.strip():
        if ch.isalnum() and ord(ch) < 128:
            allowed.append(ch.lower())
        elif ch in ("-", "_", "."):
            allowed.append(ch)
        elif ch.isspace():
            allowed.append("-")
    slug = "".join(allowed).strip("-._")
    return slug or fallback