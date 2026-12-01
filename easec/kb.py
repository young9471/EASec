"""Knowledge pack loading and selection."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

import yaml
from pydantic import ValidationError

from .config import KNOWLEDGE_DIR
from .models import CheckSpec, Pack, SafetyLevel


class KnowledgeBaseError(RuntimeError):
    pass


def load_pack_file(path: Path) -> Pack:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise KnowledgeBaseError(f"无法读取知识包 {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise KnowledgeBaseError(f"知识包 {path} 不是 YAML 对象")
    payload = raw.get("pack", raw)
    try:
        pack = Pack(**payload)
    except ValidationError as exc:
        raise KnowledgeBaseError(f"知识包 {path} 校验失败: {exc}") from exc
    seen = set()
    for check in pack.checks:
        if check.id in seen:
            raise KnowledgeBaseError(f"知识包 {path} 中存在重复检测项 ID: {check.id}")
        seen.add(check.id)
    return pack


def load_packs(dirs: Optional[Sequence[Path]] = None) -> List[Pack]:
    search_dirs = list(dirs) if dirs else [KNOWLEDGE_DIR]
    packs: List[Pack] = []
    ids: Dict[str, Path] = {}
    for directory in search_dirs:
        directory = Path(directory)
        if not directory.exists():
            continue
        for path in sorted(directory.glob("*.yaml")):
            pack = load_pack_file(path)
            if pack.id in ids:
                raise KnowledgeBaseError(
                    f"重复的知识包 id {pack.id}: {ids[pack.id]} 与 {path}"
                )
            ids[pack.id] = path
            packs.append(pack)
    return packs


def select_packs(
    packs: Iterable[Pack],
    *,
    pack_ids: Optional[Sequence[str]] = None,
    category: str = "",
    safety: SafetyLevel = SafetyLevel.READ_ONLY,
) -> List[Pack]:
    from .models import SAFETY_RANK

    wanted = set(pack_ids or [])
    selected: List[Pack] = []
    for pack in packs:
        if wanted and pack.id not in wanted:
            continue
        if category and pack.applies_to and category not in pack.applies_to:
            continue
        checks = []
        for check in pack.checks:
            if SAFETY_RANK[check.safety.value] <= SAFETY_RANK[safety.value]:
                if category and check.applies_to and category not in check.applies_to:
                    continue
                checks.append(check)
        if checks:
            copy = pack.model_copy(deep=True)
            copy.checks = checks
            selected.append(copy)
    return selected


def iter_checks(packs: Iterable[Pack]):
    for pack in packs:
        for check in pack.checks:
            yield pack, check


def pack_ids_available(dirs: Optional[Sequence[Path]] = None) -> List[str]:
    return [p.id for p in load_packs(dirs)]