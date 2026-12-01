"""Generate standalone PoC scripts from findings."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Optional

from ..config import ensure_dir, utc_now_iso
from ..models import DeviceProfile, Finding, PocArtifact
from .templates import TEMPLATE_LABELS, build_script


class PocGenerationError(RuntimeError):
    pass


def generate_poc(
    finding: Finding,
    *,
    run_dir: str | Path,
    profile: DeviceProfile,
    target: str,
) -> PocArtifact:
    template = finding.poc_template
    if not template:
        raise PocGenerationError(f"Finding {finding.id} 没有关联 PoC 模板")
    script = build_script(template, finding, target)
    if not script:
        raise PocGenerationError(f"未知 PoC 模板: {template}")

    directory = ensure_dir(Path(run_dir) / "poc" / finding.id)
    filename = f"poc_{template}.py"
    script_path = directory / filename
    script_path.write_text(script, encoding="utf-8")

    metadata = {
        "finding_id": finding.id,
        "check_id": finding.check_id,
        "title": finding.title,
        "template": template,
        "template_label": TEMPLATE_LABELS.get(template, template),
        "severity": finding.severity.value,
        "safety": finding.safety.value,
        "target_at_generation": target,
        "generated_at": utc_now_iso(),
        "authorization": "Run only against devices you own or are explicitly authorized to test.",
        "oracle": "EASec compares the EASEC_ORACLE JSON line emitted by the script with the expected finding evidence.",
    }
    (directory / "poc.json").write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    digest = hashlib.sha256(script.encode("utf-8")).hexdigest()
    try:
        relative_path = str(script_path.relative_to(Path(run_dir)))
    except ValueError:
        relative_path = str(script_path)
    return PocArtifact(
        finding_id=finding.id,
        path=relative_path,
        sha256=digest,
        template=template,
    )