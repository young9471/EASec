"""Build the full report bundle with a SHA-256 manifest."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List

from ..config import ensure_dir
from ..evidence import EvidenceStore
from ..models import SEVERITY_RANK
from ..orchestrator import load_campaign
from .csv_export import findings_csv, findings_json
from .html import render_html
from .markdown import render_markdown


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_report_bundle(run_dir: str | Path) -> Dict[str, Any]:
    root = Path(run_dir).resolve()
    state = load_campaign(root)
    evidence = EvidenceStore(root / "evidence")
    report_dir = ensure_dir(root / "report")

    markdown = render_markdown(state, evidence.records)
    (report_dir / "report.md").write_text(markdown, encoding="utf-8")

    html = render_html(markdown, title=f"EASec 报告 · {state.profile.name or state.profile.id}")
    (report_dir / "report.html").write_text(html, encoding="utf-8")

    (report_dir / "findings.csv").write_text(
        "\ufeff" + findings_csv(state.findings), encoding="utf-8"
    )
    (report_dir / "findings.json").write_text(
        findings_json(state.findings), encoding="utf-8"
    )

    counts: Dict[str, int] = {}
    for finding in state.findings:
        counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
    summary = {
        "campaign_id": state.summary.id,
        "profile": state.profile.id,
        "target": state.summary.target,
        "mode": state.summary.mode,
        "status": state.summary.status,
        "findings": len(state.findings),
        "verified": state.summary.verified_count,
        "severity_counts": counts,
        "coverage": [entry.model_dump(mode="json") for entry in state.summary.coverage],
        "generated_at": state.summary.finished_at,
    }
    (report_dir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    files: List[Path] = []
    for name in ("report.md", "report.html", "findings.csv", "findings.json", "summary.json"):
        files.append(report_dir / name)
    for name in ("campaign.json", "profile.json", "profile.yaml", "logs/audit.jsonl"):
        candidate = root / name
        if candidate.exists():
            files.append(candidate)
    for record in evidence.records:
        record_path = Path(record.path)
        if record_path.exists():
            files.append(record_path)
    for finding in state.findings:
        for relative in finding.poc_files:
            poc_path = root / relative
            if poc_path.exists():
                files.append(poc_path)
                for sibling in ("poc.json", "verification.json"):
                    candidate = poc_path.parent / sibling
                    if candidate.exists():
                        files.append(candidate)

    manifest_lines = []
    seen = set()
    for path in files:
        if path in seen:
            continue
        seen.add(path)
        try:
            relative = path.resolve().relative_to(root).as_posix()
        except ValueError:
            relative = str(path)
        manifest_lines.append(f"{_sha256(path)}  {relative}")
    manifest_path = report_dir / "manifest.sha256"
    manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8", newline="\n")

    return {
        "markdown": str(report_dir / "report.md"),
        "html": str(report_dir / "report.html"),
        "csv": str(report_dir / "findings.csv"),
        "json": str(report_dir / "findings.json"),
        "summary": str(report_dir / "summary.json"),
        "manifest": str(manifest_path),
        "files_hashed": len(manifest_lines),
        "severity_counts": counts,
    }