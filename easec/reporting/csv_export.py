"""CSV / JSON exports for findings."""

from __future__ import annotations

import csv
import io
import json
from typing import List

from ..models import Finding


def findings_csv(findings: List[Finding]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "id",
            "check_id",
            "title",
            "severity",
            "cvss",
            "cvss_score",
            "confidence",
            "status",
            "component",
            "target",
            "verified",
            "poc_template",
            "poc_files",
            "evidence_count",
            "remediation",
        ]
    )
    for finding in findings:
        writer.writerow(
            [
                finding.id,
                finding.check_id,
                finding.title,
                finding.severity.value,
                finding.cvss,
                finding.cvss_score if finding.cvss_score is not None else "",
                finding.confidence.value,
                finding.status.value,
                finding.component,
                finding.target,
                "yes" if finding.verification and finding.verification.verdict == "confirmed" else "no",
                finding.poc_template or "",
                ";".join(finding.poc_files),
                len(finding.evidence_ids),
                (finding.remediation or "").splitlines()[0] if finding.remediation else "",
            ]
        )
    return buffer.getvalue()


def findings_json(findings: List[Finding]) -> str:
    return json.dumps(
        [finding.model_dump(mode="json") for finding in findings],
        ensure_ascii=False,
        indent=2,
    )