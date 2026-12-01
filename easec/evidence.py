"""Content-addressed evidence store used by a campaign."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .config import ensure_dir, safe_slug, utc_now_iso
from .models import EvidenceRecord


class EvidenceStore:
    def __init__(self, root: Path | str):
        self.root = ensure_dir(Path(root).resolve())
        self.index_path = self.root / "index.json"
        self._records: List[EvidenceRecord] = []
        if self.index_path.exists():
            try:
                raw = json.loads(self.index_path.read_text(encoding="utf-8"))
                self._records = [EvidenceRecord(**item) for item in raw]
            except (json.JSONDecodeError, ValueError):
                self._records = []

    # ------------------------------------------------------------------ add
    def add_bytes(
        self,
        name: str,
        data: bytes,
        *,
        media_type: str = "",
        description: str = "",
        redact_fn=None,
    ) -> EvidenceRecord:
        sha = hashlib.sha256(data).hexdigest()
        slug = safe_slug(Path(name).stem, "evidence")
        suffix = Path(name).suffix or ".bin"
        stored_name = f"{sha[:16]}_{slug}{suffix}"
        path = self.root / stored_name
        if not path.exists():
            path.write_bytes(data)

        media = media_type or mimetypes.guess_type(name)[0] or "application/octet-stream"
        record = EvidenceRecord(
            id=f"ev_{sha[:16]}",
            name=name,
            path=str(path),
            sha256=sha,
            size=len(data),
            media_type=media,
            description=description,
        )
        self._records.append(record)
        self._flush_index()
        return record

    def add_text(
        self,
        name: str,
        text: str,
        *,
        media_type: str = "text/plain; charset=utf-8",
        description: str = "",
    ) -> EvidenceRecord:
        return self.add_bytes(
            name, text.encode("utf-8"), media_type=media_type, description=description
        )

    def add_json(
        self, name: str, value: Any, *, description: str = ""
    ) -> EvidenceRecord:
        payload = json.dumps(value, ensure_ascii=False, indent=2, default=str)
        return self.add_text(
            name, payload, media_type="application/json", description=description
        )

    # ----------------------------------------------------------------- read
    @property
    def records(self) -> List[EvidenceRecord]:
        return list(self._records)

    def get(self, evidence_id: str) -> Optional[EvidenceRecord]:
        for record in self._records:
            if record.id == evidence_id:
                return record
        return None

    def read_text(self, evidence_id: str, max_bytes: int = 2_000_000) -> str:
        record = self.get(evidence_id)
        if not record:
            return ""
        data = Path(record.path).read_bytes()[:max_bytes]
        return data.decode("utf-8", errors="replace")

    # -------------------------------------------------------------- manifest
    def manifest(self) -> Dict[str, Any]:
        return {
            "root": str(self.root),
            "count": len(self._records),
            "total_bytes": sum(r.size for r in self._records),
            "records": [r.model_dump() for r in self._records],
        }

    def _flush_index(self) -> None:
        payload = [r.model_dump() for r in self._records]
        self.index_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, default=str),
            encoding="utf-8",
        )