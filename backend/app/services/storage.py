"""Thread-safe local JSON state store for real scan history and normalized findings."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import DATA_DIR, STATE_FILE


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _empty_state() -> dict[str, Any]:
    return {
        "scans": [],
        "findings": [],
        "imports": [],
        "updated_at": None,
    }


class StateStore:
    """Persists real scans, imported datasets, and unified findings cleanly to disk."""

    def __init__(self, state_file: Path = STATE_FILE) -> None:
        self._file = state_file
        self._lock = threading.RLock()
        self._state = self._load()

    def _load(self) -> dict[str, Any]:
        if not self._file.is_file():
            return _empty_state()
        try:
            data = json.loads(self._file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {
                    "scans": data.get("scans", []) if isinstance(data.get("scans"), list) else [],
                    "findings": data.get("findings", []) if isinstance(data.get("findings"), list) else [],
                    "imports": data.get("imports", []) if isinstance(data.get("imports"), list) else [],
                    "updated_at": data.get("updated_at"),
                }
        except (OSError, json.JSONDecodeError):
            pass
        return _empty_state()

    def _save_locked(self) -> None:
        self._file.parent.mkdir(parents=True, exist_ok=True)
        self._state["updated_at"] = _utc_now()
        tmp = self._file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
        tmp.replace(self._file)

    def new_scan_id(self, scanner_id: str) -> str:
        short = uuid.uuid4().hex[:8].upper()
        return f"SCAN-{scanner_id.upper()}-{short}"

    def add_scan_and_findings(self, scan_record: dict[str, Any], findings: list[dict[str, Any]]) -> None:
        with self._lock:
            self._state["scans"].insert(0, scan_record)
            self._state["scans"] = self._state["scans"][:200]
            if findings:
                existing_ids = {f["id"]: idx for idx, f in enumerate(self._state["findings"])}
                for f in findings:
                    if f["id"] in existing_ids:
                        self._state["findings"][existing_ids[f["id"]]] = f
                    else:
                        existing_ids[f["id"]] = len(self._state["findings"])
                        self._state["findings"].append(f)
            self._save_locked()

    def add_import(
        self,
        *,
        source_name: str,
        schema_name: str,
        findings: list[dict[str, Any]],
        replace_existing: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            if replace_existing:
                self._state["findings"] = []
            existing_ids = {f["id"]: idx for idx, f in enumerate(self._state["findings"])}
            added = 0
            updated = 0
            for f in findings:
                if f["id"] in existing_ids:
                    self._state["findings"][existing_ids[f["id"]]] = f
                    updated += 1
                else:
                    existing_ids[f["id"]] = len(self._state["findings"])
                    self._state["findings"].append(f)
                    added += 1

            record = {
                "id": f"IMP-{uuid.uuid4().hex[:8].upper()}",
                "source_name": source_name,
                "schema": schema_name,
                "total": len(findings),
                "added": added,
                "updated": updated,
                "replaced": replace_existing,
                "timestamp": _utc_now(),
            }
            self._state["imports"].insert(0, record)
            self._state["imports"] = self._state["imports"][:100]
            self._save_locked()
            return record

    def list_scans(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._state["scans"])

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock:
            for s in self._state["scans"]:
                if s.get("id") == scan_id:
                    return dict(s)
        return None

    def list_findings(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._state["findings"])

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self._lock:
            for f in self._state["findings"]:
                if f.get("id") == finding_id:
                    return dict(f)
        return None

    def list_imports(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._state["imports"])

    def clear_findings(self) -> int:
        with self._lock:
            count = len(self._state["findings"])
            self._state["findings"] = []
            self._save_locked()
            return count

    def updated_at(self) -> str | None:
        with self._lock:
            return self._state.get("updated_at")


_default_store: StateStore | None = None


def get_state_store() -> StateStore:
    global _default_store
    if _default_store is None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        _default_store = StateStore()
    return _default_store
