"""Mock tools and the approval store. Nothing here talks to a real system.

Every tool appends a JSON line to a file under the state directory (tickets.jsonl,
pages.jsonl, ...), so the effect of a run can be inspected and nothing is lost.
High-impact tools are only ever called from `ApprovalStore.approve`.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .schemas import GatedAction

APPROVAL_TTL = timedelta(hours=24)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class MockTools:
    def __init__(self, state_dir: Path, owners: dict[str, dict]):
        self.dir = state_dir
        self.owners = owners
        self.dir.mkdir(parents=True, exist_ok=True)

    def _append(self, name: str, record: dict) -> dict:
        with (self.dir / name).open("a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        return record

    def _oncall(self, target: str) -> str:
        return self.owners.get(target, self.owners["triage-queue"])["oncall"]

    def execute(self, action: GatedAction, incident_id: str, urgency: str, summary: str) -> dict:
        base = {"at": _now(), "incident_id": incident_id, "mock": True}
        match action.type:
            case "create_ticket" | "request_more_info":
                kind = "info_request" if action.type == "request_more_info" else "triage"
                return self._append("tickets.jsonl", {**base, "ticket_id": f"TKT-{uuid.uuid4().hex[:6]}",
                                                       "kind": kind, "queue": action.target,
                                                       "urgency": urgency, "summary": summary})
            case "link_duplicate":
                return self._append("links.jsonl", {**base, "linked_to": action.target})
            case "page_owner" | "page_security":
                return self._append("pages.jsonl", {**base, "page_id": f"PG-{uuid.uuid4().hex[:6]}",
                                                     "to": self._oncall(action.target), "urgency": urgency,
                                                     "message": summary})
            case "declare_major_incident":
                return self._append("major_incidents.jsonl", {**base, "service": action.target})
            case "rollback_deploy":
                return self._append("rollbacks.jsonl", {**base, "deploy_id": action.target,
                                                         "note": "mock only: no deploy system is called"})
            case _:
                # resolve / close / suppress / downgrade: recorded, never "done" by the assistant
                return self._append("closures.jsonl", {**base, "action": action.type, "target": action.target})


class ApprovalStore:
    """Pending high-impact actions, kept in approvals.json until a human decides."""

    def __init__(self, state_dir: Path):
        self.path = state_dir / "approvals.json"
        state_dir.mkdir(parents=True, exist_ok=True)

    def _load(self) -> dict[str, dict]:
        return json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}

    def _save(self, data: dict) -> None:
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def create(self, run_id: str, incident_id: str, urgency: str, summary: str, action: GatedAction) -> str:
        data = self._load()
        approval_id = f"APR-{uuid.uuid4().hex[:6]}"
        data[approval_id] = {
            "status": "pending", "run_id": run_id, "incident_id": incident_id, "urgency": urgency,
            "summary": summary, "action": action.model_dump(), "created_at": _now(),
            "expires_at": (datetime.now(UTC) + APPROVAL_TTL).isoformat(timespec="seconds"),
        }
        self._save(data)
        return approval_id

    def pending(self) -> dict[str, dict]:
        return {k: v for k, v in self._load().items() if v["status"] == "pending"}

    def decide(self, approval_id: str, approver: str, approve: bool, tools: MockTools, note: str = "") -> dict:
        data = self._load()
        rec = data.get(approval_id)
        if rec is None:
            raise KeyError(f"No approval {approval_id}")
        if rec["status"] != "pending":
            raise ValueError(f"{approval_id} is already {rec['status']}; nothing done.")
        if datetime.fromisoformat(rec["expires_at"]) < datetime.now(UTC):
            rec["status"] = "expired"
            self._save(data)
            raise ValueError(f"{approval_id} expired at {rec['expires_at']}; re-run triage.")
        if not approver.strip():
            raise ValueError("An approver name is required.")
        rec.update(decided_by=approver, decided_at=_now(), note=note)
        if approve:
            action = GatedAction(**rec["action"])
            rec["status"] = "approved"
            rec["result"] = tools.execute(action, rec["incident_id"], rec["urgency"], rec["summary"])
        else:
            rec["status"] = "rejected"
        self._save(data)
        return rec
