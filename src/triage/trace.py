"""One JSONL trace file per run: every step, what it saw and what it decided."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from pathlib import Path


class Tracer:
    def __init__(self, run_id: str, trace_dir: Path | None):
        self.run_id = run_id
        self.path = trace_dir / f"{run_id}.jsonl" if trace_dir else None
        self.events: list[dict] = []
        self._t0 = time.perf_counter()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def event(self, step: str, **data) -> None:
        rec = {
            "run_id": self.run_id,
            "at": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "elapsed_ms": round((time.perf_counter() - self._t0) * 1000, 1),
            "step": step,
            **data,
        }
        self.events.append(rec)
        if self.path:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, default=str) + "\n")
