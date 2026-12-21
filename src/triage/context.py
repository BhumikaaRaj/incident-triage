"""Loads the mock world (runbooks, past incidents, health, deploys) and gathers evidence.

Retrieval is deliberately simple and inspectable:
- all runbooks go into the evidence pack (there are 7; ranking them adds risk, not value);
- past incidents are ranked with BM25 over title + summary;
- open incidents on the same service in the last 6 hours are always included as duplicate
  candidates, with a token-overlap score;
- deploys to the same service in the 2 hours before the report, and the health snapshot
  taken just before the report, are added as evidence with their own IDs.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .schemas import Evidence, Incident

DEPLOY_WINDOW = timedelta(hours=2)
DUPLICATE_WINDOW = timedelta(hours=6)
TOP_K_PAST = 4

STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "is", "are", "was", "were",
    "it", "its", "my", "me", "i", "we", "our", "this", "that", "with", "after", "before",
    "be", "by", "at", "as", "from", "not", "no", "but", "have", "has", "had", "been", "so",
}


def tokens(text: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9]+", text.lower()) if len(t) > 1 and t not in STOPWORDS]


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class BM25:
    def __init__(self, docs: list[list[str]], k1: float = 1.5, b: float = 0.75):
        self.docs = docs
        self.k1, self.b = k1, b
        self.avgdl = sum(len(d) for d in docs) / max(len(docs), 1)
        df: dict[str, int] = {}
        for d in docs:
            for t in set(d):
                df[t] = df.get(t, 0) + 1
        n = len(docs)
        self.idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}

    def scores(self, query: list[str]) -> list[float]:
        out = []
        for d in self.docs:
            tf: dict[str, int] = {}
            for t in d:
                tf[t] = tf.get(t, 0) + 1
            s = 0.0
            for t in set(query):
                if t in tf:
                    f = tf[t]
                    s += self.idf[t] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * len(d) / self.avgdl))
            out.append(s)
        return out


@dataclass
class World:
    runbooks: list[Evidence]
    past: list[dict]
    snapshots: list[dict]
    deploys: list[dict]
    owners: dict[str, dict]

    def past_by_id(self) -> dict[str, dict]:
        return {p["id"]: p for p in self.past}


def load_world(data_dir: Path) -> World:
    runbooks = []
    for path in sorted((data_dir / "runbooks").glob("RB-*.md")):
        lines = path.read_text(encoding="utf-8").strip().splitlines()
        title = lines[0].lstrip("# ").strip()
        runbooks.append(Evidence(id=path.stem, kind="runbook", title=title, text="\n".join(lines[1:]).strip()))

    def load(name: str):
        return json.loads((data_dir / name).read_text(encoding="utf-8"))

    snapshots = sorted(load("service_health.json"), key=lambda s: s["taken_at"])
    return World(runbooks, load("past_incidents.json"), snapshots, load("deployments.json"), load("owners.json"))


@dataclass
class Context:
    evidence: list[Evidence]
    snapshot_at: str | None
    health: dict[str, dict]
    recent_deploys: list[dict]
    open_candidates: list[dict] = field(default_factory=list)  # past incident + "similarity"

    def evidence_ids(self) -> set[str]:
        return {e.id for e in self.evidence}

    def unhealthy(self) -> dict[str, dict]:
        return {s: h for s, h in self.health.items() if h["status"] != "healthy"}


def _snapshot(world: World, at: datetime) -> dict | None:
    chosen = None
    for snap in world.snapshots:
        if parse_ts(snap["taken_at"]) <= at:
            chosen = snap
    return chosen


def _health_text(service: str, h: dict) -> str:
    return (
        f"{service}: status={h['status']} error_rate={h['error_rate']:.1%} "
        f"(baseline {h['baseline_error_rate']:.1%}) p95={h['p95_ms']}ms"
    )


def _overlap(a: list[str], b: list[str]) -> float:
    """Overlap coefficient: shared tokens / size of the smaller set. Titles only, so long
    alert bodies do not dilute the match the way Jaccard over full text does."""
    sa, sb = set(a), set(b)
    return len(sa & sb) / min(len(sa), len(sb)) if sa and sb else 0.0


def build_context(incident: Incident, world: World) -> Context:
    evidence: list[Evidence] = list(world.runbooks)
    query = tokens(f"{incident.title} {incident.description} {incident.service or ''}")
    at = incident.reported_at

    # Health snapshot just before the report.
    snap = _snapshot(world, at)
    health = snap["services"] if snap else {}
    shown = set()
    if incident.service and incident.service in health:
        shown.add(incident.service)
    shown |= {s for s, h in health.items() if h["status"] != "healthy"}
    for s in sorted(shown):
        evidence.append(Evidence(id=f"HEALTH:{s}", kind="health", title=f"Health of {s} at {snap['taken_at']}",
                                 text=_health_text(s, health[s])))

    # Deploys to the same service shortly before the report.
    recent = []
    for d in world.deploys:
        if incident.service and d["service"] == incident.service:
            delta = at - parse_ts(d["deployed_at"])
            if timedelta(0) <= delta <= DEPLOY_WINDOW:
                recent.append(d)
                evidence.append(Evidence(
                    id=d["id"], kind="deploy", title=f"{d['service']} {d['version']}",
                    text=f"Deployed {int(delta.total_seconds() // 60)} min before the report: {d['change']}"))

    # Open incidents on the same service: duplicate candidates.
    candidates = []
    for p in world.past:
        if p["status"] != "open" or p["service"] != incident.service:
            continue
        delta = at - parse_ts(p["opened_at"])
        if timedelta(0) <= delta <= DUPLICATE_WINDOW:
            sim = _overlap(tokens(incident.title), tokens(p["title"]))
            candidates.append({**p, "similarity": round(sim, 3)})

    # BM25 over past incidents (open or resolved) for precedent. Only incidents opened before the
    # report: anything later did not exist yet when the report came in, so it cannot be evidence.
    past = [p for p in world.past if parse_ts(p["opened_at"]) <= at]
    docs = [tokens(f"{p['title']} {p['summary']} {p['service']}") for p in past]
    scores = BM25(docs).scores(query) if docs else []
    ranked = [p for s, p in sorted(zip(scores, past), key=lambda x: -x[0]) if s > 0][:TOP_K_PAST]
    seen = set()
    for p in [*candidates, *ranked]:
        if p["id"] in seen:
            continue
        seen.add(p["id"])
        evidence.append(Evidence(
            id=p["id"], kind="past_incident", title=p["title"],
            text=f"[{p['status'].upper()}] service={p['service']} category={p['category']} "
                 f"opened={p['opened_at']}. {p['summary']}"))

    return Context(evidence, snap["taken_at"] if snap else None, health, recent, candidates)
