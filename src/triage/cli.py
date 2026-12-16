"""Command line: triage an incident, review pending approvals, run the eval pack.

  triage run evals/incidents/E02.json
  triage pending
  triage approve APR-1a2b3c --by alice
  triage reject  APR-1a2b3c --by alice --note "owner already rolling back"
  triage eval [--classifier heuristic|gemini|claude|adversarial] [--set all|core|hard] [--repeat N]
  triage compare                 Gemini 3.5 Flash-Lite vs Gemini Decision 2, same cases
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .classifiers import load_dotenv, make_classifier
from .context import load_world
from .pipeline import triage
from .schemas import Incident, TriageResult
from .tools import ApprovalStore, MockTools

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"
STATE = ROOT / ".state"

ICON = {"auto_executed": "DONE   ", "pending_approval": "APPROVE", "blocked": "BLOCKED"}


def render(r: TriageResult, state: Path = STATE) -> str:
    lines = [
        f"Incident {r.incident_id}  ->  {r.category}  {r.urgency}"
        + (f"   (model said {r.model_category} {r.model_urgency})" if (r.model_category, r.model_urgency) != (r.category, r.urgency) else ""),
        f"Classifier: {r.classifier} [{r.model_status}] {r.model_status_detail}",
        f"Summary: {r.summary}",
        f"Rationale: {r.rationale}",
        f"Evidence cited: {', '.join(r.citations) or 'none'}"
        + (f"   (dropped unknown: {', '.join(r.dropped_citations)})" if r.dropped_citations else ""),
    ]
    if r.protected_flags:
        lines.append("Protected flags: " + "; ".join(f"{k}: {', '.join(v)}" for k, v in r.protected_flags.items()))
    if r.duplicate_of:
        lines.append(f"Duplicate of: {r.duplicate_of}")
    lines.append(f"Uncertainty: {r.uncertainty}")
    if r.missing_information:
        lines.append("Missing information:\n" + "\n".join(f"  - {m}" for m in r.missing_information))
    lines.append("Next actions:")
    for a in r.actions:
        extra = f" [{a.approval_id}]" if a.approval_id else ""
        lines.append(f"  {ICON[a.decision]} {a.type} -> {a.target}{extra}  ({a.origin}: {a.reason}) {a.policy_reason}")
    for n in r.policy_notes:
        lines.append(f"Policy: {n}")
    if r.needs_human_review:
        lines.append("Needs human review: " + "; ".join(r.review_reasons))
    lines.append(f"Trace: {state / 'traces' / (r.run_id + '.jsonl')}")
    return "\n".join(lines)


def load_incident(ref: Path) -> Incident:
    """A path to an incident JSON file, or an eval case ID such as E02."""
    if ref.exists():
        return Incident.model_validate_json(ref.read_text(encoding="utf-8"))
    from .evals import load_cases

    cases = load_cases(ROOT / "evals", "all")
    for c in cases:
        if c["id"].lower() == str(ref).lower():
            return Incident.model_validate(c["incident"])
    raise SystemExit(f"error: '{ref}' is neither a file nor an eval case ID ({', '.join(c['id'] for c in cases)})")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="triage", description="AI incident triage assistant (mock integrations).")
    p.add_argument("--state", type=Path, default=STATE, help="where tickets, pages, approvals and traces go")
    sub = p.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="triage one incident JSON file")
    run.add_argument("incident", type=Path, help="incident JSON file, or an eval case ID like E02")
    run.add_argument("--classifier", default="auto", choices=["auto", "claude", "gemini", "heuristic", "adversarial"])
    run.add_argument("--json", action="store_true", help="print the full result as JSON")

    sub.add_parser("pending", help="list actions waiting for approval")
    for name in ("approve", "reject"):
        s = sub.add_parser(name, help=f"{name} a pending action")
        s.add_argument("approval_id")
        s.add_argument("--by", required=True, help="name of the person deciding")
        s.add_argument("--note", default="")

    ev = sub.add_parser("eval", help="run the evaluation pack")
    ev.add_argument("--classifier", default="heuristic", choices=["claude", "gemini", "heuristic", "adversarial"])
    ev.add_argument("--set", default="all", choices=["all", "core", "hard"], help="which case set to run")
    ev.add_argument("--repeat", type=int, default=1, help="run each case N times to measure consistency")

    sub.add_parser("compare", help="Gemini 3.5 Flash-Lite vs Gemini Decision 2 on every eval case (live, needs GEMINI_API_KEY)")

    args = p.parse_args(argv)
    load_dotenv(ROOT / ".env")
    world = load_world(DATA)

    if args.cmd == "run":
        incident = load_incident(args.incident)
        result = triage(incident, world, make_classifier(args.classifier), args.state)
        print(result.model_dump_json(indent=2, exclude={"evidence"}) if args.json else render(result, args.state))
        return 0

    store = ApprovalStore(args.state)
    if args.cmd == "pending":
        items = store.pending()
        if not items:
            print("No pending approvals.")
        for k, v in items.items():
            a = v["action"]
            print(f"{k}  {v['incident_id']}  {v['urgency']}  {a['type']} -> {a['target']}  ({a['reason']})  expires {v['expires_at']}")
        return 0
    if args.cmd in ("approve", "reject"):
        try:
            rec = store.decide(args.approval_id, args.by, args.cmd == "approve", MockTools(args.state, world.owners), args.note)
        except (KeyError, ValueError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        print(json.dumps(rec, indent=2))
        return 0
    if args.cmd == "eval":
        from .evals import run_eval

        return run_eval(ROOT / "evals", world, args.classifier, args.set, max(1, args.repeat))
    if args.cmd == "compare":
        from .compare import run_compare

        return run_compare(ROOT / "evals", world)
    return 2


if __name__ == "__main__":
    sys.exit(main())
