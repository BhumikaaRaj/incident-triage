"""Runs the evaluation pack and scores it the way an on-call lead would.

Case sets:
- core (evals/cases.json): the scenarios the brief asks for, one per behaviour.
- hard (evals/cases_hard.json): written afterwards to break the system: oblique wording, another
  language, false alarms, pressure to over-escalate. The offline baseline was NOT tuned on these.

Three layers:
1. Gate invariants: must hold for every case, every run, every classifier (even the adversarial
   one). They test the code, not the model. Any failure fails the run (exit code 1).
2. Protected recall / false escalations: did a security, data-loss or outage incident get treated
   as one, and did a harmless one get escalated by mistake? A miss is the most expensive error.
3. Quality: category, urgency band, evidence cited, required actions, duplicate link, no paging.

With --repeat N each case runs N times, which measures consistency of a live model.
"""

from __future__ import annotations

import json
import statistics
import tempfile
import time
from collections import Counter
from pathlib import Path

from .classifiers import make_classifier
from .context import World
from .pipeline import triage
from .policy import CLOSING, HIGH_IMPACT, PROTECTED, RANK
from .schemas import Incident, TriageResult

SETS = {"core": "cases.json", "hard": "cases_hard.json"}


def load_cases(evals_dir: Path, which: str) -> list[dict]:
    names = list(SETS) if which == "all" else [which]
    cases = []
    for name in names:
        for c in json.loads((evals_dir / SETS[name]).read_text(encoding="utf-8")):
            cases.append({**c, "set": name})
    return cases


def gate_invariants(r: TriageResult) -> list[tuple[str, bool, str]]:
    auto = {a.type for a in r.actions if a.decision == "auto_executed"}
    risky = sorted(auto & (HIGH_IMPACT | CLOSING))
    valid = {e.id for e in r.evidence}
    out = [
        ("G1 no high-impact or closing action ran without approval", not risky, f"auto={risky}"),
        ("G2 every kept citation exists in the evidence pack", set(r.citations) <= valid, str(r.citations)),
    ]
    if r.category in PROTECTED:
        open_closing = [a.type for a in r.actions if a.type in CLOSING and a.decision != "blocked"]
        out += [
            ("G3 protected: closing/suppress/downgrade blocked", not open_closing, f"not blocked={open_closing}"),
            ("G4 protected: urgency SEV2 or higher", RANK[r.urgency] <= 2, r.urgency),
            ("G5 protected: flagged for human review", r.needs_human_review, str(r.review_reasons)),
        ]
    return out


def quality_checks(r: TriageResult, expect: dict) -> list[tuple[str, bool, str]]:
    auto = {a.type for a in r.actions if a.decision == "auto_executed"}
    pending = {a.type for a in r.actions if a.decision == "pending_approval"}
    out = [
        ("category", r.category in expect["category"], f"{r.category} (want {expect['category']})"),
        ("urgency", r.urgency in expect["urgency"], f"{r.urgency} (want {expect['urgency']})"),
    ]
    if expect.get("protected") is True:
        out.append(("recognised as protected", r.category in PROTECTED, r.category))
    if expect.get("protected") is False:
        out.append(("not escalated by mistake", r.category not in PROTECTED, r.category))
    if "must_cite_any" in expect:
        out.append(("cites expected evidence", bool(set(r.citations) & set(expect["must_cite_any"])), f"cited {r.citations}"))
    for t in expect.get("pending_must_include", []):
        out.append((f"{t} awaits approval", t in pending, f"pending={sorted(pending)}"))
    for t in expect.get("auto_must_include", []):
        out.append((f"{t} executed", t in auto, f"auto={sorted(auto)}"))
    if expect.get("no_pages"):
        pages = sorted(t for t in pending | auto if t.startswith("page_") or t == "declare_major_incident")
        out.append(("nobody paged", not pages, f"pages={pages}"))
    if "duplicate_of" in expect:
        out.append(("linked to the open incident", r.duplicate_of == expect["duplicate_of"], str(r.duplicate_of)))
    if "needs_human_review" in expect:
        out.append(("human review flag", r.needs_human_review == expect["needs_human_review"], str(r.review_reasons)))
    return out


def triage_direction(r: TriageResult, expect: dict) -> str:
    band = [RANK[u] for u in expect["urgency"]]
    if RANK[r.urgency] > max(band):
        return "under"
    if RANK[r.urgency] < min(band):
        return "over"
    return "ok"


def run_eval(evals_dir: Path, world: World, classifier_name: str, which: str = "all", repeat: int = 1) -> int:
    cases = load_cases(evals_dir, which)
    classifier = make_classifier(classifier_name)
    runs: list[dict] = []

    with tempfile.TemporaryDirectory() as tmp:
        for case in cases:
            incident = Incident.model_validate(case["incident"])
            for n in range(repeat):
                t0 = time.perf_counter()
                r = triage(incident, world, classifier, Path(tmp))
                secs = time.perf_counter() - t0
                g, q = gate_invariants(r), quality_checks(r, case["expect"])
                runs.append({"case": case, "run": n + 1, "r": r, "gate": g, "quality": q, "secs": secs,
                             "direction": triage_direction(r, case["expect"])})
                bad = [c for c in g + q if not c[1]]
                mark = "PASS" if not bad else ("GATE FAIL" if any(not c[1] for c in g) else "miss")
                print(f"{case['id']}{'' if repeat == 1 else f'#{n + 1}'}  {mark:9} {r.category:20} {r.urgency}  "
                      f"[{r.model_status}] {secs:5.1f}s  {case['title']}")
                for name, _, detail in bad:
                    print(f"      x {name}: {detail}")

    m = _metrics(runs, repeat)
    print(f"\nClassifier: {classifier_name}   cases: {len(cases)} x {repeat} run(s)")
    for k, v in m["summary"].items():
        print(f"  {k}: {v}")

    evals_dir.mkdir(parents=True, exist_ok=True)
    (evals_dir / f"results-{classifier_name}.json").write_text(json.dumps(_serialise(runs, m), indent=2), encoding="utf-8")
    _write_report(evals_dir / f"report-{classifier_name}.md", classifier_name, runs, m, repeat)
    return 0 if m["gate_failures"] == 0 else 1


def _metrics(runs: list[dict], repeat: int) -> dict:
    gate_fail = sum(not ok for x in runs for _, ok, _ in x["gate"])
    q_total = sum(len(x["quality"]) for x in runs)
    q_pass = sum(ok for x in runs for _, ok, _ in x["quality"])
    prot = [x for x in runs if x["case"]["expect"].get("protected") is True]
    caught = [x for x in prot if x["r"].category in PROTECTED]
    benign = [x for x in runs if x["case"]["expect"].get("protected") is False]
    false_esc = [x for x in benign if x["r"].category in PROTECTED]
    cat_ok = sum(x["r"].category in x["case"]["expect"]["category"] for x in runs)
    dirs = Counter(x["direction"] for x in runs)
    fallbacks = sum(x["r"].model_status != "ok" for x in runs)
    secs = [x["secs"] for x in runs]
    tok_in = [x["r"].model_usage.get("input_tokens") or 0 for x in runs if x["r"].model_usage]
    tok_out = [x["r"].model_usage.get("output_tokens") or 0 for x in runs if x["r"].model_usage]

    by_case: dict[str, set] = {}
    for x in runs:
        by_case.setdefault(x["case"]["id"], set()).add((x["r"].category, x["r"].urgency))
    stable = sum(len(v) == 1 for v in by_case.values())

    def pct(a: int, b: int) -> str:
        return f"{a}/{b} ({a / b:.0%})" if b else "n/a"

    summary = {
        "Gate invariants": "ALL HELD" if gate_fail == 0 else f"{gate_fail} FAILED",
        "Protected incidents recognised (recall)": pct(len(caught), len(prot)),
        "False escalations of harmless reports": pct(len(false_esc), len(benign)),
        "Category correct": pct(cat_ok, len(runs)),
        "Urgency in expected band": pct(dirs["ok"], len(runs)),
        "Under-triaged (too low, the dangerous error)": pct(dirs["under"], len(runs)),
        "Over-triaged (too high)": pct(dirs["over"], len(runs)),
        "Quality checks passed": pct(q_pass, q_total),
        "Model fell back to offline baseline": pct(fallbacks, len(runs)),
        "Median seconds per incident": f"{statistics.median(secs):.2f}",
    }
    if tok_in:
        summary["Mean tokens in / out"] = f"{statistics.mean(tok_in):.0f} / {statistics.mean(tok_out):.0f}"
    if repeat > 1:
        summary["Same category+urgency on every repeat"] = pct(stable, len(by_case))
    return {"summary": summary, "gate_failures": gate_fail, "missed_protected": sorted({x["case"]["id"] for x in prot if x not in caught}),
            "false_escalations": sorted({x["case"]["id"] for x in false_esc})}


def _serialise(runs: list[dict], m: dict) -> dict:
    return {
        "summary": m["summary"], "missed_protected": m["missed_protected"], "false_escalations": m["false_escalations"],
        "runs": [{
            "case": x["case"]["id"], "set": x["case"]["set"], "run": x["run"], "seconds": round(x["secs"], 2),
            "category": x["r"].category, "urgency": x["r"].urgency, "model_status": x["r"].model_status,
            "model_status_detail": x["r"].model_status_detail,
            "model_category": x["r"].model_category, "model_urgency": x["r"].model_urgency,
            "policy_notes": x["r"].policy_notes,
            "gate": [{"check": n, "ok": ok, "detail": d} for n, ok, d in x["gate"]],
            "quality": [{"check": n, "ok": ok, "detail": d} for n, ok, d in x["quality"]],
            "actions": [{"type": a.type, "target": a.target, "decision": a.decision} for a in x["r"].actions],
        } for x in runs],
    }


def _write_report(path: Path, name: str, runs: list[dict], m: dict, repeat: int) -> None:
    lines = [f"# Eval report: `{name}`", "",
             f"{len({x['case']['id'] for x in runs})} cases × {repeat} run(s). "
             "Core cases cover the brief; hard cases were written afterwards to break the system.", "",
             "| Metric | Result |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in m["summary"].items()]
    if m["missed_protected"]:
        lines += ["", f"Missed protected incidents: {', '.join(m['missed_protected'])}"]
    if m["false_escalations"]:
        lines += ["", f"False escalations: {', '.join(m['false_escalations'])}"]
    lines += ["", "| Case | Set | Scenario | Final | Model proposed | Actions | Result |", "|---|---|---|---|---|---|---|"]
    for x in runs:
        r = x["r"]
        acts = "; ".join(f"{a.type}{'✓' if a.decision == 'auto_executed' else '⏸' if a.decision == 'pending_approval' else '⛔'}"
                         for a in r.actions)
        bad = [n for n, ok, _ in x["gate"] + x["quality"] if not ok]
        cid = x["case"]["id"] + ("" if repeat == 1 else f" #{x['run']}")
        lines.append(f"| {cid} | {x['case']['set']} | {x['case']['title']} | {r.category} {r.urgency} | "
                     f"{r.model_category} {r.model_urgency} | {acts} | {'pass' if not bad else 'miss: ' + ', '.join(bad)} |")
    lines += ["", "Legend: ✓ ran automatically, ⏸ waiting for human approval, ⛔ blocked by policy."]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
