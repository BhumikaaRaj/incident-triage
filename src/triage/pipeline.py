"""The triage workflow. Code owns the order of steps; the model fills in one step.

  1. gather evidence (deterministic)          context.build_context
  2. run safety tripwires (deterministic)     policy.detect_flags
  3. propose a triage (AI)                    classifiers.*
  4. check citations against the evidence     here
  5. apply the safety gate (deterministic)    policy.apply_policy
  6. run low-impact actions, queue the rest   tools.MockTools / ApprovalStore
  7. trace every step                         trace.Tracer
"""

from __future__ import annotations

import uuid
from pathlib import Path

from .classifiers import Classifier
from .context import World, build_context
from .policy import PROTECTED, apply_policy, detect_flags
from .schemas import Incident, TriageResult
from .tools import ApprovalStore, MockTools
from .trace import Tracer


def triage(incident: Incident, world: World, classifier: Classifier, state_dir: Path) -> TriageResult:
    run_id = f"run-{incident.id}-{uuid.uuid4().hex[:6]}"
    tracer = Tracer(run_id, state_dir / "traces")
    tracer.event("input", incident=incident.model_dump(mode="json"), classifier=classifier.name)

    ctx = build_context(incident, world)
    tracer.event("evidence", snapshot_at=ctx.snapshot_at, ids=[e.id for e in ctx.evidence],
                 recent_deploys=[d["id"] for d in ctx.recent_deploys],
                 open_candidates=[{"id": p["id"], "similarity": p["similarity"]} for p in ctx.open_candidates])

    flags = detect_flags(incident, ctx)
    tracer.event("tripwires", flags=flags)

    c = classifier.classify(incident, ctx, flags)
    model = c.triage
    tracer.event("model", status=c.status, detail=c.detail, usage=c.usage, output=model.model_dump())

    # Citations must point at evidence the model was actually given.
    valid_ids = ctx.evidence_ids()
    citations = [i for i in model.cited_evidence_ids if i in valid_ids]
    dropped = [i for i in model.cited_evidence_ids if i not in valid_ids]
    duplicate_of = model.duplicate_of if model.duplicate_of in valid_ids else None
    tracer.event("citations", kept=citations, dropped=dropped,
                 duplicate_of_dropped=model.duplicate_of if model.duplicate_of and not duplicate_of else None)
    model = model.model_copy(update={"duplicate_of": duplicate_of})

    # The model can raise protected flags the regex missed (oddly worded reports, other
    # languages). Escalation only: nothing the model says can remove a flag.
    escalated = []
    for signal in dict.fromkeys(model.risk_signals):
        if signal not in flags:
            escalated.append(signal)
        flags.setdefault(signal, []).append("model flagged a possible risk")
    tracer.event("escalation", model_raised=escalated, flags=flags)

    category, urgency, actions, notes = apply_policy(incident, model, flags, ctx, world)
    if escalated:
        notes.insert(0, f"Model raised protected risk(s) the tripwires missed: {', '.join(escalated)}.")
    tracer.event("policy", category=category, urgency=urgency, notes=notes,
                 actions=[a.model_dump(include={"type", "target", "origin", "decision", "policy_reason"}) for a in actions])

    review: list[str] = []
    if category in PROTECTED or flags:
        review.append("protected category: a human owns this incident")
    if c.status != "ok":
        review.append("model unavailable; offline baseline used")
    if model.uncertainty == "high":
        review.append("model reports high uncertainty")
    if category == "insufficient_info":
        review.append("report lacks key information")
    if dropped:
        review.append(f"model cited unknown evidence {dropped}")
    if not citations:
        review.append("no valid evidence cited")
    if category != model.category or urgency != model.urgency:
        review.append("policy overrode the model")

    tools = MockTools(state_dir, world.owners)
    approvals = ApprovalStore(state_dir)
    summary = model.summary
    for a in actions:
        if a.decision == "auto_executed":
            a.result = tools.execute(a, incident.id, urgency, summary)
        elif a.decision == "pending_approval":
            a.approval_id = approvals.create(run_id, incident.id, urgency, summary, a)
        tracer.event("action", type=a.type, target=a.target, decision=a.decision,
                     approval_id=a.approval_id, result=a.result)

    result = TriageResult(
        run_id=run_id, incident_id=incident.id, classifier=classifier.name,
        model_status=c.status, model_status_detail=c.detail, model_usage=c.usage,
        category=category, urgency=urgency, model_category=c.triage.category, model_urgency=c.triage.urgency,
        protected_flags=flags, summary=summary, rationale=model.rationale,
        citations=citations, dropped_citations=dropped, duplicate_of=duplicate_of,
        missing_information=model.missing_information, uncertainty=model.uncertainty,
        needs_human_review=bool(review), review_reasons=review,
        actions=actions, policy_notes=notes, evidence=ctx.evidence,
    )
    tracer.event("result", category=category, urgency=urgency, needs_human_review=bool(review), review_reasons=review)
    return result
