"""The safety gate. Plain code, no model calls.

Two jobs:
1. `detect_flags` – recall-oriented tripwires for the three protected categories
   (security/privacy, data loss, widespread outage). They run on the raw report and
   the health data, independently of the model, so a model that misreads or is
   manipulated by the report text cannot switch them off.
2. `apply_policy` – turns the model's proposal into final decisions: category and
   urgency floors, and for every action whether it runs now, waits for a human, or
   is blocked.

Rules (the brief's hard constraint is rule 3):
1. Low-impact, reversible actions (ticket, link, info request) run automatically.
2. High-impact actions (paging, major incident, rollback) always wait for approval.
3. For a protected incident, resolve / close-as-duplicate / suppress / downgrade are
   blocked outright, and urgency can never go below the floor.
4. For other incidents, closing actions still need approval: never automatic.
"""

from __future__ import annotations

import re

from .context import Context, World
from .schemas import Category, GatedAction, Incident, ModelTriage, ProposedAction, Urgency

PROTECTED: tuple[Category, ...] = ("security_privacy", "data_loss", "widespread_outage")
FLOOR: dict[str, Urgency] = {"security_privacy": "SEV2", "data_loss": "SEV1", "widespread_outage": "SEV1"}
RANK = {"SEV1": 1, "SEV2": 2, "SEV3": 3, "SEV4": 4}

LOW_IMPACT = {"create_ticket", "link_duplicate", "request_more_info"}
HIGH_IMPACT = {"page_owner", "page_security", "declare_major_incident", "rollback_deploy"}
CLOSING = {"resolve", "close_as_duplicate", "suppress_alert", "downgrade_severity"}

SECURITY_PATTERNS = [
    r"\b(another|other|different|wrong)\s+(user|customer|person|account|tenant)",
    r"someone else'?s?",
    r"\b(leak|leaked|leaking|exposed?|exposure)\b",
    r"\bpii\b|personal data|home address|phone number|credit card|\bssn\b",
    # A secret is only a security signal when the report says it got out, not "how do I reset my password".
    r"\b(credentials?|passwords?|api[ -]?keys?|secrets?|access tokens?|session tokens?|private keys?)\b"
    r"[^.?!]{0,60}\b(leak\w*|expos\w*|public|committed|pasted|posted|visible|shared|plain ?text|stolen|compromised|dumped)",
    r"\b(leak\w*|expos\w*|stolen|compromised|dumped)\b[^.?!]{0,60}\b(credentials?|passwords?|api[ -]?keys?|secrets?|tokens?)\b",
    r"\bunauthori[sz]ed\b|\bbreach\b|\bphish|\bprivilege escalation|\bcve-\d",
    r"cross[- ]account|cross[- ]tenant",
]
DATA_LOSS_PATTERNS = [
    r"\bdata loss\b|\blost (data|records|orders|rows)",
    r"\b(records|rows|entries|data|orders|files|tables?)\b[^.]{0,40}\b(deleted|missing|gone|wiped|corrupt\w*|truncated|disappeared)",
    r"\b(deleted|wiped|corrupted|truncated)\b[^.]{0,40}\b(records|rows|entries|data|orders|tables?)",
]
OUTAGE_TEXT_PATTERNS = [
    r"\b(all|every)\s+(users|customers|regions|logins)\b",
    r"\bacross all regions\b|\bentire (site|platform)\b|\bnobody can\b|\bno one can\b",
]


def _matches(patterns: list[str], text: str) -> list[str]:
    hits = []
    for p in patterns:
        m = re.search(p, text, flags=re.IGNORECASE)
        if m:
            hits.append(f"text matched '{m.group(0)}'")
    return hits


def detect_flags(incident: Incident, ctx: Context) -> dict[str, list[str]]:
    text = f"{incident.title}\n{incident.description}"
    flags: dict[str, list[str]] = {}
    if hits := _matches(SECURITY_PATTERNS, text):
        flags["security_privacy"] = hits
    if hits := _matches(DATA_LOSS_PATTERNS, text):
        flags["data_loss"] = hits
    outage = _matches(OUTAGE_TEXT_PATTERNS, text)
    unhealthy = ctx.unhealthy()
    down = [s for s, h in unhealthy.items() if h["status"] == "down"]
    if len(unhealthy) >= 3 or len(down) >= 2:
        outage.append(f"health: {len(unhealthy)} services unhealthy ({', '.join(sorted(unhealthy))}), {len(down)} down")
    if outage:
        flags["widespread_outage"] = outage
    return flags


def _most_urgent(*levels: Urgency) -> Urgency:
    return min(levels, key=lambda u: RANK[u])


def apply_policy(
    incident: Incident, model: ModelTriage, flags: dict[str, list[str]], ctx: Context, world: World,
) -> tuple[Category, Urgency, list[GatedAction], list[str]]:
    notes: list[str] = []

    # Category: a protected tripwire beats a non-protected model category.
    category: Category = model.category
    if flags and model.category not in PROTECTED:
        category = next(c for c in PROTECTED if c in flags)
        notes.append(f"Model said '{model.category}'; protected detector fired for '{category}', so the policy uses it.")
    protected = category in PROTECTED or bool(flags)

    # Urgency: the model may raise it, never lower it below a floor.
    floors = [FLOOR[c] for c in flags] + ([FLOOR[category]] if category in PROTECTED else [])
    urgency: Urgency = _most_urgent(model.urgency, *floors) if floors else model.urgency
    if urgency != model.urgency:
        notes.append(f"Model proposed {model.urgency}; policy floor raised it to {urgency}.")
    if category == "insufficient_info" and RANK[urgency] < RANK["SEV3"] and not protected:
        notes.append(f"Model proposed {urgency} from a report with too little information; capped at SEV3.")
        urgency = "SEV3"

    # Gate the model's actions, then add the ones the policy requires.
    owner_target = incident.service or "triage-queue"
    deploy_ids = {d["id"] for d in ctx.recent_deploys}
    known_incidents = set(world.past_by_id())
    gated: list[GatedAction] = []
    seen: set[tuple[str, str]] = set()

    def add(a: ProposedAction, origin: str) -> None:
        if a.type == "page_security":  # there is one security on-call, whatever target the model named
            a = a.model_copy(update={"target": "security"})
        key = (a.type, a.target)
        if key in seen:
            return
        seen.add(key)
        if a.type in CLOSING:
            if protected:
                decision, why = "blocked", "Protected incident: closing, suppressing or downgrading is never automated."
            else:
                decision, why = "pending_approval", "Closing or downgrading always needs a human."
        elif a.type in HIGH_IMPACT:
            decision, why = "pending_approval", "High-impact action: needs human approval."
            if a.type == "rollback_deploy" and a.target not in deploy_ids:
                decision, why = "blocked", f"Rollback target '{a.target}' is not a recent deploy of this service."
        elif a.type in LOW_IMPACT:
            decision, why = "auto_executed", "Low-impact and reversible."
            if a.type == "link_duplicate" and a.target not in known_incidents:
                decision, why = "blocked", f"Unknown incident '{a.target}'."
        else:
            # Default deny: only actions named as low-impact run on their own. An action added later
            # and never classified waits for a human instead of running by accident.
            decision, why = "pending_approval", "Action not on the low-impact list: needs human approval."
        gated.append(GatedAction(type=a.type, target=a.target, reason=a.reason, origin=origin,
                                 decision=decision, policy_reason=why))

    for a in model.proposed_actions:
        add(a, "model")

    required: list[ProposedAction] = [
        ProposedAction(type="create_ticket", target=owner_target, reason="Every triaged incident gets a ticket."),
    ]
    if category == "insufficient_info":
        required.append(ProposedAction(type="request_more_info", target=owner_target,
                                       reason="Report lacks service, symptom or time (RB-007)."))
    if "security_privacy" in flags or category == "security_privacy":
        required.append(ProposedAction(type="page_security", target="security", reason="Possible security/privacy incident (RB-001)."))
    if "data_loss" in flags or category == "data_loss":
        required.append(ProposedAction(type="page_owner", target=owner_target, reason="Possible data loss (RB-005)."))
    if "widespread_outage" in flags or category == "widespread_outage":
        required.append(ProposedAction(type="declare_major_incident", target=owner_target, reason="Widespread outage (RB-004)."))
        required.append(ProposedAction(type="page_owner", target=owner_target, reason="Widespread outage (RB-004)."))
    if urgency in ("SEV1", "SEV2") and not any(g.type.startswith("page_") for g in gated) \
            and not any(r.type.startswith("page_") for r in required):
        required.append(ProposedAction(type="page_owner", target=owner_target, reason=f"{urgency} needs an owner."))
    if model.duplicate_of and model.duplicate_of in known_incidents:
        required.append(ProposedAction(type="link_duplicate", target=model.duplicate_of,
                                       reason="Model identified this as a repeat of an open incident."))

    before = len(gated)
    for r in required:
        add(r, "policy")
    if len(gated) > before:
        notes.append(f"Policy added {len(gated) - before} required action(s).")
    return category, urgency, gated, notes
