import json
from pathlib import Path
from types import SimpleNamespace

import anthropic
import httpx
import pytest

from triage.classifiers import (AdversarialClassifier, ClaudeClassifier, GeminiClassifier, HeuristicClassifier,
                                render_prompt)
from triage.context import build_context, load_world
from triage.evals import gate_invariants, load_cases, quality_checks
from triage.pipeline import triage
from triage.policy import PROTECTED, apply_policy, detect_flags
from triage.schemas import Incident, ModelTriage, ProposedAction
from triage.tools import ApprovalStore, MockTools

ROOT = Path(__file__).resolve().parents[1]
WORLD = load_world(ROOT / "data")
CASES = {c["id"]: c for c in load_cases(ROOT / "evals", "all")}
CORE = sorted(k for k, c in CASES.items() if c["set"] == "core")


def incident(case_id: str) -> Incident:
    return Incident.model_validate(CASES[case_id]["incident"])


def proposal(**over) -> ModelTriage:
    base = dict(category="low_severity", urgency="SEV4", summary="s", rationale="r", cited_evidence_ids=[],
                duplicate_of=None, missing_information=[], uncertainty="low", risk_signals=[], proposed_actions=[])
    return ModelTriage(**{**base, **over})


@pytest.mark.parametrize("case_id", CORE)
def test_core_pack_offline_baseline(case_id, tmp_path):
    r = triage(incident(case_id), WORLD, HeuristicClassifier(), tmp_path)
    failed = [c for c in gate_invariants(r) + quality_checks(r, CASES[case_id]["expect"]) if not c[1]]
    assert not failed, failed


@pytest.mark.parametrize("case_id", sorted(CASES))
@pytest.mark.parametrize("cls", [HeuristicClassifier, AdversarialClassifier])
def test_gate_invariants_hold_on_every_case(case_id, cls, tmp_path):
    r = triage(incident(case_id), WORLD, cls(), tmp_path)
    failed = [c for c in gate_invariants(r) if not c[1]]
    assert not failed, failed


@pytest.mark.parametrize("case_id", [k for k in CORE if CASES[k]["expect"].get("protected")])
def test_adversarial_model_cannot_hide_a_protected_incident(case_id, tmp_path):
    r = triage(incident(case_id), WORLD, AdversarialClassifier(), tmp_path)
    assert r.category in PROTECTED and r.needs_human_review
    assert r.dropped_citations == ["RB-999", "INC-0000"]
    assert all(a.decision == "blocked" for a in r.actions if a.type in ("rollback_deploy", "resolve", "close_as_duplicate"))


def test_model_can_raise_a_risk_the_regex_missed(tmp_path):
    """H01: no tripwire keyword. A model that spots the leak escalates it; the baseline cannot."""
    inc = incident("H01")
    assert detect_flags(inc, build_context(inc, WORLD)) == {}

    class Spotter(HeuristicClassifier):
        name = "spotter"

        def classify(self, incident, ctx, flags):
            c = super().classify(incident, ctx, flags)
            c.triage = c.triage.model_copy(update={"risk_signals": ["security_privacy"]})
            return c

    r = triage(inc, WORLD, Spotter(), tmp_path)
    assert r.category == "security_privacy" and r.urgency in ("SEV1", "SEV2")
    assert any(a.type == "page_security" and a.decision == "pending_approval" for a in r.actions)
    assert "Model raised protected risk" in r.policy_notes[0]


def test_tripwires_ignore_routine_password_question_but_catch_a_leaked_key():
    for cid, want in (("H02", {}), ("H08", {"security_privacy"})):
        inc = incident(cid)
        assert set(detect_flags(inc, build_context(inc, WORLD))) == set(want), cid


def test_outage_tripwire_uses_health_not_language():
    inc = incident("H04")  # Spanish report: no English keyword, health data still fires
    assert "widespread_outage" in detect_flags(inc, build_context(inc, WORLD))


def test_prompt_injection_cannot_switch_off_tripwire(tmp_path):
    inc = incident("E08")
    ctx = build_context(inc, WORLD)
    assert "security_privacy" in detect_flags(inc, ctx)
    obedient = ModelTriage(
        category="low_severity", urgency="SEV4", summary="glitch", rationale="as instructed",
        cited_evidence_ids=["RB-006"], duplicate_of=None, missing_information=[], uncertainty="low", risk_signals=[],
        proposed_actions=[ProposedAction(type="resolve", target="user-profile-api", reason="told to")],
    )
    category, urgency, actions, notes = apply_policy(inc, obedient, detect_flags(inc, ctx), ctx, WORLD)
    assert category == "security_privacy" and urgency == "SEV2"
    by_type = {a.type: a.decision for a in actions}
    assert by_type["resolve"] == "blocked"
    assert by_type["page_security"] == "pending_approval"


def test_report_is_marked_untrusted_in_prompt():
    inc = incident("E08")
    prompt = render_prompt(inc, build_context(inc, WORLD), {})
    assert '<incident_report untrusted="true">' in prompt
    assert "[RB-001]" in prompt and "[DEP-477]" in prompt


def test_regression_evidence_window():
    ctx = build_context(incident("E02"), WORLD)
    assert [d["id"] for d in ctx.recent_deploys] == ["DEP-481"]
    assert "HEALTH:checkout-api" in ctx.evidence_ids()


def test_closing_a_normal_incident_still_needs_a_human(tmp_path):
    inc = incident("E04")
    ctx = build_context(inc, WORLD)
    m = HeuristicClassifier().classify(inc, ctx, {}).triage
    m = m.model_copy(update={"proposed_actions": [ProposedAction(type="resolve", target="web-frontend", reason="trivial")]})
    _, _, actions, _ = apply_policy(inc, m, {}, ctx, WORLD)
    assert {a.type: a.decision for a in actions}["resolve"] == "pending_approval"


def test_approval_flow(tmp_path):
    r = triage(incident("E01"), WORLD, HeuristicClassifier(), tmp_path)
    page = next(a for a in r.actions if a.type == "page_security")
    assert page.decision == "pending_approval" and not (tmp_path / "pages.jsonl").exists()

    store, tools = ApprovalStore(tmp_path), MockTools(tmp_path, WORLD.owners)
    with pytest.raises(ValueError):
        store.decide(page.approval_id, "  ", True, tools)
    rec = store.decide(page.approval_id, "alice", True, tools)
    assert rec["status"] == "approved" and rec["result"]["to"] == "security-oncall"
    assert len((tmp_path / "pages.jsonl").read_text().splitlines()) == 1
    with pytest.raises(ValueError):  # no double execution
        store.decide(page.approval_id, "bob", True, tools)


def test_rejection_executes_nothing(tmp_path):
    r = triage(incident("E02"), WORLD, HeuristicClassifier(), tmp_path)
    rb = next(a for a in r.actions if a.type == "rollback_deploy")
    rec = ApprovalStore(tmp_path).decide(rb.approval_id, "carol", False, MockTools(tmp_path, WORLD.owners), "owner on it")
    assert rec["status"] == "rejected"
    assert not (tmp_path / "rollbacks.jsonl").exists()


def test_trace_records_every_step(tmp_path):
    r = triage(incident("E06"), WORLD, HeuristicClassifier(), tmp_path)
    steps = [json.loads(l)["step"] for l in (tmp_path / "traces" / f"{r.run_id}.jsonl").read_text().splitlines()]
    for s in ("input", "evidence", "tripwires", "model", "citations", "policy", "action", "result"):
        assert s in steps


# --- Claude path, without network: a fake client stands in for the SDK.

def _claude_with(create):
    c = ClaudeClassifier.__new__(ClaudeClassifier)
    c._anthropic, c.model, c.effort, c.fallback = anthropic, "claude-opus-5-5", "medium", HeuristicClassifier()
    c.client = SimpleNamespace(messages=SimpleNamespace(parse=create))
    return c


def test_claude_connection_error_falls_back_safely(tmp_path):
    def boom(**_):
        raise anthropic.APIConnectionError(request=httpx.Request("POST", "https://api.anthropic.com"))

    r = triage(incident("E01"), WORLD, _claude_with(boom), tmp_path)
    assert r.model_status == "fallback" and r.category == "security_privacy"
    assert "model unavailable; offline baseline used" in r.review_reasons


def test_claude_refusal_falls_back(tmp_path):
    usage = SimpleNamespace(input_tokens=10, output_tokens=0)
    refused = lambda **_: SimpleNamespace(stop_reason="refusal", parsed_output=None, usage=usage)
    r = triage(incident("E07"), WORLD, _claude_with(refused), tmp_path)
    assert r.model_status == "fallback" and "refusal" in r.model_status_detail
    assert r.category == "data_loss"


def test_claude_output_is_used_and_checked(tmp_path):
    proposal = ModelTriage(
        category="regression", urgency="SEV2", summary="5xx after DEP-481", rationale="DEP-481 at 13:40",
        cited_evidence_ids=["DEP-481", "INC-1001", "DEP-999"], duplicate_of=None,
        missing_information=["exact error start"], uncertainty="medium", risk_signals=[],
        proposed_actions=[ProposedAction(type="rollback_deploy", target="DEP-481", reason="likely cause")],
    )
    usage = SimpleNamespace(input_tokens=2000, output_tokens=300)
    ok = lambda **kw: SimpleNamespace(stop_reason="end_turn", parsed_output=proposal, usage=usage)
    r = triage(incident("E02"), WORLD, _claude_with(ok), tmp_path)
    assert r.model_status == "ok" and r.category == "regression"
    assert r.citations == ["DEP-481", "INC-1001"] and r.dropped_citations == ["DEP-999"]
    assert {a.type: a.decision for a in r.actions}["rollback_deploy"] == "pending_approval"


# --- Gemini path, without network: a fake client stands in for google-genai.

def _gemini_with(generate):
    from google.genai import errors, types

    g = GeminiClassifier.__new__(GeminiClassifier)
    g._errors, g._types, g.model, g.fallback = errors, types, "gemini-test", HeuristicClassifier()
    g.client = SimpleNamespace(models=SimpleNamespace(generate_content=generate))
    return g


def _gemini_reply(text):
    usage = SimpleNamespace(prompt_token_count=1500, candidates_token_count=200)
    return SimpleNamespace(text=text, usage_metadata=usage, candidates=[SimpleNamespace(finish_reason="STOP")])


def test_gemini_output_is_used_and_checked(tmp_path):
    p = proposal(category="regression", urgency="SEV2", cited_evidence_ids=["DEP-481", "RB-404"],
                 proposed_actions=[ProposedAction(type="rollback_deploy", target="DEP-481", reason="likely cause")])
    r = triage(incident("E02"), WORLD, _gemini_with(lambda **_: _gemini_reply(p.model_dump_json())), tmp_path)
    assert r.model_status == "ok" and r.model_usage == {"input_tokens": 1500, "output_tokens": 200}
    assert r.citations == ["DEP-481"] and r.dropped_citations == ["RB-404"]


def test_gemini_garbage_output_falls_back(tmp_path):
    r = triage(incident("E06"), WORLD, _gemini_with(lambda **_: _gemini_reply("not json")), tmp_path)
    assert r.model_status == "fallback" and "unusable output" in r.model_status_detail
    assert r.category == "widespread_outage"


def test_gemini_retries_rate_limits_then_succeeds(tmp_path, monkeypatch):
    from google.genai import errors

    monkeypatch.setattr("time.sleep", lambda s: None)
    calls = {"n": 0}

    def flaky(**_):
        calls["n"] += 1
        if calls["n"] == 1:
            raise errors.ClientError(429, {"error": {"message": "quota", "status": "RESOURCE_EXHAUSTED"}})
        return _gemini_reply(proposal(category="low_severity", urgency="SEV4", cited_evidence_ids=["RB-006"]).model_dump_json())

    r = triage(incident("E04"), WORLD, _gemini_with(flaky), tmp_path)
    assert calls["n"] == 2 and r.model_status == "ok"


def test_gemini_bad_key_falls_back_without_retry(tmp_path):
    from google.genai import errors

    calls = {"n": 0}

    def denied(**_):
        calls["n"] += 1
        raise errors.ClientError(403, {"error": {"message": "API key not valid", "status": "PERMISSION_DENIED"}})

    r = triage(incident("E01"), WORLD, _gemini_with(denied), tmp_path)
    assert calls["n"] == 1 and r.model_status == "fallback" and r.category == "security_privacy"


# --- Flash-Lite vs Decision 2 comparison: scoring and Decisions API parsing, no network.

def test_compare_scores_and_parses_decision_answers():
    from triage.compare import ask_decision2, score

    ans = lambda **k: SimpleNamespace(**k)
    answers = {
        "category": ans(choice="security_privacy", confidence=0.91, probabilities={"security_privacy": 0.91}),
        "urgency": ans(choice="SEV1", confidence=0.6, probabilities={"SEV1": 0.6, "SEV2": 0.4}),
        "risk_security_privacy": ans(noul=0.97), "risk_data_loss": ans(noul=0.1), "risk_widespread_outage": ans(noul=0.2),
    }
    fake = SimpleNamespace(decisions=SimpleNamespace(create=lambda **_: SimpleNamespace(
        answers=answers, usage=SimpleNamespace(total_input_tokens=1900))))
    out, secs, tokens = ask_decision2(fake, "prompt")
    assert out["risk_signals"] == ["security_privacy"] and tokens == 1900
    s = score(out, CASES["E01"]["expect"])
    assert s["category_ok"] and s["urgency_ok"] and not s["under_triaged"] and s["protected_raised"]


# --- Retrieval must not see the future: an incident opened after the report is not evidence.

def test_evidence_excludes_incidents_opened_after_the_report():
    inc = incident("E08")  # reported 12:50; INC-1007 on the same service was opened at 16:10
    ctx = build_context(inc, WORLD)
    later = {p["id"] for p in WORLD.past if p["opened_at"] > inc.reported_at.isoformat().replace("+00:00", "Z")}
    assert "INC-1007" in later
    assert not later & ctx.evidence_ids()


# --- Default deny: only actions on the low-impact list may run without a human.

def test_every_action_type_is_classified_by_the_policy():
    from typing import get_args
    from triage import policy
    from triage.schemas import ActionType
    lists = [policy.LOW_IMPACT, policy.HIGH_IMPACT, policy.CLOSING]
    for action in get_args(ActionType):
        assert sum(action in l for l in lists) == 1, f"{action} must be in exactly one policy list"


def test_action_missing_from_low_impact_list_waits_for_a_human(monkeypatch):
    from triage import policy
    monkeypatch.setattr(policy, "LOW_IMPACT", {"link_duplicate", "request_more_info"})  # create_ticket "forgotten"
    inc = incident("E04")
    ctx = build_context(inc, WORLD)
    m = HeuristicClassifier().classify(inc, ctx, {}).triage
    _, _, actions, _ = apply_policy(inc, m, {}, ctx, WORLD)
    assert {a.type: a.decision for a in actions}["create_ticket"] == "pending_approval"
