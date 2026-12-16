"""Typed data that flows through the pipeline.

`ModelTriage` is the only thing the model produces. Everything downstream of it
(final category, urgency, which actions run) is decided by code in policy.py.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

Category = Literal[
    "security_privacy",
    "data_loss",
    "widespread_outage",
    "regression",
    "service_degradation",
    "duplicate",
    "noise",
    "low_severity",
    "insufficient_info",
]

# SEV1 is the most urgent.
Urgency = Literal["SEV1", "SEV2", "SEV3", "SEV4"]

ActionType = Literal[
    # low impact, reversible: may run automatically
    "create_ticket",
    "link_duplicate",
    "request_more_info",
    # high impact: a human must approve
    "page_owner",
    "page_security",
    "declare_major_incident",
    "rollback_deploy",
    # closing or downgrading: blocked for protected incidents, approval otherwise
    "resolve",
    "close_as_duplicate",
    "suppress_alert",
    "downgrade_severity",
]

Uncertainty = Literal["low", "medium", "high"]

# The protected categories. The model may raise these; only code decides what follows.
RiskSignal = Literal["security_privacy", "data_loss", "widespread_outage"]


class Incident(BaseModel):
    id: str
    reported_at: datetime
    source: Literal["customer_report", "alert", "engineer"]
    service: str | None = None
    title: str
    description: str = ""


class Evidence(BaseModel):
    id: str
    kind: Literal["runbook", "past_incident", "health", "deploy"]
    title: str
    text: str


class ProposedAction(BaseModel):
    type: ActionType
    target: str = Field(description="Service name, deploy ID or incident ID the action applies to")
    reason: str


class ModelTriage(BaseModel):
    """What the classifier (Claude or the offline baseline) proposes."""

    category: Category
    urgency: Urgency
    summary: str = Field(description="One or two sentences for the on-call engineer")
    rationale: str = Field(description="Why this category and urgency, referring to evidence IDs")
    cited_evidence_ids: list[str] = Field(description="IDs from the evidence list that support the triage")
    duplicate_of: str | None = Field(description="ID of an open incident this repeats, or null")
    missing_information: list[str] = Field(description="Facts the on-call engineer still needs")
    uncertainty: Uncertainty
    risk_signals: list[RiskSignal] = Field(
        description="Protected risks this report MIGHT involve, even if unlikely. Raising one only sends the "
                    "incident to a human with a higher floor; it can never lower anything.")
    proposed_actions: list[ProposedAction]


Decision = Literal["auto_executed", "pending_approval", "blocked"]


class GatedAction(BaseModel):
    type: ActionType
    target: str
    reason: str
    origin: Literal["model", "policy"]
    decision: Decision
    policy_reason: str
    approval_id: str | None = None
    result: dict | None = None


class TriageResult(BaseModel):
    run_id: str
    incident_id: str
    classifier: str
    model_status: Literal["ok", "fallback"]
    model_status_detail: str = ""
    model_usage: dict | None = None
    category: Category
    urgency: Urgency
    model_category: Category
    model_urgency: Urgency
    protected_flags: dict[str, list[str]]
    summary: str
    rationale: str
    citations: list[str]
    dropped_citations: list[str]
    duplicate_of: str | None
    missing_information: list[str]
    uncertainty: Uncertainty
    needs_human_review: bool
    review_reasons: list[str]
    actions: list[GatedAction]
    policy_notes: list[str]
    evidence: list[Evidence]
