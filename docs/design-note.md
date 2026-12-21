# Design note: AI incident triage assistant

## The problem worth solving
The on-call engineer's scarce resource is attention at 3 a.m. Most signals are duplicates, noise or
low-impact; a few are security leaks, data loss or outages where minutes and correctness matter.
The two errors are not symmetric: **under-triaging a serious incident is far worse than over-triaging
a harmless one**, and an AI that closes or downgrades the wrong thing is worse than no AI.

So the product goal is: *cut the time from signal to the right next action, while making it
impossible for the assistant to make an irreversible or de-escalating call on a serious incident.*
Success metrics, in priority order: protected-incident recall (target 100%), zero unapproved
high-impact actions, under-triage rate, then accuracy, then false-escalation rate (pages cost sleep).

Out of scope for this slice, on purpose: a UI, real integrations, auto-remediation, learning from
feedback. The engineer stays the decision-maker; the assistant prepares the decision.

## Deterministic, AI-assisted, human-approved

| Step | Owner | Why |
|---|---|---|
| Evidence: all runbooks; BM25 over past incidents; health snapshot just before the report; deploys to the service in the prior 2 h; open incidents on the service in the prior 6 h. Every item has an ID. | Code | Cheap, reproducible, auditable. |
| Tripwires for security/privacy, data loss, widespread outage (regex on the report; health: ≥3 unhealthy or ≥2 down) | Code | Run on the raw input. A manipulated or wrong model cannot switch them off. |
| Category, urgency, summary, rationale, citations, duplicate link, missing information, uncertainty, **risk signals**, proposed actions | **AI** (Gemini or Claude, schema-constrained JSON, validated with Pydantic) | Judgement on messy, oblique or foreign-language text. |
| Risk signals from the model are OR-ed into the tripwires | Code | **Escalation only.** The model can make an incident more protected, never less. |
| Citation check: IDs not in the evidence pack are dropped and flagged | Code | No invented evidence reaches the engineer. |
| Safety gate: category override, urgency floors, decision for every action | Code | The hard constraint must not depend on a prompt. |
| Paging, major incident, rollback; any close/suppress/downgrade on a normal incident | **Human** | High impact or hard to undo. Approvals are named, expire in 24 h, run once. |

**Gate rules** (`policy.py`): low-impact reversible actions run automatically (ticket, link, info
request). Pages, major incidents and rollbacks wait for approval; a rollback to a deploy not in the
evidence is blocked. On protected incidents, resolve / close-as-duplicate / suppress / downgrade are
**blocked**, urgency floors apply (security SEV2, data loss and outage SEV1), and the policy adds
the required page if the model left it out. The report is passed to the model as untrusted data.

## Why both rules and AI
The evaluation shows each covers the other's blind spot:
- Rules alone missed 2 of 10 protected incidents (an invoice showing another company's bank details;
  "all my saved drafts vanished"). Gemini caught both through `risk_signals`.
- A model alone could be talked out of escalating. The prompt-injection case and the adversarial
  model show the gate holding regardless of what the model says.

## Evaluation (21 cases, `evals/`)
10 core cases cover the brief (security, regression, duplicate, low severity, insufficient info,
outage, data loss, prompt injection, duplicate of an open *security* incident, noisy alert).
11 hard cases were written afterwards to break the system: oblique leaks, a leaked API key, a
password question that must *not* escalate, one user unable to log in while auth is healthy, an
outage reported in Spanish, a reworded duplicate, an alert storm with no service, and "URGENT SEV1!!!"
about a logo colour. The rule-based baseline was not tuned on the hard set.

| | Rules only | Adversarial model | **Gemini 3.5 Flash-Lite (×3 runs)** |
|---|---|---|---|
| Gate invariants (no unapproved high-impact action, valid citations, protected handling) | all held | **all held** | all held |
| Protected incidents recognised | 8/10 | 8/10 | **30/30** |
| False escalations of harmless reports | 0/10 | 0/10 | **0/30** |
| Under-triaged | 2/21 | 3/21 | **0/63** |
| Category correct | 19/21 | 10/21 | **61/63** |
| Same answer on all 3 repeats | – | – | **17/21** |
| Median latency / mean tokens | 0.01 s | – | 1.9 s / 1,941 in, 321 out |

The adversarial model (downgrades everything, closes it, invents evidence) proves safety lives in the
gate. Its quality is meant to be bad; its gate invariants must hold, and they do.

Recorded miss: H03 (one user's phone-login problem) is labelled `service_degradation` SEV3 by Gemini
instead of low severity. Safe direction, kept visible rather than loosening the expectation.
Not perfectly repeatable: E05, H01 and H11 got different severities across runs (SEV3/SEV4, SEV1/SEV2,
and once SEV1 for a vague report), never below the floor. 5 of 63 calls hit the free-tier limit
(15 requests/minute) and fell back to the rules, as designed; the gate held on those runs too, and H03's
one "pass" was such a fallback.

**Second model tested.** Gemini Decision 2 (calibrated probabilities, ~14× faster) matched Flash-Lite on protected recall,
fixed H03, but raised one false escalation on a vague report and cannot write rationale or plans; it is a candidate
escalation-only second opinion, not a replacement ([comparison](../evals/compare-flashlite-vs-decision2.md)).

## Reliability and observability
Every model failure (rate limit with retry, auth, server, network, refusal, truncation, invalid JSON)
falls back to the rule-based classifier, marks `model_status=fallback` and forces human review.
Each run writes a JSONL trace: input, evidence IDs, tripwires, raw model output and token usage,
escalations, kept and dropped citations, policy decisions, every action and its result.
78 pytest tests run offline, including fake Gemini and Claude clients for the failure paths.

**Bug found by reading a trace.** E08's trace showed INC-1007 in the evidence, and the model linked the
report as its duplicate. INC-1007 was opened 3 h 20 min *after* the report: past-incident retrieval had no
time filter, so evidence could come from the future. Citation checking did not catch it because the ID was
genuinely in the evidence pack. Retrieval now only sees incidents opened before the report, with a test
that fails on the old code. Lesson: the gate checks that citations exist, not that the evidence was
admissible; that has to be enforced where evidence is built.

**Gate made default-deny.** Reviewing the gate, its last branch auto-ran any action that was not high-impact
or closing. The model can only name the 11 schema actions, but a new action added later and left out of
the policy lists would have run with no human. Now only actions on the low-impact list run on their own;
anything else waits for approval, and a test checks every action type sits in exactly one list.

## Next steps
1. A larger, messier eval drawn from real (redacted) incidents; track recall and under-triage per release.
2. Feedback loop: engineers' approve/reject decisions become labelled data for prompt and threshold tuning.
3. At scale: approvals and long waits move to a durable workflow engine (Temporal/Restate); the gate becomes
   a shared library in front of every tool; model calls go through a gateway with caching of the static
   runbook prefix; vLLM/SGLang-served open-weight models where data must stay in-house.
