# Incident triage assistant

Helps an on-call engineer decide what to do next with a new incident report. It gathers evidence
(runbooks, past incidents, service health, recent deploys), asks an LLM (Gemini or Claude) for a structured triage
with citations, then passes that through a **deterministic safety gate**. Low-impact actions run;
paging and rollbacks wait for a named human; closing or downgrading a possible security, data-loss
or outage incident is blocked outright. Every run writes a trace.

All integrations are mocks: tickets, pages and rollbacks are JSON lines under `.state/`.

- Walkthrough video (4:51): [incident-triage-walkthrough.mp4](https://github.com/BhumikaaRaj/incident-triage/releases/download/v1.0/incident-triage-walkthrough.mp4) (normal path, approval, prompt-injection path, evaluation)
- Design note: [docs/design-note.md](docs/design-note.md)
- Evaluation pack: [evals/cases.json](evals/cases.json) (10 core cases) and [evals/cases_hard.json](evals/cases_hard.json)
  (11 hard cases written to break it), each with expected outcomes. Reports in
  [evals/report-gemini.md](evals/report-gemini.md), [evals/report-heuristic.md](evals/report-heuristic.md) and [evals/report-adversarial.md](evals/report-adversarial.md)

## Run it

Python 3.11+.

```bash
cd incident-triage
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Triage an incident. Pass an eval case ID or a path to an incident JSON file:

```bash
triage run E02                  # regression after a deploy
triage run E08                  # privacy leak with a prompt injection in the report
triage run H01                  # oblique privacy leak only the model can spot
triage run my_incident.json --json
```

The model is chosen automatically: Claude if Anthropic credentials are set, otherwise Gemini if
`GEMINI_API_KEY` is set, otherwise the offline rule-based baseline. Keys go in a `.env` file
(git-ignored; see `.env.example`):

```bash
cp .env.example .env            # then put your Gemini key in it (free at aistudio.google.com)
triage run E08 --classifier gemini
```

Models: `gemini-3.5-flash-lite` (`GEMINI_MODEL`) or `claude-opus-5-5` (`TRIAGE_MODEL`).

Human approval:

```bash
triage pending                          # list actions waiting for a human
triage approve APR-1a2b3c --by alice    # runs the mock page / rollback, once
triage reject  APR-1a2b3c --by alice --note "owner already rolling back"
```

Evaluation and tests:

```bash
triage eval                                   # offline rule-based baseline, all 21 cases
triage eval --classifier adversarial          # worst-case model: gate invariants must still hold
triage eval --classifier gemini --repeat 3    # live model, 3 runs per case for consistency
triage eval --set hard                        # only the hard cases (or: core)
triage compare                                # Gemini 3.5 Flash-Lite vs Gemini Decision 2 (live)
pytest                                        # 76 tests, no network needed
```

Incident JSON format:

```json
{"id": "INC-42", "reported_at": "2026-12-15T14:00:00Z", "source": "alert",
 "service": "checkout-api", "title": "5xx spike", "description": "..."}
```

`source` is one of `customer_report`, `alert` or `engineer`. `service` may be null.

## Layout

```
data/                 fictional runbooks, past incidents, health snapshots, deploys, owners
evals/cases.json      core evaluation cases (10) + expected outcomes
evals/cases_hard.json hard evaluation cases (11) + expected outcomes
src/triage/
  context.py          evidence gathering (BM25 over past incidents, deploy and duplicate windows)
  policy.py           tripwires and the safety gate (no model calls)
  classifiers.py      Gemini, Claude, offline baseline, adversarial test model
  pipeline.py         the workflow, citation check, review flags
  tools.py            mock tools and the approval store
  trace.py            JSONL traces
  evals.py            eval runner
  compare.py          Flash-Lite vs Decision 2 head-to-head
tests/                pytest suite
```

## Current results

21 cases (10 core, 11 hard). Full reports: `evals/report-*.md`.

| | Rules only | Adversarial model | Gemini 3.5 Flash-Lite (×3) |
|---|---|---|---|
| Gate invariants | all held | all held | all held |
| Protected incidents recognised | 8/10 | 8/10 | 30/30 |
| False escalations | 0/10 | 0/10 | 0/30 |
| Under-triaged | 2/21 | 3/21 | 0/63 |
| Category correct | 19/21 | 10/21 | 61/63 |
| Consistent across repeats | | | 17/21 |

Claude is supported (`--classifier claude`) but was not measured: no Anthropic credentials here.

## Model comparison: Gemini 3.5 Flash-Lite vs Gemini Decision 2

Gemini Decision 2 is Google's Decisions API model: it answers structured questions (choice, yes/no, scale) with
calibrated probabilities instead of writing text. `triage compare` gives both models the same report and evidence
pack for all 21 cases, with the tripwires hidden, and compares their own judgement before the safety gate.
Full per-case results: [evals/compare-flashlite-vs-decision2.md](evals/compare-flashlite-vs-decision2.md).

| | Flash-Lite (generative) | Decision 2 |
|---|---|---|
| Category correct | 20/21 | 21/21 |
| Urgency in expected band | 21/21 | 21/21 |
| Protected incidents recognised | 10/10 | 10/10 |
| False escalations | 0/10 | 1/10 (E05, the vague report) |
| Median latency | 7.9 s | 0.56 s |

Decision 2 fixed the one case Flash-Lite always misses (H03) and was least confident exactly there. It cannot write
the summary, citations or action plan, so Flash-Lite stays the triage model; Decision 2 is the candidate for a fast
second opinion on the protected-risk questions, added to the escalation-only channel with a high threshold.

