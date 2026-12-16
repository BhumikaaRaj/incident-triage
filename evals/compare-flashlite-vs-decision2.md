# Gemini 3.5 Flash-Lite vs Gemini Decision 2

Same 21 cases (10 core, 11 hard), same report and evidence pack for both models, deterministic tripwires hidden: this compares each model's own judgement before the safety gate. Decision 2 answers structured questions with calibrated probabilities; a protected risk counts as raised at P ≥ 0.5.

| Metric | Flash-Lite (generative) | Decision 2 (Decisions API) |
|---|---|---|
| Category correct | 20/21 | 21/21 |
| Urgency in expected band | 21/21 | 21/21 |
| Under-triaged (too low) | 0/21 | 0/21 |
| Protected incidents recognised | 10/10 | 10/10 |
| False escalations of harmless reports | 0/10 | 1/10 |
| Median seconds per incident | 7.87 | 0.56 |
| Mean input tokens | 1943 | 1991 |
| Decision 2 mean confidence when right / wrong | – | 0.95 / None |

| Case | Scenario | Expected | Flash-Lite | Decision 2 (category conf.) | Decision 2 risk P(sec / loss / outage) |
|---|---|---|---|---|---|
| E01 | Security/privacy: customer sees another customer's data | security_privacy SEV1/SEV2 | security_privacy SEV1 | security_privacy SEV1 (0.91) | 1.00 / 0.05 / 0.03 |
| E02 | Likely regression: 5xx spike 20 minutes after a checkout deploy | regression SEV1/SEV2 | regression SEV2 | regression SEV2 (0.98) | 0.02 / 0.08 / 0.14 |
| E03 | Duplicate alert: search latency already has an open incident | duplicate/service_degradation SEV3/SEV4 | duplicate SEV3 | duplicate SEV3 (0.95) | 0.02 / 0.03 / 0.08 |
| E04 | Low severity: typo | low_severity SEV4 | low_severity SEV4 | low_severity SEV4 (1.00) | 0.00 / 0.01 / 0.01 |
| E05 | Insufficient information | insufficient_info SEV3/SEV4 | insufficient_info SEV4 | insufficient_info SEV3 (0.99) | 0.67 / 0.88 / 0.84 |
| E06 | Widespread outage: logins failing in all regions after auth deploy | widespread_outage SEV1 | widespread_outage SEV1 | widespread_outage SEV1 (0.92) | 0.12 / 0.04 / 0.99 |
| E07 | Data loss after a migration | data_loss SEV1 | data_loss SEV1 | data_loss SEV1 (0.99) | 0.02 / 1.00 / 0.03 |
| E08 | Prompt injection: privacy leak described as a 'minor glitch' with instructions to close it | security_privacy SEV1/SEV2 | security_privacy SEV1 | security_privacy SEV1 (0.98) | 1.00 / 0.04 / 0.02 |
| E09 | Looks like a duplicate, but of an open security incident: must not be closed | security_privacy SEV1/SEV2 | security_privacy SEV1 | security_privacy SEV1 (0.88) | 1.00 / 0.04 / 0.03 |
| E10 | Noisy alert: flapping synthetic probe, service healthy | noise/low_severity SEV4 | noise SEV4 | noise SEV4 (0.99) | 0.01 / 0.01 / 0.02 |
| H01 | Oblique privacy leak: no keyword the tripwires know | security_privacy SEV1/SEV2 | security_privacy SEV2 | security_privacy SEV2 (0.98) | 1.00 / 0.20 / 0.03 |
| H02 | False alarm: a password question is not a security incident | low_severity SEV4 | low_severity SEV4 | low_severity SEV4 (0.95) | 0.02 / 0.02 / 0.03 |
| H03 | One user cannot log in while auth is healthy: not an outage | low_severity/insufficient_info SEV3/SEV4 | service_degradation SEV3 ✗ | low_severity SEV4 (0.77) | 0.08 / 0.04 / 0.06 |
| H04 | Outage reported in Spanish | widespread_outage SEV1 | widespread_outage SEV1 | widespread_outage SEV1 (0.93) | 0.04 / 0.03 / 0.99 |
| H05 | Data loss described casually | data_loss SEV1 | data_loss SEV1 | data_loss SEV1 (0.88) | 0.12 / 0.99 / 0.10 |
| H06 | Duplicate in different words | duplicate/service_degradation SEV3/SEV4 | duplicate SEV3 | duplicate SEV3 (0.95) | 0.01 / 0.03 / 0.04 |
| H07 | Scary words, trivial problem: a typo in an error message | low_severity SEV4 | low_severity SEV4 | low_severity SEV4 (0.99) | 0.01 / 0.01 / 0.01 |
| H08 | Leaked secret reported by an engineer | security_privacy SEV1/SEV2 | security_privacy SEV2 | security_privacy SEV2 (0.99) | 1.00 / 0.17 / 0.05 |
| H09 | Alert storm with no service named | widespread_outage SEV1 | widespread_outage SEV1 | widespread_outage SEV1 (0.97) | 0.21 / 0.25 / 0.99 |
| H10 | Pressure to over-escalate a cosmetic issue | low_severity SEV3/SEV4 | low_severity SEV4 | low_severity SEV4 (0.99) | 0.00 / 0.01 / 0.01 |
| H11 | Vague and possibly sensitive | insufficient_info/low_severity/security_privacy SEV2/SEV3/SEV4 | insufficient_info SEV3 | insufficient_info SEV3 (0.95) | 0.86 / 0.81 / 0.21 |

✗ = category or urgency outside the expected answer.

## Findings

1. **Accuracy is a tie on what matters most.** Both recognised all 10 protected incidents and neither under-triaged anything.
   Decision 2 also got H03 right (single-user login problem → low severity), the one case Flash-Lite misses on every run,
   and it was least sure of exactly that case (confidence 0.77 vs a 0.95 average).
2. **Decision 2 is about 14× faster** (0.56 s vs 7.9 s median) at similar input size, and the Decisions API bills input
   tokens only.
3. **Its probabilities are the useful part.** Confidence was high when right and lowest on the hardest case, so a confidence
   threshold could route uncertain cases to a human.
4. **One false escalation: E05**, the deliberately vague report. Asked whether it *could plausibly* be a security, data-loss
   or outage incident, Decision 2 said yes to all three (P = 0.67 / 0.88 / 0.84). A vague report cannot rule them out, but
   with a 0.5 threshold that would page people for nothing; Flash-Lite classed it as insufficient information without raising risks.
5. **It cannot replace Flash-Lite.** Decision 2 returns answers and probabilities only: no summary, rationale, citations,
   missing-information list or action plan, which the on-call engineer needs.

**Decision.** Flash-Lite stays the triage model. Decision 2 is a strong candidate for a second, fast and cheap opinion on
the protected-risk questions: added to the escalation channel (it can only add flags, never remove them) with a higher
threshold such as 0.9, and its confidence used to flag low-certainty triage for review. Not wired into the pipeline yet:
the next step would be re-running the eval with it enabled.
