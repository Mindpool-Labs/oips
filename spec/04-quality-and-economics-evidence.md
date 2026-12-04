# OIPS Spec 04: Quality and Economics Evidence

> **Status:** Normative. OIPS v1.0.0-draft.
> **Schemas:** [`schemas/v1/evidence-bundle.schema.json`](../schemas/v1/evidence-bundle.schema.json)
> **Conformance:** `placement-engine` profile ([Spec 05](05-conformance-profiles.md)).

## 1. Conventions and Scope

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119),
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all
capitals, as shown here.

This document defines three evidence artifacts:

| Artifact | Purpose |
| --- | --- |
| `QualityEvidenceV1` | Offline quality canary results for one candidate supply and one bounded dataset. |
| `EconomicsBundleV1` | Modeled or billing-reconciled cost evidence for one window. |
| `EvidenceBundleV1` | A content-free, offline-verifiable export of one recorded run. It has a JSON Schema. |

OIPS v1 fixes the schema of `EvidenceBundleV1` only. It fixes the semantics, not the
serialization, of `QualityEvidenceV1` and `EconomicsBundleV1`.

## 2. Content-Free Rule

1. No evidence artifact may carry prompts, responses, message arrays, rubric text, judge prose,
   raw API keys, authorization values, raw task identifiers, file paths, or arbitrary caller
   metadata.
2. An artifact MAY carry digests, enumerated values, counters, timestamps, supply ids, workload
   labels that match the identifier pattern of [Spec 01 §3](01-placement-and-supply.md#3-content-free-workload-identity),
   and modeled or reconciled amounts.
3. A verifier MUST reject an artifact that carries a content-bearing key (for example `prompt`,
   `messages`, `content`, `completion`, `api_key`, `authorization`, `task_id`) or a bearer
   credential value.

## 3. Tamper-Evident Offline Verification

1. Each artifact MUST bind its inputs by SHA-256 digests: at least the policy digest, the
   registry digest, the records digest, and every optional input that shaped it (attribution,
   owned cost, passive profile, passive input). An absent optional input has a `null` digest.
2. Digests are integrity and reproducibility checks. They are not signatures and do not prove
   who produced the artifact. An operator MAY add a detached signature outside this standard.
3. A verifier MUST be able to check an artifact offline, with no network access and no access to
   the producing service.
4. A verifier MUST check the cross-field rules of §6 in addition to the schema.
5. Incomplete, corrupt, truncated, mismatched, or unreconciled input MUST NOT strengthen a
   conclusion. The artifact MUST disclose it (`disclosure.complete: false`, integrity warnings,
   coverage gaps) instead of hiding it.

## 4. `QualityEvidenceV1`

### 4.1 Gates

A candidate supply is eligible for promotion on a task class only when every gate passes:

| Gate | Rule |
| --- | --- |
| Samples | `quality_sample_count ≥ min_samples`. |
| Pass rate | `quality_pass_count / quality_sample_count ≥ min_pass_rate`. |
| Wilson lower bound | `wilson_lower_95(passes, samples) ≥ min_wilson_lower_95`. |
| Error rate | Candidate capacity error rate ≤ `max_candidate_error_rate`. |
| Latency | Nearest-rank p95 latency of successful attempts ≤ `max_p95_latency_ms`. |
| Run integrity | The run is complete, not cancelled, gap-free, reconciled, and its writer stayed healthy. |
| Evaluators | No required evaluator or required judge reported an error. |

### 4.2 Wilson Lower Bound

With `n` samples, `k` passes, `p = k / n`, and `z = 1.959963984540054`:

```text
wilson_lower_95(k, n) = (p + z²/(2n) − z · sqrt((p(1−p) + z²/(4n)) / n)) / (1 + z²/n)
```

For `n = 0` the bound is undefined, and the gate fails. Golden values:
`wilson_lower_95(10, 10) = 0.7224672001371109`, `wilson_lower_95(5, 10) = 0.236593090512564`.

### 4.3 Local Pre-Judge Provenance

An offline canary MAY use a local System 1 engine as a pre-judge before a System 2 judge.

1. Each judged outcome MUST record its judge tier: `local-pre-judge` or `system2`.
2. A pre-judge `selected` decision that clears both the fitted and the configured controls MAY
   decide the outcome locally. An `uncertain` decision MUST escalate to the System 2 judge, or
   the sample is inconclusive when no System 2 judge exists.
3. A pre-judge transport or schema error MUST NOT fall back silently. It counts as a judge error.
4. The canary manifest MUST bind the pre-judge configuration digest, the engine
   `model_identity_sha256`, the fit digest, and the engine `quality_accepted` value.
5. An outcome decided by `local-pre-judge` counts toward promotion eligibility only if the bound
   pre-judge identity has `quality_accepted == true`
   ([Spec 03 §6.4](03-system1-decision-and-signals.md#64-reporting-quality_accepted)).
   Otherwise the evidence is blocked.
6. If the judge is required and a pre-judge is configured, a System 2 judge configuration MUST
   also be bound. Otherwise the evidence is blocked.
7. The pre-judge MUST stay off the serving request path and MUST bind to loopback unless the
   operator acknowledges a remote HTTPS endpoint.

### 4.4 Non-Authority

Quality evidence is advice for a bounded dataset and evaluator configuration. It MUST NOT change
registry ratings or policy by itself, and it MUST NOT grant promotion authority by itself.

## 5. `EconomicsBundleV1`

1. A bundle is in one of two modes:
   - `modeled-only`: costs are modeled from the registry and owned-cost catalog. No billing run
     is bound. Annualized opportunity is `null`, and no row is billing-reconciled or eligible.
   - `billing-reconciled`: exactly one named billing run is bound, and every configured
     financial gate applies.
2. In `billing-reconciled` mode, the billing rows for each exact supply MUST tile the half-open
   economics window exactly: no gaps, overlaps, partial boundaries, or proration.
3. Each eligible traffic record matches zero or one billing row by exact supply and
   `start <= timestamp < end`. A record with no row and a row with no record are exceptions.
4. Count variance uses the provider count as denominator. Charge variance uses the imported
   charge. `0/0` variance is zero. A nonzero value over zero fails.
5. Candidate and actual costs MUST be recomputed from the bound registry and owned-cost catalog
   over the same observed token counts. A pre-response shadow estimate MUST NOT be used.
6. Eligibility requires complete traffic, billing, price, and usage evidence, current eligible
   quality evidence (§4), policy feasibility, a known positive modeled saving, and every
   configured reconciliation threshold. Each unmet condition MUST appear as a blocker code.
7. Records produced by the advisory placement API are shadow records. They MUST NOT count as
   dispatched traffic in economics.

## 6. `EvidenceBundleV1`

`EvidenceBundleV1` follows `schemas/v1/evidence-bundle.schema.json`. It holds `generated_from`,
`disclosure`, exactly one entry in `runs`, `decisions`, `coverage`, and `aggregates`.

A verifier MUST also check these cross-field rules:

1. The bundle is content-free (§2).
2. `generated_from.run_id` equals `runs[0].run_id`.
3. `disclosure.confidence_legend` names each of `observed`, `declared`, `canary-verified`, and
   `unverified` exactly once.
4. `coverage.decisions` lists the `decision_ref` values of `decisions` in the same order.
5. `decisions[*].sequence` strictly increases.
6. In each protocol coverage block, `supported_records + unsupported_records` equals
   `total_inference_records`.
7. In the run, `recorded + dropped` does not exceed `accepted`.

Every number cell in `aggregates` carries a `confidence` label. A consumer MUST NOT present a
`declared` or `unverified` value as `observed`.
