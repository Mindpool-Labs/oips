# OIPS Spec 03: System 1 Decisions and Signals

> **Status:** Normative. OIPS v1.0.0-draft.
> **Schemas:** [`decision-pack.schema.json`](../schemas/v1/decision-pack.schema.json),
> [`confidence-fit.schema.json`](../schemas/v1/confidence-fit.schema.json),
> [`signal-projection.schema.json`](../schemas/v1/signal-projection.schema.json)
> **Conformance:** `system1-engine` profile ([Spec 05](05-conformance-profiles.md)).

## 1. Conventions and Scope

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119),
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all
capitals, as shown here.

A System 1 Decision Engine runs inside the caller's content boundary. It reads local state and
caller-defined typed questions, and returns calibrated probability distributions with explicit
abstention. Its only output that crosses into the content-free plane is a `SignalProjectionV1`.

In this document a "hex digest" is exactly 64 lowercase hexadecimal characters with no prefix.

## 2. Typed Questions

| Type | Labels | Extra rule |
| --- | --- | --- |
| `choice` | The `id` of each option, in order. | 2 to 256 options. |
| `score` | The `id` of each level, in order. | 2 to 256 levels. `value` is finite, in `[-1000000, 1000000]`, and strictly increasing. |
| `yes_no` | `no`, `yes`. | None. |

1. `instructions`, option and level `description`, and label `id` MUST contain a non-whitespace
   character. Label ids in one question MUST be unique.
2. A request has 1 to 32 questions. Its `state` is non-empty text, a non-empty object, or a
   non-empty array. The serialized request MUST NOT exceed 131072 bytes.

## 3. Decision Rule

Given a distribution over the labels of a question and its effective controls:

1. The distribution MUST name exactly the question labels. Each probability is finite and in
   `[0, 1]`. The sum is within `1e-6` of 1.
2. `top_probability` is the largest probability. `margin` is `top_probability` minus the second
   largest probability.
3. The status is `uncertain` with the first matching reason, else `selected`:

   | Order | Condition | Reason |
   | --- | --- | --- |
   | 1 | The scorer abstained. | `caller_abstained` |
   | 2 | `margin == 0` (an exact tie). | `tied_top_labels` |
   | 3 | `top_probability < minimum_top_probability`. | `below_probability` |
   | 4 | `margin < minimum_margin`. | `below_margin` |

4. Equality passes a threshold. An exact tie is `uncertain` even with zero thresholds.
5. A `selected` result carries `label`, the top label. An `uncertain` result carries `reason`.
6. Every result carries `probabilities`, `top_probability`, and `margin`. A `score` result also
   carries `expected_score`, the probability-weighted mean of the level values, even when the
   status is `uncertain`.
7. An engine MUST NOT turn an `uncertain` result into a confident label.

## 4. `ConfidenceControls` and Dominance

`ConfidenceControls` is `{minimum_top_probability, minimum_margin}`. Each value is finite and in
`[0, 1]`.

1. Effective controls are the per-field maximum of the layers that are present:

   ```text
   effective.minimum_top_probability = max(default, caller, fitted)
   effective.minimum_margin          = max(default, caller, fitted)
   ```

   `default` comes from the pack, `caller` from the request, and `fitted` from the bound
   `ConfidenceFitV1` for the question mode.
2. A caller can only tighten the controls. A caller value below a default or fitted value has no
   effect. An out-of-range caller value MUST be rejected.
3. An engine SHOULD return the effective controls with each response.

## 5. `DecisionPackV1`

A Decision Pack is a versioned, hash-pinnable bundle of typed questions.

1. `schema_version` is `1`. `pack_id` matches `^[a-z0-9][a-z0-9._-]{0,63}$`. `description` is
   non-blank and at most 1024 characters.
2. `default_controls` MUST name exactly the question ids of `questions`.
3. `model_identity_sha256` and `calibration_fit_sha256` are OPTIONAL hex digests. An engine MUST
   refuse to run a pack whose digests do not match the loaded model or fit.
4. A pack MUST carry `calibration_fit_sha256` unless it sets `"allow_uncalibrated": true`.
   An uncalibrated pack MUST report `"calibrated": false` in every response.
5. An OPTIONAL `signal_map` (§7) projects one question to routing signals.
6. The serialized pack MUST NOT exceed 131072 bytes. Unknown fields MUST be rejected.
7. A pack digest SHOULD be a domain-separated SHA-256 of the canonical pack serialization.

## 6. Calibration, Fit, and Acceptance

### 6.1 Single-Token Canonical Marker Scoring (`marker-choice-v1`)

1. The engine maps each caller label, in question order, to a fixed neutral marker: `A` to `Z`,
   then `AA` to `ZZ`, using only markers that are single tokens in the pinned tokenizer.
2. The prompt shows the markers in place of the caller label ids.
3. The engine reads the log-probability of each marker token from the logits of the last prompt
   token, normalizes over the markers, and maps the result back to the caller label ids.
4. A calibration fit binds `score_format`. A fit made under one scoring method MUST NOT validate
   under another.

### 6.2 `ConfidenceFitV1`

1. `format` is `confidence-fit-v1`. The fit binds a `calibrationModel` identity: model,
   revision, hex digests of weights, tokenizer, template, and system prompt, and the input and
   score formats.
2. `calibration` holds one temperature per mode (`choice`, `score`, `yes_no`), each in
   `[0.05, 20]`, fitted on the calibration split only.
3. `selection` holds fitted controls per mode, chosen on the calibration split to meet
   `requirements.minimum_selective_accuracy` and `requirements.minimum_coverage` in every
   hard-target source group, or a failure reason. `feasible` is `true` only when every mode has
   controls.
4. A fit MUST state `"quality_accepted": false`. A fit is a fitting-set result, not quality
   acceptance.
5. An engine bound to a fit MUST apply the fitted temperature before the decision rule, and the
   fitted controls through §4.

### 6.3 `ReleaseAcceptanceV1`

1. `format` is `release-acceptance-v1`. Six hex digests bind the exact release manifest bytes,
   the weight identity, the exact fit file bytes, the final-test cases, the held-out report, and
   the frozen gate definition.
2. `track_a_summary` records the frozen final-test gates. Every bound MUST hold:

   | Field | Bound |
   | --- | --- |
   | `point_estimate_pilot_passed` | `true` |
   | `test_cases` | ≥ 100 |
   | `min_group_selective_accuracy` | `[0.95, 1]` |
   | `min_group_coverage` | `[0.80, 1]` |
   | `min_option_order_agreement` | `[0.98, 1]` |
   | `max_option_order_mean_tv` | `[0, 0.02]` |
   | `critical_error_false_confident` | `0` |

3. The artifact carries no signature. It proves which release, weights, and fit it names, not
   who wrote it. An operator MUST obtain it from a trusted source.

### 6.4 Reporting `quality_accepted`

1. An engine MUST report `quality_accepted: true` only while a `ReleaseAcceptanceV1` verifies
   against the loaded release manifest digest, the loaded weight identity, the weight identity
   of the loaded fit, and the SHA-256 of the exact loaded fit bytes.
2. With `quality_accepted: true`, the health report MUST carry `acceptance_sha256` (the hex
   digest of the acceptance bytes), `calibrated: true`, and `calibration_fit_sha256`.
3. With `quality_accepted: false`, the health report MUST NOT carry `acceptance_sha256`.
4. `calibrated` is `true` exactly when a fit is bound, and then `calibration_fit_sha256` is its
   hex digest. Otherwise `calibration_fit_sha256` is `null` or absent.
5. Any verification failure MUST leave `quality_accepted: false`. There is no partial
   acceptance.

## 7. Fail-Closed Signal Projection

### 7.1 Signal Map

A `signal_map` has `schema_version: 1`, a `question_id`, `on_selected` (label → signals), and
`on_uncertain` (signals).

1. `question_id` MUST name a question of the pack, and every key of `on_selected` MUST be a
   label of that question.
2. Each signal list holds at most 8 distinct canonical signals
   ([Spec 02 §2](02-stage-routing-and-cache-guard.md#2-canonical-signal-vocabulary)).
3. `on_uncertain` MUST NOT contain `write` or `test-passed`.

### 7.2 Projection

1. A `selected` decision projects the `on_selected` list of its label. A label without an entry
   projects `on_uncertain`.
2. An `uncertain` decision always projects `on_uncertain`.
3. The projection removes duplicates and keeps first-seen order.

### 7.3 `SignalProjectionV1`

`SignalProjectionV1` is `{status, signals, question_id?}`.

1. If `status` is `uncertain`, `signals` MUST NOT contain `write` or `test-passed`. The schema
   enforces this with `if`/`then`/`not`/`contains`.
2. An engine MUST check this invariant on its own output and fail the request rather than emit
   a violating projection.
3. Only the signal list crosses the content boundary. Probabilities, labels, rubric text,
   instructions, and state MUST NOT cross it.

## 8. Economic Calibration

With `R = C_switch_error / C_efficient_saving`, a correct `efficient` switch saves
`C_efficient_saving` and a wrong one costs `C_switch_error`. Acting on a confident decision has
positive expected value exactly when the selective accuracy `p` satisfies:

```text
p > p* = R / (1 + R)
```

| R | p* |
| --- | --- |
| 1 | 0.5 |
| 3 | 0.75 |
| 9 | 0.9 |
| 19 | 0.95 |

1. Both costs MUST be finite and strictly positive, in the same unit. A result that rounds to
   0 or 1 MUST be rejected.
2. An operator MAY use `p*` as `requirements.minimum_selective_accuracy` when fitting
   confidence controls (§6.2).

## 9. HTTP Binding

| Method and path | Purpose |
| --- | --- |
| `GET /health` | Readiness and quality status (§6.4). |
| `POST /v1/decide` | `{state, questions, controls?}` → `{calibrated, controls, decisions, ...}`. |
| `POST /v1/pack/{pack_id}` | `{state, controls?}` → `{pack_id, calibrated, controls, decisions, signals?, signal_question_id?}`. |

1. Responses carry typed decisions only. They MUST NOT echo the request state.
2. The HTTP transport MUST bind to loopback and MUST require a bearer token on every route,
   `GET /health` included. It MUST reject browser-originated requests (an `Origin` or
   `Sec-Fetch-Site` header) and a wrong `Host`.
3. A Unix domain socket transport SHOULD live in a user-owned mode-`0700` directory, with a
   mode-`0600` socket and a peer user check.
4. Request bodies are bounded. The work queue is bounded, and a full queue gets `503`.
5. An implementation MAY name the projection fields differently. It MUST document the names.

## 10. Observe-Only Non-Authority Boundary

1. A System 1 engine MUST NOT dispatch upstream inference, hold billing credentials, seal
   promotions, or change enforcement or kill state of any control plane.
2. A control plane MAY send a System 1 engine content-free observation requests and record
   agreement, abstention, latency, and `quality_accepted`. These records are telemetry only.
3. A System 1 output MUST NOT change a control plane's target, plan, authority, fallback, kill
   state, or dispatch, except through the enumerated signals of §7 that the control plane
   evaluates under its own deterministic rules.
