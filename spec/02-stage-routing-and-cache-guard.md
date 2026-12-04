# OIPS Spec 02: Stage Routing and Cache Guard

> **Status:** Normative. OIPS v1.0.0-draft.
> **Schemas:** [`schemas/v1/stage-routing.schema.json`](../schemas/v1/stage-routing.schema.json)
> **Conformance:** `placement-engine` profile ([Spec 05](05-conformance-profiles.md)).

## 1. Conventions and Scope

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119),
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all
capitals, as shown here.

Stage routing selects one of two targets for each step of a multi-step task:

- `capable`: the stronger, more expensive supply. It is the safe default.
- `efficient`: the cheaper supply. A task reaches it only through recent progress.

Stage routing is deterministic and content-free. It reads only enumerated signals, step numbers,
operator bounds, and an optional context token count.

## 2. Canonical Signal Vocabulary

1. A routing signal MUST be one of exactly these 8 values:
   `exploration`, `write`, `test-passed`, `test-failed`, `tool-error`, `no-progress`,
   `critical-error`, `context-pressure`.
2. The progress signals are `write` and `test-passed`. Only they can move a task to `efficient`.
3. An engine MUST reject an unknown signal. It MUST NOT map an unknown value to a known one.
4. A step carries at most 32 signals.

| Signal | Step class |
| --- | --- |
| `no-progress` | no-progress |
| `test-failed`, `tool-error` | error |
| `exploration` | exploration |
| `write`, `test-passed` | progress |
| `critical-error`, `context-pressure` | current-step override only |

A step counts once per class, however many signals of that class it carries.

## 3. `StageRoutingV1` Profile

| Field | Rule |
| --- | --- |
| `recent_window` | Integer `1..=128`. The number of most recent steps, the current step included, that the counts read. |
| `error_threshold` | Integer `1..=recent_window`. |
| `exploration_threshold` | Integer `1..=recent_window`. |
| `progress_threshold` | Integer `1..=recent_window`. |
| `default_target` | MUST be `capable`. |
| `cache_guard` | OPTIONAL `CacheGuardV1` (§5). |

The profile digest MUST cover every field. A profile without `cache_guard` MUST keep the
digest and the selection that it has without the field.

## 4. Base Selection Precedence

For each step, an engine MUST apply these rules in order and stop at the first match:

| Order | Condition | Target | Reason |
| --- | --- | --- | --- |
| 1 | The current step has `critical-error`. | `capable` | `current-critical-error` |
| 2 | The current step has `context-pressure`. | `capable` | `current-context-pressure` |
| 3 | Any step in the window is in class no-progress. | `capable` | `recent-no-progress` |
| 4 | Steps in class error ≥ `error_threshold`. | `capable` | `recent-errors` |
| 5 | Steps in class exploration ≥ `exploration_threshold`. | `capable` | `recent-exploration` |
| 6 | Steps in class progress ≥ `progress_threshold`. | `efficient` | `recent-progress` |
| 7 | Otherwise. | `capable` | `default-capable` |

`RoutingOutcome` coherence: `target` is `efficient` exactly when `reason` is
`recent-progress`. Every other reason carries `capable`. The schema enforces this rule.

Any missing, malformed, or overflowing input MUST select `capable`.

## 5. `CacheGuardV1`

A switch from `capable` to `efficient` reloads the prompt cache on a new model. On a large
context, repeated switches can cost more than they save. The cache guard bounds switches.

| Field | Rule |
| --- | --- |
| `max_switches_per_task` | REQUIRED. Integer `1..=64`. The switch budget: the maximum number of `capable → efficient` transitions in one task. |
| `min_dwell_steps` | REQUIRED. Integer `1..=64`. The dwell floor: the minimum number of steps on `capable` after a return from `efficient` before a new switch. |
| `max_switch_context_tokens` | OPTIONAL. Integer `1..=10000000`. The context-token switch cap. |
| `min_break_even_steps` | OPTIONAL. Integer `1..=64`. Informational. It pairs with operator reprocessing ratios. |

### 5.1 Guarded Selection

When the base rules (§4) select `efficient`:

1. **Warm stay.** If the prior step was `efficient`, the step is not a switch. It stays
   `efficient` with `recent-progress`. Exception: if the prior `efficient` decision never
   reached the candidate supply, its cache is cold. The context cap (rule 4) then applies.
2. **Switch budget.** If the task already made `max_switches_per_task` switches, select
   `capable` with `switch-budget-exhausted`.
3. **Dwell floor.** If the task returned from `efficient` fewer than `min_dwell_steps` steps
   ago, select `capable` with `switch-dwell-active`.
4. **Context-token cap.** If `max_switch_context_tokens` is set and the trusted context token
   count is greater than the cap, or is missing, select `capable` with
   `switch-context-too-large`.
5. Otherwise select `efficient` with `recent-progress`.

Rules 2, 3, and 4 apply in that order. The safety rules of §4 (orders 1 to 5) always come first.
A guard never changes a `capable` selection into `efficient`.

With a cache guard, a `default-capable` step that directly follows an `efficient` step stays
`efficient` with `recent-progress`.

### 5.2 Trusted Context Tokens

1. The context token count comes from a trusted immediate peer (`stage.context_tokens` or the
   `x-oips-context-tokens` header) or from the engine's own bounded estimate.
2. A count from an untrusted peer MUST be ignored. With a cap configured, an ignored or invalid
   count is a missing count and fails closed (§5.1 rule 4).

## 6. Bounded Non-Wedging Working-State Retention

Routing state has two roles with different rules:

| Role | Content | Retention |
| --- | --- | --- |
| Audit evidence | Every committed decision: `task_ref`, `step_id`, profile digest, target, reason, `state_digest`. | Append-only. MUST NOT be deleted or rewritten by retention. |
| Working state | Active tasks, keyed by `task_ref`, with at most `recent_window` steps each, plus switch counters and the highest `step_id`. | Bounded. MAY be evicted. |

1. An engine MUST bound working state by task count and by storage.
2. An engine SHOULD offer a retention policy (`$defs/retentionPolicy`):
   - `refuse-at-capacity`: at capacity, new tasks are refused and every routed step selects
     `capable`.
   - `compact-lru-ttl`: evict tasks idle longer than `idle_task_ttl_ms` (`1..=31536000000`),
     then least recently used tasks, until the active count is at most 75% of capacity.
     Compaction starts when storage use reaches `compact_at_segment_ratio_ppm` (`1..=1000000`)
     parts per million of capacity.
3. Compaction MUST be crash-safe. The engine writes a complete snapshot, makes it durable,
   commits the transition, and only then removes the superseded state. A crash at any phase
   MUST recover to either the old or the new committed state.
4. Retention MUST NOT wedge the engine. Reaching capacity under `compact-lru-ttl` MUST NOT make
   the engine permanently unready.
5. A task whose working state was evicted restarts with no prior progress. Its next step MUST
   NOT select `efficient` on the strength of evicted history.
6. If compaction fails, the prior committed state MUST stay intact, the engine reports
   not-ready, and every routed step selects `capable`.
7. Health output SHOULD expose aggregate counters only, for example evicted tasks, completed and
   failed compactions, active tasks, and capacity. It MUST NOT expose raw task identifiers.

## 7. Prohibitions

1. Stage routing MUST NOT use learned routing. A trained model MUST NOT select the target.
2. Controlled enforcement MUST NOT inspect prompt or response content. Only the inputs named in
   §1 reach the selection.
3. An observe-only or advisory service MAY receive content-free `{task_ref, protocol, step_id,
   signals}` and report agreement telemetry. It MUST NOT alter the target, the plan, the
   authority, the fallback, or the dispatch.

## 8. Evidence

An engine SHOULD count guard-blocked decisions separately, per reason, in its reports. Operators
can then audit how many decisions the guard kept on `capable`.
