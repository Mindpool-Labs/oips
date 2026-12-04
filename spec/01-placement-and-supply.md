# OIPS Spec 01: Placement and Supply

> **Status:** Normative. OIPS v1.0.0-draft.
> **Schemas:** [`schemas/v1/placement-decision.schema.json`](../schemas/v1/placement-decision.schema.json)
> **Conformance:** `placement-engine` and `gateway-integrator` profiles ([Spec 05](05-conformance-profiles.md)).

## 1. Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119),
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all
capitals, as shown here.

A "digest" is the string `sha256:` followed by 64 lowercase hexadecimal characters, unless a
field states a different form. JSON text is UTF-8 ([RFC 8259](https://www.rfc-editor.org/rfc/rfc8259)).

## 2. Terms

| Term | Meaning |
| --- | --- |
| Placement Engine | A service that returns a `PlacementDecisionV1` response for a placement request. |
| Caller | A gateway, router, scheduler, or harness that sends placement requests and executes its own dispatch. |
| Supply | One execution target, for example owned hardware, a hosted open-weights model, or a public API model. A `supply_id` names it. |
| Supply registry | `SupplyRegistryV1`: the operator file that lists every supply, its availability, its quality ratings, and its cost model. |
| Policy bundle | `PolicyBundleV1`: the operator file that maps workload identity to task class, quality floors, and allowed supplies. |
| Workload identity | The content-free description of the workload in a request (§3). |
| Task class | One of `mechanical`, `heavy-lifting`, `taste-sensitive`, `judgment`, `unclassified`. |
| Floor | The minimum quality rating in `[0, 1]` that a supply must have for the task class. |

## 3. Content-Free Workload Identity

1. A placement request MUST NOT contain prompt text, response text, message arrays, tool
   arguments, file contents, or any other inference content.
2. A placement request MUST NOT contain a raw API key, a raw bearer token, or an
   `Authorization` header value. The workload object has no field for one, and the schema
   rejects unknown fields.
3. A caller that knows the API key of a workload MAY send `api_key_digest`. Its value MUST be
   `sha256:` followed by the lowercase hexadecimal SHA-256 of the UTF-8 bytes of the key.
   Only the bare key is hashed, not the scheme prefix (for `Bearer abc`, hash `abc`).
4. A Placement Engine MUST reject a request whose `api_key_digest` does not match
   `^sha256:[0-9a-f]{64}$`. Uppercase hexadecimal digits and a trailing newline are invalid.
5. `route` MUST match `^/[A-Za-z0-9/._-]{0,127}$`. `app`, `team`, `environment`, and
   `cost_center` MUST match `^[A-Za-z0-9._-]{1,128}$` or be `null`. `tags` has at most 16
   items, and each item matches the same identifier pattern.
6. A Placement Engine MUST NOT log, record, or return a raw API key. It MAY record
   `api_key_digest`.

## 4. `PlacementDecisionV1` Request

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | integer | REQUIRED. Exactly `1`. |
| `workload` | object | REQUIRED. §3. Unknown fields are rejected. |
| `protocol` | string | REQUIRED. `chat-completions`, `responses`, or `embeddings`. |
| `declared_task_class` | string or null | OPTIONAL. An operator task class. When present, it overrides the policy mapping. |
| `est_input_tokens` | integer ≥ 0 | REQUIRED. Caller estimate. |
| `est_output_tokens` | integer ≥ 0 | REQUIRED. Caller estimate. |
| `stage` | object or null | OPTIONAL. `{route_id, task_id, step_id, signals, context_tokens?}`. [Spec 02](02-stage-routing-and-cache-guard.md) defines the stage semantics. |

`stage.route_id` and `stage.task_id` match `^[A-Za-z0-9._-]{1,128}$`. `stage.step_id` is an
integer ≥ 1. `stage.signals` holds at most 32 canonical routing signals
([Spec 02 §2](02-stage-routing-and-cache-guard.md#2-canonical-signal-vocabulary)).
`stage.context_tokens` is an integer ≥ 0 or `null`.

## 5. `PlacementDecisionV1` Response

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | integer | Exactly `1`. |
| `decision_id` | digest | Deterministic (§5.1). |
| `policy_digest` | digest | Digest of the loaded policy bundle. |
| `registry_digest` | digest | Digest of the loaded supply registry. |
| `task_class` | string | The resolved task class. |
| `floor` | number | The floor for `task_class`, in `[0, 1]`. |
| `feasible_supply_ids` | array of string | Policy-allowed supplies for this workload, in policy order, unique. |
| `recommended_supply_id` | string or null | §5.2. |
| `recommended_est_cost_usd` | number ≥ 0 or null | Modeled cost of the recommendation. |
| `unplaceable_reason` | string or null | §5.2. |
| `stage_decision` | object or null | Present exactly when the request had a `stage` (§6). |
| `authority` | string | Exactly `advisory-only` (§7). |

### 5.1 Deterministic `decision_id`

1. `decision_id` MUST be `sha256:` followed by the SHA-256 of a canonical encoding that binds
   at least `policy_digest`, `registry_digest`, every request field, and, for a stage request,
   the resulting stage `state_digest`.
2. The same request against the same policy, registry, and routing state MUST produce the same
   `decision_id` and the same response body.
3. The encoding SHOULD begin with a domain-separation prefix that names the implementation and
   the version of the encoding. An implementation MUST document its encoding.
4. OIPS v1 does not fix the encoding bytes. Two engines therefore need not produce equal
   `decision_id` values for equal inputs. Golden vectors pin one engine's values.

### 5.2 Recommendation and Unplaceable Semantics

1. An engine computes the feasible set as the policy-allowed supplies for the workload.
2. The recommendation is the available supply in the feasible set with the lowest modeled cost
   whose quality rating for the task class is greater than or equal to the floor. Equal costs
   break on `supply_id` in byte order.
3. The modeled cost of a rented supply is
   `est_input_tokens / 1e6 × input_price_per_mtok + est_output_tokens / 1e6 × output_price_per_mtok`.
   An owned supply uses its operator cost model.
4. If `recommended_supply_id` is `null`, then `recommended_est_cost_usd` MUST be `null` and
   `unplaceable_reason` MUST be the first of these that applies:
   `no-policy-feasible-supply`, `no-available-supply`, `no-supply-clears-floor`, `no-modeled-cost`.
5. If `recommended_supply_id` is not `null`, then `unplaceable_reason` MUST be `null`.

## 6. Stage Decision

1. `stage_decision` has `target`, `selected_supply_id`, `policy_feasible`, `reason`,
   `state_digest`, and `task_ref`. [Spec 02](02-stage-routing-and-cache-guard.md) defines
   `target` and `reason`.
2. `target` is `efficient` exactly when `reason` is `recent-progress`.
3. `policy_feasible` is `false` when the policy does not allow `selected_supply_id` for this
   workload. A caller MUST NOT dispatch a stage supply whose `policy_feasible` is `false`.
4. `task_ref` MUST be `hmac-sha256:` followed by 64 lowercase hexadecimal characters: a keyed
   HMAC-SHA256 of `task_id` under a secret salt that the engine holds. A response MUST NOT
   contain the raw `task_id`.
5. `state_digest` is the digest of the routing state that produced the decision.

## 7. Advisory-Only Authority Invariant

1. Every `PlacementDecisionV1` response MUST carry `"authority": "advisory-only"`. A response
   with any other value, or without the field, is not conformant.
2. A caller MUST treat a placement response as advice. The caller keeps its own transport,
   fallback, and dispatch rules.
3. A placement response grants no dispatch authority to the caller, to the engine, or to any
   external service.
4. An implementation that also has an enforcement mode MUST NOT arm enforcement as a side
   effect of startup, restart, or configuration reload. Arming MUST be an explicit, separate
   operator action, and the implementation MUST record it in audit evidence.
5. An external advisory or observe-only service MUST NOT gain candidate dispatch authority
   through this API.

## 8. `SupplyRegistryV1` and `PolicyBundleV1`

OIPS v1 defines the semantics of these operator files. It does not fix their serialization.

1. A supply registry entry has a unique `supply_id`, an availability flag, a quality rating in
   `[0, 1]` per task class, and a cost model (rented prices per million tokens, or an owned cost
   reference). A missing rating counts as `0`.
2. A policy bundle maps workload identity to a task class, holds one floor per task class, and
   lists the allowed supplies per workload.
3. `policy_digest` and `registry_digest` MUST be digests of canonical encodings of the loaded
   files. The engine validates both files at startup.
4. A Placement Engine MUST NOT expose an API that changes the policy or the registry at run
   time. A change is a new operator file and a new digest.
5. The engine MUST NOT use learned routing to compute a placement. Placement is a deterministic
   function of the request, the policy, the registry, and the routing state.

## 9. HTTP Binding

1. Method and path: `POST /v1/placement/decision`. Content type `application/json`.
2. The engine SHOULD require exactly one `Authorization` header and compare it in constant time.
   It MUST reject a missing, repeated, or wrong header with `401`.
3. The request body MUST NOT exceed 64 KiB. A larger body gets `413`.
4. A request that fails the schema, including an unknown field or a raw key field, MUST get
   `400` (or `422`). The engine MUST NOT echo a rejected credential.
5. A stage step that conflicts with recorded state gets `409`. An engine that cannot record or
   decide fails closed with `503`.
6. An error body SHOULD be `{"error": <code>}` with a code from `$defs/errorResponse`.
7. The listener SHOULD bind to a loopback address by default. A non-loopback listener needs
   TLS and caller authentication outside this API.

## 10. Advisory Header Binding

A gateway MAY carry advisory inputs as HTTP headers from a trusted immediate peer. The
reserved prefix is `x-oips-`.

| Header | Maps to |
| --- | --- |
| `x-oips-app`, `x-oips-team`, `x-oips-environment`, `x-oips-cost-center` | `workload.app`, `.team`, `.environment`, `.cost_center` |
| `x-oips-tags` | `workload.tags` (comma-separated) |
| `x-oips-task-id` | `stage.task_id` |
| `x-oips-step-id` | `stage.step_id` (unsigned decimal) |
| `x-oips-signals` | `stage.signals` (JSON array of canonical signals) |
| `x-oips-context-tokens` | `stage.context_tokens` (unsigned decimal) |

1. A gateway MUST remove every `x-oips-*` header that arrives from an untrusted peer before it
   reads any of them.
2. A gateway MUST reject a repeated, malformed, or unknown `x-oips-*` header from a trusted
   peer. A partial stage set (task, step, and signals not all present) is malformed.
3. A gateway MUST remove every `x-oips-*` header before it forwards a request upstream.
4. A gateway MUST convert a bearer credential to `api_key_digest` (§3). The raw credential MUST
   NOT enter the placement request.

An implementation MAY use a different reserved prefix. It MUST then apply rules 1 to 4 to that
prefix and document it.

## 11. Security Considerations

- The digest of a low-entropy key is guessable. Operators SHOULD use high-entropy keys.
- `task_ref` hides task identifiers only while the salt stays secret.
- A placement response is advice. A caller that dispatches an infeasible stage supply, or that
  treats the response as authority, breaks the trust model of this standard.
