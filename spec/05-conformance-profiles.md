# OIPS Spec 05: Conformance Profiles

> **Status:** Normative. OIPS v1.0.0-draft.
> **Runner:** [`conformance/oips_conformance.py`](../conformance/oips_conformance.py)
> **Vectors:** [`conformance/vectors/oips-v1-vectors.json`](../conformance/vectors/oips-v1-vectors.json)

## 1. Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119),
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all
capitals, as shown here.

## 2. Self-Certification

OIPS conformance is self-certified. An implementer runs the conformance runner, publishes the
resulting `oips-conformance-report-v1` report, and names the profile and the OIPS version.

1. A conformance claim MUST name one profile from §3 and the OIPS version (`1.0.0-draft`).
2. A claim MUST be backed by a report with `"conformant": true` for that profile.
3. A claim for a live profile MUST come from a live run (`certify-placement` or
   `certify-system1`) against the implementation, not from an offline run alone.
4. A report MUST NOT be edited after the runner writes it. Its `inputs` digests bind the exact
   schemas and vectors that the run used.
5. Conformance covers the behaviors that the listed test cases check. It does not certify
   quality, security, or fitness for a purpose.

## 3. Profiles

| Profile | Name | Implements |
| --- | --- | --- |
| `placement-engine` | Conformant Placement Engine | [Spec 01](01-placement-and-supply.md), [Spec 02](02-stage-routing-and-cache-guard.md), [Spec 04](04-quality-and-economics-evidence.md) §6 |
| `system1-engine` | Conformant System 1 Decision Engine | [Spec 03](03-system1-decision-and-signals.md) |
| `gateway-integrator` | Conformant Gateway / Harness Integrator | [Spec 01](01-placement-and-supply.md) §3, §7, §10; [Spec 03](03-system1-decision-and-signals.md) §7 |

### 3.1 Required Test Cases

| Test case | Summary | `placement-engine` | `system1-engine` | `gateway-integrator` |
| --- | --- | :---: | :---: | :---: |
| `OIPS-TC-001` | Valid content-free placement request and advisory-only response. | ✓ | | ✓ |
| `OIPS-TC-002` | Raw API key in a request is rejected. | ✓ | | ✓ |
| `OIPS-TC-003` | A response that claims non-advisory authority is rejected. | ✓ | | ✓ |
| `OIPS-TC-004` | Valid cache guard and guarded outcomes (switch budget, dwell floor, context cap). | ✓ | | |
| `OIPS-TC-005` | Out-of-bounds guard, unknown signal, incoherent outcome are rejected. | ✓ | | |
| `OIPS-TC-006` | Valid fail-closed signal projections. | | ✓ | ✓ |
| `OIPS-TC-007` | `uncertain` that emits `write` is rejected. | | ✓ | ✓ |
| `OIPS-TC-008` | `uncertain` that emits `test-passed` is rejected. | | ✓ | ✓ |
| `OIPS-TC-009` | Valid Decision Pack with choice, score, and yes_no questions. | | ✓ | |
| `OIPS-TC-010` | Decision Pack with bad thresholds or missing fields is rejected. | | ✓ | |
| `OIPS-TC-011` | Valid confidence fit, release acceptance, and accepted quality status. | | ✓ | |
| `OIPS-TC-012` | Release acceptance with a malformed digest is rejected. | | ✓ | |
| `OIPS-TC-013` | Valid content-free evidence bundle. | ✓ | | |
| `OIPS-TC-014` | Untrusted advisory headers are scrubbed; only the `sha256:` key digest crosses. | | | ✓ |
| `OIPS-TC-015` | `p* = R / (1 + R)` and `max(default, caller, fitted)` control dominance. | | ✓ | |

Each vector also names one primary `profile`. The table above is authoritative.

### 3.2 Reference Invariant Checks

Each run also checks the runner's reference arithmetic against pinned golden values:

| Check | Profiles |
| --- | --- |
| `economic-calibration` | `system1-engine` |
| `controls-dominance` | `system1-engine` |
| `header-hygiene` | `gateway-integrator` |
| `wilson-lower-bound` | `placement-engine` |

### 3.3 Live Checks

`certify-placement` runs these checks against `POST /v1/placement/decision`:

| Check | Test case | Pass condition |
| --- | --- | --- |
| `LIVE-P-GOLDEN-nn` | `OIPS-TC-001` | With `--golden`: each response equals the golden response. |
| `LIVE-P01-valid-advisory-response` | `OIPS-TC-001` | `200`, the response validates, `authority` is `advisory-only`, content-free. |
| `LIVE-P02-deterministic-decision-id` | `OIPS-TC-001` | A repeated stage-free request returns an identical body. |
| `LIVE-P03-reject-raw-api-key-field` | `OIPS-TC-002` | `400` or `422`; the key is not echoed. |
| `LIVE-P04-reject-non-digest-key` | `OIPS-TC-002` | `400` or `422`; the key is not echoed. |
| `LIVE-P05-reject-malformed-json` | `OIPS-TC-002` | `400` or `422`. |
| `LIVE-P06-reject-unknown-field` | `OIPS-TC-002` | `400` or `422`. |
| `LIVE-P07-reject-unknown-signal` | `OIPS-TC-005` | `400` or `422`. |
| `LIVE-P08-reject-wrong-schema-version` | `OIPS-TC-002` | `400` or `422`. |

`certify-system1` runs these checks:

| Check | Test case | Pass condition | Required |
| --- | --- | --- | --- |
| `LIVE-S01-health-quality-status` | `OIPS-TC-011` | `GET /health` is `200` and validates against `engineQualityStatus`. | Yes |
| `LIVE-S02-health-requires-token` | — | Over HTTP with a token: an unauthenticated request gets `401` or `403`. | When a token is configured |
| `LIVE-S03-decide-controls-dominance` | `OIPS-TC-015` | `POST /v1/decide` returns effective controls ≥ caller controls and decisions that obey the decision rule. | Unless `--skip-decide` |
| `LIVE-S04-pack-fail-closed-projection` | `OIPS-TC-007` | `POST /v1/pack/{id}`: the projection validates as `SignalProjectionV1`. | When `--pack` is given |

An engine that declares signal-map support MUST run `certify-system1` with `--pack` for a
`system1-engine` claim. A skipped check has status `SKIP` and does not count as a pass.

The `gateway-integrator` profile has no live subcommand in v1. An integrator self-certifies with
the offline vectors and MUST apply the reference behavior of `integrate_gateway_request` in the
runner to its own gateway in its own tests.

## 4. Runner Requirements

1. The runner uses the Python 3 standard library only and works offline.
2. The runner validates the JSON Schema Draft 2020-12 keywords that the v1 schemas use and
   rejects any other keyword in a schema, so it never ignores an assertion.
3. Live HTTP targets MUST be loopback IP literals unless `--allow-non-loopback` is given, and a
   non-loopback target MUST use `https`. A host name such as `localhost` is not a loopback
   literal.
4. The runner MUST NOT follow redirects or use proxies. It MUST bound each response to 1 MiB and
   each request with a socket timeout.
5. The runner MUST NOT write a credential into a report or into its output.

## 5. Vector File Format (`oips-conformance-vectors-v1`)

```json
{
  "format": "oips-conformance-vectors-v1",
  "oips_version": "1.0.0-draft",
  "vectors": [
    {
      "id": "OIPS-TC-002",
      "profile": "placement-engine",
      "schema": "placement-decision.schema.json#/$defs/placementRequest",
      "expect_valid": false,
      "description": "...",
      "check": "schema",
      "invariants": [],
      "live_check": "certify-placement LIVE-P03",
      "payload": [
        { "case": "raw-api-key-field", "document": { }, "reason": "additional property 'api_key' is not allowed" }
      ],
      "schema_documents": []
    }
  ]
}
```

1. `schema` is a reference relative to `https://oips.dev/schemas/v1/`, with an optional JSON
   Pointer fragment. A case MAY override it with its own `schema`.
2. `check` is `schema` (default), `cache-guard`, `signal-projection`, `header-hygiene`, or
   `economic-calibration`.
3. A positive vector (`expect_valid: true`) passes when every case has no error.
4. A negative vector passes when every case has at least one error and one error contains the
   case `reason`.
5. `schema_documents` are companion documents of a positive vector. Each MUST validate.

## 6. Report Format (`oips-conformance-report-v1`)

The runner writes JSON with sorted keys and a two-space indent. Equal inputs give byte-equal
reports: the report holds no timestamps and no host data.

| Field | Meaning |
| --- | --- |
| `format` | `oips-conformance-report-v1`. |
| `oips_version` | `1.0.0-draft`. |
| `runner` | `{name, version}`. |
| `mode` | `offline` or `live`. |
| `profile` | `all`, `placement-engine`, `system1-engine`, or `gateway-integrator`. |
| `conformant` | `true` exactly when no required item failed and at least one item ran. |
| `inputs` | `{schemas: {file: digest}, vectors: digest}`. |
| `schemas` | `[{id, status, detail}]`, one per schema. |
| `vectors` | `[{id, profile, expect_valid, status, cases: [{case, status, detail}]}]`. |
| `invariant_checks` | `[{name, status, detail}]`. |
| `live_checks` | `[{id, tc, status, required, detail}]`. Empty offline. |
| `summary` | `{vectors_total, vectors_passed, live_total, live_passed, live_skipped, failed}`. |
| `target` | Live only. The target URL or transport. It never holds a credential. |
| `observed` | `certify-system1` only. The observed quality fields of the health report. |

`status` is `PASS`, `FAIL`, or `SKIP`. Exit status: `0` conformant, `1` not conformant, `2`
usage or configuration error.
