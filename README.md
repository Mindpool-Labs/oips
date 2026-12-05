# Open Intelligence Placement Standard (OIPS)

**Version:** 1.0.0-draft

OIPS is an open, vendor-neutral standard for deciding where AI inference work runs, without
reading the content of that work. It defines wire contracts, invariants, and self-certification
tests for three kinds of component:

| Component | What it does | Profile |
| --- | --- | --- |
| Placement Engine | Returns an advisory placement for a content-free workload identity and an optional stage. | `placement-engine` |
| System 1 Decision Engine | Runs local, calibrated, typed decisions inside the caller's content boundary and projects them to enumerated signals. | `system1-engine` |
| Gateway / Harness Integrator | Calls a placement engine from an existing gateway, scrubs untrusted advisory headers, and sends only a key digest. | `gateway-integrator` |

```text
 caller content boundary            content-free plane                  execution supply
┌──────────────────────────┐      ┌──────────────────────────────┐      ┌──────────────────┐
│ System 1 Decision Engine │──8 enumerated signals──▶ Placement   │      │ owned · hosted · │
│ (typed, calibrated,      │      │ Engine (deterministic,       │      │ public models    │
│  abstains when unsure)   │      │ advisory-only response)      │      └────────▲─────────┘
└──────────────────────────┘      └──────────────▲───────────────┘               │
                                                 │ sha256: key digest,           │
                                  ┌──────────────┴───────────────┐               │
                                  │ Gateway / Harness Integrator │───dispatch────┘
                                  └──────────────────────────────┘
```

## Why OIPS? Real-World Use Cases

Most AI routers inspect raw prompts (failing security review in regulated environments) or switch
models mid-session without accounting for prompt-cache rebuilds (silently increasing spend). OIPS
solves three concrete problems — see [`docs/USE-CASES.md`](docs/USE-CASES.md) for full walkthroughs:

1. **Regulated Enterprise & Public-Sector Gateways**: Gateways (Envoy `ext_proc`, LiteLLM, Bowline)
   scrub untrusted client `x-oips-*` headers, hash API keys to `sha256:...`, and send **zero prompt
   or response content** to `POST /v1/placement/decision`.
2. **Coding-Agent Prompt-Cache Economics**: Break-even switch hysteresis (`Spec 02`) holds warm
   sessions when cache-rebuild penalties exceed per-turn savings, backed by auditable
   content-free `evidence-bundle` metrics.
3. **Sub-100ms Local Triage Without Silent Misroutes**: Calibrated local System 1 engines
   (`44–87 ms` p50 on Apple Silicon) fail closed (`uncertain` → escalation) with **0 false-confident
   critical errors** (`OIPS-TC-012`).

**Try the 60-second zero-dependency demo:**

```sh
python3 examples/quickstart-demo/run_demo.py
```

## Core Invariants

1. **Content-free.** Placement requests and evidence carry no prompts, responses, or raw
   credentials. An API key crosses only as a `sha256:` digest.
2. **Advisory-only.** Every placement response says `"authority": "advisory-only"`. Startup never
   arms enforcement authority automatically.
3. **Deterministic, no learned routing.** Placement and stage routing are deterministic functions
   of the request, operator policy, operator registry, and routing state.
4. **Fail-closed signals.** An `uncertain` System 1 decision never emits `write` or `test-passed`.
5. **Bounded switching.** A cache guard limits model switches per task with a switch budget, a
   dwell floor, and a context-token cap.
6. **Evidence before authority.** Quality acceptance and economic eligibility need digest-bound,
   offline-verifiable evidence.

## Specification

| Document | Topic |
| --- | --- |
| [Spec 01](spec/01-placement-and-supply.md) | `PlacementDecisionV1`, `SupplyRegistryV1`, `PolicyBundleV1`, workload identity, advisory-only authority. |
| [Spec 02](spec/02-stage-routing-and-cache-guard.md) | `StageRoutingV1`, `CacheGuardV1`, the 8-signal vocabulary, working-state retention. |
| [Spec 03](spec/03-system1-decision-and-signals.md) | `DecisionPackV1`, `ConfidenceFitV1`, `ReleaseAcceptanceV1`, `SignalProjectionV1`, `p* = R / (1 + R)`. |
| [Spec 04](spec/04-quality-and-economics-evidence.md) | `QualityEvidenceV1`, `EconomicsBundleV1`, `EvidenceBundleV1`, Wilson lower-bound gating. |
| [Spec 05](spec/05-conformance-profiles.md) | Profiles, `OIPS-TC-*` test cases, report format. |

JSON Schemas (Draft 2020-12) live in [`schemas/v1/`](schemas/v1/), with `$id` values under
`https://oips.dev/schemas/v1/`.

## Self-Certification

The conformance runner uses the Python 3 standard library only and works offline.

```sh
# Check the schemas, the 15 OIPS-TC vectors, and the reference invariants.
python3 conformance/oips_conformance.py verify-offline --report report.json

# Certify a live Placement Engine on loopback.
python3 conformance/oips_conformance.py certify-placement \
    --url http://127.0.0.1:8091/v1/placement/decision --authorization-env PLACEMENT_AUTH

# Certify a live System 1 Decision Engine on loopback HTTP or a Unix socket.
python3 conformance/oips_conformance.py certify-system1 \
    --health-url http://127.0.0.1:9000/health --token-env SYSTEM1_TOKEN

# Run the runner's own tests.
python3 -m unittest discover -s conformance/tests -v
```

Each command writes a deterministic `oips-conformance-report-v1` JSON report. Exit status `0`
means conformant for the selected profile.

Known implementations are listed, without endorsement, in
[`implementations/README.md`](implementations/README.md).

## Licensing

- Specification prose: Community Specification License 1.0 ([`SPEC-LICENSE.md`](SPEC-LICENSE.md)).
- Schemas, vectors, runner, and tests: Apache License 2.0 ([`LICENSE`](LICENSE)).
- Contributions need a DCO sign-off (`git commit -s`). See [`CONTRIBUTING.md`](CONTRIBUTING.md).

Governance: [`GOVERNANCE.md`](GOVERNANCE.md). Security reports: [`SECURITY.md`](SECURITY.md).
