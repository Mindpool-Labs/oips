# OIPS Use Cases & Enterprise Value

Open standards only matter when they solve real architectural, compliance, and economic problems
better than proprietary glue code. **Open Intelligence Placement Standard (OIPS)** addresses five
core enterprise challenges of AI inference placement — backed by concrete wire contracts,
executable conformance tests, and a 60-second runnable demo.

---

## The 5 Pillars of Intelligence Placement

| Pillar | The Problem Today | How OIPS Solves It Structurally | Normative Spec |
| --- | --- | --- | --- |
| **1. Data Sovereignty & Model Provenance** | Workloads silently spill across regions, clouds, or restricted model providers; compliance relies on unenforceable prose policies. | `SupplyRegistryV1` + `PolicyBundleV1` classify execution supply into **owned · hosted · public** tiers with deterministic residency, jurisdiction, and origin boundaries (including US-origin pure Apache-2.0 local runtimes). | [Spec 01](../spec/01-placement-and-supply.md) |
| **2. Privacy by Architecture** | "Smart AI routers" inspect raw prompts, PII, PHI, or source code — introducing a high-risk data processor into every request. | **Content-free control plane**: zero prompts, completions, or raw bearer keys cross `POST /v1/placement/decision` (`api_key_digest: sha256:...` only). Any content classification stays inside the caller's trust boundary and emits only 8 enumerated signals. | [Spec 01](../spec/01-placement-and-supply.md), [Spec 03](../spec/03-system1-decision-and-signals.md), `OIPS-TC-013` |
| **3. AI Unit Economics & Supply Arbitrage** | Organizations overpay 3×–10× by sending everything to public frontier APIs, or lose money when naive routers thrash warm prompt caches. | Placement deterministically arbitrages **owned capacity → hosted/reserved → public frontier**, protects warm caches with break-even switch hysteresis (`StageCacheGuard`), and proves ROI via offline-verifiable `EconomicsBundleV1` + billing reconciliation. | [Spec 01](../spec/01-placement-and-supply.md), [Spec 02](../spec/02-stage-routing-and-cache-guard.md), [Spec 04](../spec/04-quality-and-economics-evidence.md) |
| **4. Governance, Auditability & Zero Black-Box Risk** | Learned/ML routers are non-deterministic black boxes — teams cannot explain why a regulated request went to a model or prove it will not misroute a critical failure. | **Deterministic, no learned routing**: every decision produces a reproducible `decision_id`, starts `advisory-only` (never auto-arms enforcement), gates quality via Wilson lower bounds (`QualityEvidenceV1`), and enforces **0 false-confident critical errors** (`OIPS-TC-012`). | [Spec 01](../spec/01-placement-and-supply.md), [Spec 03](../spec/03-system1-decision-and-signals.md), [Spec 04](../spec/04-quality-and-economics-evidence.md) |
| **5. Multi-Cloud & Gateway Portability** | Every gateway and cloud vendor invents a different routing schema, creating lock-in and forcing repeated security reviews. | One vendor-neutral standard with audited drop-in adapters (**Envoy `ext_proc`**, **LiteLLM**) and Apache-2.0 reference engines (**Bowline** + **Tack**), verified by an executable self-certification suite (`283` tests). | [Spec 05](../spec/05-conformance-profiles.md) |

---

## Concrete Technical Walkthroughs

### Walkthrough 1: Regulated Enterprise & Sovereign AI Gateways (Sovereignty + Privacy)

**Problem:** Sending raw prompts, patient records, financial data, or proprietary source code to
an external routing service fails Infosec, HIPAA, GDPR, and FedRAMP reviews on day one.

**What crosses the wire under OIPS (`Spec 01`):**

1. **Client → Edge Gateway ([Envoy `ext_proc`](../implementations/envoy-ext-proc/README.md) or [LiteLLM](../implementations/litellm/README.md))**:
   ```http
   POST /v1/chat/completions HTTP/1.1
   Authorization: Bearer sk-live-secret-customer-key
   x-oips-signals: ["exploration"]   <-- untrusted client trying to spoof routing
   Content-Type: application/json

   {"model":"frontier-reasoning","messages":[{"role":"user","content":"Review patient record #4821..."}]}
   ```
2. **Edge Gateway → Placement Engine (`POST /v1/placement/decision`)**:
   - Untrusted client `x-oips-*` headers and HTTP/2 trailers are **scrubbed at the edge**.
   - The bearer key is **hashed to `api_key_digest`** (`sha256:...`).
   - **Zero prompt text or completions** cross the wire:
   ```json
   {
     "schema_version": 1,
     "workload": {
       "api_key_digest": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
       "route": "/v1/chat/completions",
       "app": null,
       "team": null,
       "environment": null,
       "cost_center": null,
       "tags": []
     },
     "protocol": "chat-completions",
     "est_input_tokens": 1840,
     "est_output_tokens": 512
   }
   ```
3. **Placement Engine → Gateway**:
   - Applies deterministic residency/tier policy (`SupplyRegistryV1` + `PolicyBundleV1`), returns a
     reproducible `decision_id`, and defaults to `authority: "advisory-only"`.

**Outcome:** Passes CISO, sovereignty, and privacy review once; portable across Envoy, LiteLLM,
and native control planes without changing trust boundaries.

---

### Walkthrough 2: Coding-Agent Prompt-Cache Economics & Supply Arbitrage (Economics)

**Problem:** Multi-turn coding agents run 30–100 turns per session with 20K–100K cached prefix
tokens. Naive routers shift "easy" turns to cheaper models, silently breaking warm prompt caches
and triggering 5×–10× uncached prefix reprocessing bills.

**What OIPS guarantees (`Spec 02` & `Spec 04`):**
- **Break-even switch hysteresis (`StageCacheGuard`)**: Holds the warm tier whenever
  `cache_rebuild_penalty >= expected_turn_savings`, with explicit switch budgets, dwell floors,
  and context-token caps.
- **Owned → Hosted → Public arbitrage**: Places cold/eligible workloads on owned GPUs or
  reserved hosted endpoints first, escalating to public frontier models only when policy and
  quality evidence justify it.
- **Auditable proof**: `EvidenceBundleV1` (`OIPS-TC-013`) records cache hit ratios, switch
  decisions, and cost deltas without storing a single token of user code.

---

### Walkthrough 3: Sub-100ms Local Triage Without Silent Misroutes (Governance + Latency)

**Problem:** Calling a frontier LLM to classify CI failures, agent stages, or escalation gates
adds 1–3 seconds per turn; uncalibrated small classifiers silently misroute critical security or
policy errors.

**What OIPS guarantees (`Spec 03` & `Spec 04`):**
1. **Calibrated abstention & controls dominance (`OIPS-TC-015`)**: Effective thresholds are
   `max(default, caller, fitted)` per field — callers can tighten controls, never weaken them.
2. **Fail-closed escalation (`OIPS-TC-007`)**: Any `uncertain` decision or unmapped label projects
   fail-closed to escalation — never a silent downgrade.
3. **Zero false-confident critical errors (`OIPS-TC-012`)**: Release acceptance rejects any model
   with `critical_error_false_confident != 0`.
4. **Strictly observe-only**: Local System 1 engines run inside the caller's content boundary and
   never hold direct dispatch authority.

**Measured Reference Latency (Apple Silicon Metal, Warm HTTP, 5-class `triage-ci-v1`):**
- **US-Origin Pure Apache-2.0 (`Gemma 4 E2B`, `Q8_0`)**: **`86.8 ms` p50**, live-certified
  `conformant=true` (`4/4` live checks, `8/8` vectors).
- **Compact Distilled Runtime (`1.7B`, `Q8_0`)**: **`44.3 ms` p50**.

---

## Try It in 5 Seconds

Run the zero-dependency interactive walkthrough in [`examples/quickstart-demo/`](../examples/quickstart-demo/README.md):

```sh
python3 examples/quickstart-demo/run_demo.py
```
