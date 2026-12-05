# OIPS Use Cases & Concrete Benefits

Open standards only matter when they solve real operational problems better than ad-hoc glue code.
This guide walks through three concrete production problems, what goes wrong without a standard,
and what **Open Intelligence Placement Standard (OIPS)** guarantees on the wire.

---

## Use Case 1: Regulated Enterprise & Public-Sector AI Gateways (Zero Prompt Leakage)

### The Problem Today
Most "smart AI routers" inspect raw prompts or run an LLM-as-a-judge over user messages to pick a
model. In regulated environments (healthcare, finance, defense, FedRAMP), sending raw prompts,
source code, PII, or bearer keys to an external routing service fails security review on day one.
Worse, switching from one gateway (e.g., LiteLLM) to another (e.g., Envoy) forces teams to redo
their entire security and compliance review because every gateway invents its own routing contract.

### What OIPS Guarantees on the Wire
OIPS separates **data-plane content** from **control-plane placement** (`Spec 01`):

1. **Client → Gateway (Envoy `ext_proc` or LiteLLM hook)**:
   ```http
   POST /v1/chat/completions HTTP/1.1
   Authorization: Bearer sk-live-secret-customer-key
   x-oips-stage: exploration   <-- untrusted client trying to spoof routing
   Content-Type: application/json

   {"model":"frontier-reasoning","messages":[{"role":"user","content":"Review patient record #4821..."}]}
   ```
2. **Gateway → Placement Engine (`POST /v1/placement/decision`)**:
   - Untrusted client `x-oips-*` headers are **scrubbed at the edge**.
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
   - Returns a deterministic `decision_id`, `authority: "advisory-only"` (startup never arms
     enforcement silently), and an auditable placement recommendation.

### Concrete Benefit
- **Passes CISO / compliance review once**: Proven by conformance vectors `OIPS-TC-001..005` and
  `OIPS-TC-013` (content-free evidence bundles).
- **Gateway portability**: Swap between [Envoy `ext_proc`](../implementations/envoy-ext-proc/README.md),
  [LiteLLM](../implementations/litellm/README.md), or a native reference control plane (Bowline)
  against the exact same placement API.

---

## Use Case 2: Coding-Agent Prompt-Cache Economics (Stopping Cache Thrashing)

### The Problem Today
Multi-turn coding agents routinely run 30–100 turns in a single session with a 20K–100K token
cached prefix. Naive routers try to save money by routing "easy" turns (e.g., running a test or
reading a file) to a cheaper model and "hard" turns back to a frontier model.

Every mid-session switch **evicts or misses the warm prompt cache**, triggering full-price prefix
reprocessing (often 5×–10× more expensive than a cached read). Teams *think* they saved 40% and
end up **paying more** while adding latency.

### What OIPS Guarantees (`Spec 02`)
OIPS defines explicit **Cache-Aware Stage Routing** and **Break-Even Switch Hysteresis**:

- Before recommending a tier switch on a warm session, the placement engine computes whether
  `expected_turn_savings > cache_rebuild_penalty`.
- When the warm prefix cache makes staying on the current tier cheaper than switching, the engine
  **holds the current tier** and emits a structured, auditable `stage_routing` reason instead of
  thrashing the cache.
- Working-state retention is strictly bounded so long sessions never wedge or leak unbounded state.

### Concrete Benefit
- **Real, verifiable savings**: Prevents hidden cache-reprocessing bills on long-context agentic
  workloads.
- **Auditable proof**: `OIPS-TC-013` evidence bundles record cache hits, switch decisions, and
  reprocessing ratios without storing a single token of user code.

---

## Use Case 3: Sub-100ms Local Triage Without Silent Misroutes

### The Problem Today
Teams want fast, cheap classification for CI failure triage, agent stage detection, or escalation
gates. Calling a frontier LLM adds 1–3 seconds per turn; using an uncalibrated small model silently
misclassifies rare but dangerous cases (e.g., a security policy violation or critical error).

### What OIPS Guarantees (`Spec 03` & `Spec 04`)
OIPS defines a **System 1 Advisory Engine** profile (`system1-engine`) with three hard safety
properties:

1. **Closed Decision Packs + Calibrated Abstention**: Every classification uses temperature-scaled
   probabilities and fitted confidence/margin thresholds (`effective = max(default, caller, fitted)` —
   callers can tighten controls, never weaken them; `OIPS-TC-015`).
2. **Fail-Closed Escalation**: Any `uncertain` decision or unmapped label projects to a safe
   escalation signal (`OIPS-TC-007`) — never a silent downgrade.
3. **Zero False-Confident Critical Errors**: Release acceptance (`OIPS-TC-011` / `OIPS-TC-012`)
   hard-fails if `critical_error_false_confident != 0`.
4. **Strictly Observe-Only**: System 1 engines emit signals; they **never** gain direct model
   dispatch authority.

### Measured Reference Numbers (Apple Silicon Metal, Warm HTTP)
- **US-Origin Pure Apache-2.0 (`Gemma 4 E2B`, `Q8_0`)**: **`86.8 ms` p50** (5-class `triage-ci-v1`),
  live-certified `conformant=true` (`4/4` live checks, `8/8` vectors).
- **Distilled Compact Runtime (`1.7B`, `Q8_0`)**: **`44.3 ms` p50** (sub-50ms warm local triage).

---

## Try It in 5 Seconds

Run the zero-dependency interactive walkthrough in [`examples/quickstart-demo/`](../examples/quickstart-demo/README.md):

```sh
python3 examples/quickstart-demo/run_demo.py
```
