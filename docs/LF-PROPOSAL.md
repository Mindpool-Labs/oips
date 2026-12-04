# Linux Foundation Sandbox Proposal — Open Intelligence Placement Standard (OIPS)

> **Target Host**: LF AI & Data Foundation (Sandbox Stage) — with CNCF Sandbox as an alternative
> cloud-native gateway fit.
> **Current Status**: Pre-submission draft (`v1.0.0-draft`), ready for community review and
> multi-organization adopter onboarding prior to formal TAC/TOC submission.

## 1. Executive Summary

Modern AI applications and coding agents route requests across heterogeneous models (fast local
or small models, mid-tier reasoning models, frontier models). Today, every AI gateway, proxy,
and agent framework invents its own proprietary routing schema, opaque learned router, or
prompt-inspecting middleware—creating vendor lock-in, prompt-cache thrashing, and unacceptable
data-leakage risks in regulated industries.

**Open Intelligence Placement Standard (OIPS)** defines a minimal, vendor-neutral,
**content-free** wire contract and conformance suite for separating:

1. **System 1 Advisory Engines** — local, calibrated, deterministic classifiers that emit
   structured, confidence-gated signals without holding dispatch authority, and
2. **Placement Control Planes** — policy-driven routers that enforce budget, latency,
   cache-locality, and escalation invariants without inspecting prompt or response content.

## 2. Why Neutral Foundation Hosting Matters

An interoperability standard for AI routing and placement cannot succeed if controlled by a
single gateway vendor or model provider. Hosting OIPS under a neutral Linux Foundation umbrella:

- Guarantees **trademark neutrality** and an open conformance mark (`OIPS v1 Conformant`).
- Gives AI gateway projects (e.g., Envoy AI Gateway, LiteLLM, vLLM Router, Bowline) and local
  classifier runtimes (e.g., Tack) an equal seat at the specification table.
- Establishes clear patent and copyright assurances via **Community Specification License 1.0**
  (prose) + **Apache-2.0** (schemas, vectors, conformance runner) + **DCO**.

## 3. What Exists Today (`v1.0.0-draft`)

- **Normative Specification Suite** (`spec/`): Overview, Control Plane Placement API, System 1
  Advisory Signal Contract, Cache-Aware Stage Routing invariants, and Security / Trust-Boundary
  invariants.
- **Machine-Readable Schemas** (`schemas/v1/`): JSON Schema Draft 2020-12 definitions for all
  normative payloads.
- **Executable Conformance Suite** (`conformance/`): `102/102` automated tests passing across
  schema validation, golden vectors, trust-boundary invariants, and live HTTP endpoint probes.
- **Open-Source Reference Implementations (Apache-2.0, DCO-signed)**:
  - **Bowline (`v0.2.0`)** — Reference Control Plane (Rust). Passes live OIPS `control-plane`
    self-certification (`conformant=true`).
  - **Tack (`v1.0` / `v1.2`)** — Reference System 1 Advisory Engine (Rust, local quantized GGUF
    inference with calibrated abstention and US-origin pure Apache-2.0 runtime support).

## 4. Security & Regulatory Posture

OIPS is designed from day one for regulated enterprise and public-sector environments:

- **Content-Free Control Plane**: Normative placement requests carry structural metadata and
  calibrated signal identifiers—never raw prompts or completions.
- **Fail-Closed Authority**: Startup never arms autonomous enforcement; advisory engines remain
  strictly observe-only and cannot override control-plane policy.
- **Auditable Provenance**: Every release and conformance run produces deterministic,
  cryptographically verifiable artifacts.

## 5. IP, Licensing, and Governance Readiness Checklist

- [x] Apache-2.0 license for all schemas, vectors, and conformance code (`LICENSE`).
- [x] Community Specification License 1.0 for specification prose (`SPEC-LICENSE.md`).
- [x] DCO (`Signed-off-by`) enforced on every commit (`DCO`, `CONTRIBUTING.md`).
- [x] Vendor-neutral normative specification text (audited: zero commercial/vendor leakage).
- [x] Public `GOVERNANCE.md`, `MAINTAINERS.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, and draft `CHARTER.md`.
- [ ] External independent adapter / second conformant control-plane implementation (e.g., Envoy AI Gateway or LiteLLM adapter).
- [ ] Multi-organization maintainer roster (≥2 organizations) and formal TAC/TOC Sandbox submission.

## 6. Transfer Plan Upon Acceptance

Upon formal acceptance into LF AI & Data (or CNCF) Sandbox:

1. Transfer the `oips` repository and the OIPS trademark to the Linux Foundation.
2. Adopt the foundation-approved Technical Charter (`CHARTER.md`) and LF Code of Conduct.
3. Maintain Bowline and Tack as open-source OIPS reference implementations (either donated
   alongside OIPS or maintained as independently certified reference projects, per TAC guidance).
