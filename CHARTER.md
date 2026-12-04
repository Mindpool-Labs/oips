# Draft Technical Charter — Open Intelligence Placement Standard (OIPS)

> **Status**: Pre-donation draft prepared for neutral foundation submission (LF AI & Data / CNCF Sandbox).
> This draft establishes OIPS's mission, scope, governance, and IP policy in alignment with
> Linux Foundation Technical Charter conventions. It becomes formally binding upon acceptance
> and adoption by a host foundation.

## 1. Mission and Scope

The mission of the **Open Intelligence Placement Standard (OIPS)** project is to develop,
maintain, and advance open, vendor-neutral specifications, machine-readable JSON schemas,
golden test vectors, and an executable conformance suite for **content-free, deterministic
intelligence placement** across AI inference control planes and local advisory classifiers.

The scope of the project includes:

1. Normative wire and behavioral specifications for:
   - Control Plane Placement API (`POST /v1/placement/decision`),
   - System 1 Advisory Signal Contract (`advisory_observe`),
   - Cache-Aware Stage Routing and Switch Hysteresis invariants,
   - Content-Free Trust Boundary and Authority-Arming invariants.
2. Machine-readable JSON Schema (Draft 2020-12) definitions under `schemas/v1/`.
3. Golden conformance vectors and an automated conformance test runner (`conformance/`).
4. Non-normative implementation guidance and a public conformance registry.

The project does **not** mandate any specific vendor, model family, cloud provider, or
commercial service.

## 2. Technical Steering Committee (TSC) and Governance

1. Technical decisions are governed by the project's Maintainers / Technical Steering Committee
   (TSC) as defined in [`GOVERNANCE.md`](GOVERNANCE.md).
2. All technical meetings, RFCs, specification edits, and conformance updates are conducted in
   public repositories and issue trackers.
3. No single organization may hold a majority of voting TSC/Maintainer seats once the project
   has five or more maintainers.
4. Changes to normative requirements (`MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT`), schemas, or
   conformance vectors follow the supermajority / cross-organization review rules in
   [`GOVERNANCE.md`](GOVERNANCE.md).

## 3. Intellectual Property Policy

1. **Code, Schemas, and Conformance Vectors**: Licensed under the **Apache License, Version 2.0**
   ([`LICENSE`](LICENSE)).
2. **Specification Prose**: Licensed under the **Community Specification License 1.0**
   ([`SPEC-LICENSE.md`](SPEC-LICENSE.md)), providing clear patent and copyright commitments for
   implementers.
3. **Inbound Contributions**: All contributions require a Developer Certificate of Origin (DCO)
   `Signed-off-by` line ([`DCO`](DCO)).
4. **Trademarks**: Upon transfer to a neutral open-source foundation, the OIPS name and
   associated certification marks will be transferred to and stewarded by the host foundation
   under its trademark guidelines.

## 4. Amendments

Amendments to this Technical Charter require a two-thirds vote of the Maintainers / TSC and,
following foundation onboarding, approval under the host foundation's charter amendment process.
