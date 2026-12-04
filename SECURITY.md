# Security Policy

## Scope

This policy covers:

- A defect in a normative specification that weakens a trust boundary, for example a rule that
  lets raw credentials, inference content, or non-advisory authority cross a boundary.
- A schema that accepts a document the specification forbids.
- A defect in the conformance runner, for example a check that passes a non-conformant engine,
  a bypass of the loopback-only default, unbounded reads, or credential disclosure in a report.

A vulnerability in a specific implementation belongs to that implementation's own security
process.

## Reporting a Vulnerability

Report privately through the repository host's private vulnerability reporting feature
("Report a vulnerability" on the Security tab). Do not open a public issue for an unfixed
vulnerability.

Include:

1. The affected document, schema, vector, or runner file and its version.
2. A minimal document or command that shows the problem.
3. The expected and the observed result.

Do not include real credentials, prompts, or customer data in a report.

## Process

| Step | Target |
| --- | --- |
| Acknowledge the report | 3 business days |
| Initial assessment | 10 business days |
| Fix or mitigation plan | 30 days for confirmed issues |
| Public advisory | After a fix is available, coordinated with the reporter |

The maintainers credit reporters in the advisory unless the reporter asks otherwise.

## Runner Hardening

The conformance runner uses the Python standard library only. It allows loopback IP literals
by default, never follows redirects, ignores proxy settings, bounds every response to 1 MiB,
applies socket timeouts, and never writes credentials into reports. It runs no shell and no
dynamic code evaluation.
