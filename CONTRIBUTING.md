# Contributing

Thank you for helping improve the Open Intelligence Placement Standard.

## Developer Certificate of Origin

Every commit MUST carry a `Signed-off-by` line that certifies the
[Developer Certificate of Origin 1.1](DCO). Use `git commit -s`:

```sh
git commit -s -m "spec(02): clarify dwell floor counting"
```

The sign-off name and email MUST match the commit author. A pull request with an unsigned commit
cannot merge. To sign off earlier commits on your branch:

```sh
git rebase --signoff main
```

## Licensing of Contributions

- Changes to specification prose in `spec/` are contributed under the Community Specification
  License 1.0 ([`SPEC-LICENSE.md`](SPEC-LICENSE.md)).
- Changes to schemas, vectors, the runner, tests, and all other files are contributed under the
  Apache License 2.0 ([`LICENSE`](LICENSE)).

## What a Good Change Contains

1. **One topic per pull request.**
2. **Normative changes come with tests.** A change to a `MUST` or `SHOULD`, or to a schema,
   updates or adds an `OIPS-TC-*` vector or a runner check that tests it.
3. **Vendor neutrality.** Normative text, schemas, vectors, and governance documents name no
   vendor, product, or commercial service, and contain no local file paths or personal
   identifiers. Implementation notes go in [`implementations/README.md`](implementations/README.md).
4. **Content-free examples.** Vectors and examples contain no real credentials, prompts,
   responses, or customer data. Use synthetic values.
5. **Plain language.** Use RFC 2119 keywords in capitals only for requirements. Keep sentences
   short, active, and specific.

## Verify Before You Open a Pull Request

```sh
python3 conformance/oips_conformance.py verify-offline
python3 -m unittest discover -s conformance/tests -v
```

Both commands MUST pass. The runner and its tests use the Python 3 standard library only. Do not
add third-party dependencies.

## Commit Messages

Use the Conventional Commits format, for example `spec(03): ...`, `schema: ...`,
`conformance: ...`, `docs: ...`.

## Review

[`GOVERNANCE.md`](GOVERNANCE.md) describes the review and approval rules, including the longer
review period for normative changes.
