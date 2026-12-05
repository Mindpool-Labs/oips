# LiteLLM Placement Hook (Non-Normative)

This directory holds an integration example for the OIPS `gateway-integrator` profile. It is
informative. Nothing here is a requirement of the standard. License: Apache-2.0.

`oips_litellm_hook.py` is a LiteLLM proxy pre-call hook. Before each inference call, it sends a
content-free `POST /v1/placement/decision` request
([Spec 01](../../spec/01-placement-and-supply.md)) to a placement engine. The module uses only the
Python 3.9+ standard library. When LiteLLM is installed, the hook subclasses
`litellm.integrations.custom_logger.CustomLogger`.

## What the Hook Does

1. It removes every `x-oips-*` and `x-bowline-*` header from all header maps in the request.
   The hook reads `x-oips-*` headers (Spec 01 §10) only when they come from a configured trusted
   peer. A repeated, malformed, or unknown `x-oips-*` header from a trusted peer raises
   `AdvisoryHeaderRejected`, and LiteLLM rejects the request.
2. It builds a request that validates against
   `schemas/v1/placement-decision.schema.json#/$defs/placementRequest`. The request holds the
   workload identity, the token estimates, and an optional stage. It never holds prompt text,
   messages, tools, completions, or a raw credential. The hook converts the client bearer key to
   `api_key_digest` (`sha256:` + lowercase hex SHA-256 of the bare key).
3. It sends the request with the `Authorization` value from an environment variable. The hook
   does not log, store, or return that value.
4. It applies the decision as shown below. Every other result leaves `data["model"]` unchanged.

| Engine result | Effect on `data["model"]` | `PlacementOutcome.reason` |
| --- | --- | --- |
| HTTP 200, valid `decision_id`, `"authority": "advisory-only"` | Unchanged | `advisory-only` |
| HTTP 200, valid `decision_id`, `"authority": "enforced"`, non-empty `selected_model` | Set to `selected_model` | `enforced` |
| Other `authority` values, or no `authority` | Unchanged | `unexpected-authority` |
| Missing or malformed `decision_id` | Unchanged | `invalid-decision-id` |
| Missing, empty, or unsafe `selected_model` | Unchanged | `invalid-selected-model` |
| Status other than 200 (the hook does not follow redirects) | Unchanged | `http-status-<code>` |
| Body is not strict JSON, or is not an object, or `Content-Length` is not a decimal number | Unchanged | `malformed-response` |
| Body exceeds 64 KiB | Unchanged | `response-too-large` |
| Body is shorter than its `Content-Length` (early end of stream) | Unchanged | `truncated-response` |
| No reply within the timeout (default 0.2 s, in total) | Unchanged | `timeout` |
| All placement worker slots are in use (default 32) | Unchanged, no request sent | `busy` |
| Connection error | Unchanged | `network-error` |
| The `Authorization` variable is unset | Unchanged, no request sent | `authorization-missing` |
| The `Authorization` value holds a control character | Unchanged, no request sent | `authorization-invalid` |
| The call type has no OIPS protocol | Unchanged, no request sent | `unsupported-call-type` |
| An unexpected error in the hook | Unchanged | `internal-error` |

OIPS v1 responses always carry `"authority": "advisory-only"` (Spec 01 §7). Against a conformant
engine, the hook therefore never changes the model. The `enforced` row applies only to an engine
with its own enforcement mode, which is outside OIPS v1 and which the operator must arm explicitly.

## Quickstart

Put `oips_litellm_hook.py` next to the LiteLLM `config.yaml`, and register the module-level
instance:

```yaml
model_list:
  - model_name: local-small
    litellm_params:
      model: openai/local-small
      api_base: http://127.0.0.1:8000/v1
  - model_name: hosted-large
    litellm_params:
      model: openai/gpt-4o

litellm_settings:
  callbacks: oips_litellm_hook.proxy_handler_instance
```

Set the environment, then start the proxy:

```sh
export OIPS_PLACEMENT_URL=http://127.0.0.1:8091/v1/placement/decision
export OIPS_PLACEMENT_AUTHORIZATION='Bearer <engine-secret>'
export OIPS_TRUSTED_PEERS=10.0.0.0/8          # optional; empty means no peer is trusted
litellm --config config.yaml
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `OIPS_PLACEMENT_URL` | `http://127.0.0.1:8091/v1/placement/decision` | Engine endpoint. Cleartext `http` needs a loopback IP literal. |
| `OIPS_PLACEMENT_AUTHORIZATION_ENV` | `OIPS_PLACEMENT_AUTHORIZATION` | Name of the variable that holds the complete `Authorization` value. Empty disables the header. |
| `OIPS_PLACEMENT_TIMEOUT_S` | `0.2` | Total budget for DNS, connect, send, and read. |
| `OIPS_PLACEMENT_MAX_RESPONSE_BYTES` | `65536` | Largest accepted response body. |
| `OIPS_PLACEMENT_MAX_IN_FLIGHT` | `32` | Most placement worker threads at once. A worker keeps its slot until it exits, also after a timeout. |
| `OIPS_TRUSTED_PEERS` | empty | Comma-separated IP addresses or CIDR networks whose `x-oips-*` headers the hook reads. |
| `OIPS_STAGE_ROUTE_ID` | unset | `stage.route_id` for stage requests. Stage headers without it are rejected. |
| `OIPS_ALLOW_INSECURE_HTTP` | unset | Set to `1` to allow cleartext `http` to a non-loopback host. |
| `OIPS_DEFAULT_OUTPUT_TOKENS` | `256` | `est_output_tokens` when the request sets no token limit. |

You can also build the hook in code with `OipsPlacementHook(placement_url=..., trusted_peers=[...])`
and call `hook.decide(data, call_type, peer_address=..., api_key=...)` synchronously.

## Deployment Notes

- The hook takes the peer address from the `peer_address` argument of `decide()`, or else from
  the proxy-internal `litellm_metadata.requester_ip_address`. It never reads
  `metadata.requester_ip_address`, because a client can set `metadata` in the request body. With
  no proxy-internal peer address, the hook treats the peer as untrusted and ignores its
  `x-oips-*` headers. Make sure the peer address is the immediate peer. If LiteLLM derives it
  from `X-Forwarded-For`, trust only peers behind a proxy that overwrites that header.
- The hook reads the bare key from the client `Authorization: Bearer <key>` header. If your
  LiteLLM version removes that header from the request data, `api_key_digest` is `null`. To use
  another source of the bare key, override `OipsPlacementHook.raw_api_key()`. Do not hash a key
  that the proxy has already hashed: the digest would not match Spec 01 §3.
- The hook maps `completion`, `responses`, and `embedding` call types (sync and async) to the
  OIPS protocols. It skips other call types and leaves their model unchanged.
- `est_input_tokens` is a local estimate (four characters per token). The content stays in the
  gateway. Only the integer enters the request.

## Running the Tests

From the repository root:

```sh
python3 -m unittest discover -s implementations/litellm -v
```

The suite needs no third-party packages. It starts a mock engine on `127.0.0.1`. Where a sandbox
forbids local listeners, the mock engine serves the same HTTP handler over a socket pair. The
suite validates each outbound request with the `Validator` in `conformance/oips_conformance.py`.
