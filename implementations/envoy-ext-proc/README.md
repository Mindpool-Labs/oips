# Envoy ext_proc Placement Adapter (Non-Normative)

This directory holds an integration example for the OIPS `gateway-integrator` profile. It is
informative. Nothing here is a requirement of the standard. License: Apache-2.0.

`oips_envoy_ext_proc.py` is an Envoy [external processor](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter).
Envoy opens one `ExternalProcessor.Process` stream for each HTTP request. The adapter answers the
`request_headers`, `request_body`, and `request_trailers` phases, and it sends a content-free
`POST /v1/placement/decision` request ([Spec 01](../../spec/01-placement-and-supply.md)) to a
placement engine. The core uses only the Python 3.9+ standard library. The asynchronous
`grpc.aio` server needs `grpcio` and the generated Envoy protobuf modules.

## What the Adapter Does

1. **Headers phase.** The adapter reads the peer address only from the Envoy attribute
   `source.address`. It never reads `x-forwarded-for` or another client header for this. It
   removes every `x-oips-*` and `x-bowline-*` header with `HeaderMutation.remove_headers`, for
   every peer. It reads `x-oips-*` headers (Spec 01 §10) only from a configured trusted peer. A
   repeated, malformed, or unknown `x-oips-*` header from a trusted peer gets
   `ImmediateResponse` status 400 with a fixed body. The body never holds a header name or value.
   The adapter also removes the same reserved names from request trailers. Trailers end the
   request stream, so the adapter never places a body message that arrives after them.
2. **Body phase.** For `POST` to `/v1/chat/completions`, `/v1/responses`, or `/v1/embeddings`
   with `content-type: application/json`, the adapter builds a request that validates against
   `schemas/v1/placement-decision.schema.json#/$defs/placementRequest`. The request holds the
   workload identity, the token estimates, and an optional stage. It never holds prompt text,
   messages, tools, or a raw credential. The client bearer key becomes `api_key_digest`
   (`sha256:` + lowercase hex SHA-256 of the bare key). The adapter checks the request shape
   before it sends it.
3. **Transport.** The adapter sends the request with the `Authorization` value from an
   environment variable, and it never logs that value. Cleartext `http` needs a loopback IP
   literal. The adapter does not follow redirects. One deadline covers DNS, connect, send, and
   read, and a cancelled exchange shuts down its socket.
4. **Decision.** The adapter applies the decision as shown below. Every other result leaves the
   request body unchanged (`CommonResponse` with status `CONTINUE` and no mutation).

| Engine result | Effect on the request | `PlacementOutcome.reason` |
| --- | --- | --- |
| HTTP 200, valid `decision_id`, `"authority": "advisory-only"` | Unchanged | `advisory-only` |
| HTTP 200, valid `decision_id`, `"authority": "enforced"`, non-empty `selected_model` | `BodyMutation` replaces only the value of the top-level `model`, and `content-length` is set to the new length. Every other byte, number lexemes included, stays unchanged. | `enforced` |
| Other `authority` values, or no `authority` | Unchanged | `unexpected-authority` |
| Missing or malformed `decision_id` | Unchanged | `invalid-decision-id` |
| Missing, empty, or unsafe `selected_model` | Unchanged | `invalid-selected-model` |
| Status other than 200 (redirects included) | Unchanged | `http-status-<code>` |
| Body is not strict JSON, is not an object, `Content-Length` is not a decimal number, or the response carries both `Transfer-Encoding` and `Content-Length` | Unchanged | `malformed-response` |
| Body exceeds 64 KiB | Unchanged | `response-too-large` |
| Body is shorter than its `Content-Length` | Unchanged | `truncated-response` |
| No reply within the timeout (default 0.2 s, in total) | Unchanged | `timeout` |
| All placement worker slots are in use (default 32) | Unchanged, no request sent | `busy` |
| Connection error | Unchanged | `network-error` |
| The `Authorization` variable is unset, or holds a control character | Unchanged, no request sent | `authorization-missing`, `authorization-invalid` |
| The client body is not a JSON object, exceeds the body limit, arrives in parts, or arrives after the trailers | Unchanged, no request sent | `malformed-request-body`, `request-body-too-large`, `partial-body`, `body-after-trailers` |
| Other method, path, or content type | Unchanged, no request sent | `unsupported-route`, `unsupported-content-type` |
| Bad advisory header from a trusted peer | `ImmediateResponse` 400, no request sent | `advisory-header-rejected` |

OIPS v1 responses always carry `"authority": "advisory-only"` (Spec 01 §7). Against a conformant
engine, the adapter therefore never changes the request. The `enforced` row is an extension
beyond OIPS v1. It applies only to an engine with its own enforcement mode, which the operator
must arm explicitly.

## Quickstart

1. Generate the Python modules for `envoy/service/ext_proc/v3/external_processor.proto` and its
   imports with `grpcio-tools`, and put them on `PYTHONPATH`.
2. Start the processor next to Envoy:

   ```sh
   pip install grpcio protobuf
   export OIPS_PLACEMENT_URL=http://127.0.0.1:8091/v1/placement/decision
   export OIPS_PLACEMENT_AUTHORIZATION='Bearer <engine-secret>'
   export OIPS_TRUSTED_PEERS=10.0.0.0/8          # optional; empty means no peer is trusted
   python3 oips_envoy_ext_proc.py                # listens on 127.0.0.1:50051
   ```

3. Start Envoy with [`envoy.yaml`](envoy.yaml): `envoy -c envoy.yaml`. The example listener binds
   `127.0.0.1:8080`. Add a TLS `transport_socket` to its filter chain before you expose it on
   another interface.

| Variable | Default | Meaning |
| --- | --- | --- |
| `OIPS_PLACEMENT_URL` | `http://127.0.0.1:8091/v1/placement/decision` | Engine endpoint. Cleartext `http` needs a loopback IP literal. |
| `OIPS_PLACEMENT_AUTHORIZATION_ENV` | `OIPS_PLACEMENT_AUTHORIZATION` | Name of the variable that holds the complete `Authorization` value. Empty disables the header. |
| `OIPS_PLACEMENT_TIMEOUT_S` | `0.2` | Total budget for DNS, connect, send, and read. |
| `OIPS_PLACEMENT_MAX_RESPONSE_BYTES` | `65536` | Largest accepted response body. |
| `OIPS_PLACEMENT_MAX_IN_FLIGHT` | `32` | Most placement worker threads at once. A worker keeps its slot until it exits, also after a timeout. |
| `OIPS_TRUSTED_PEERS` | empty | Comma-separated IP addresses or CIDR networks whose `x-oips-*` headers the adapter reads. |
| `OIPS_STAGE_ROUTE_ID` | unset | `stage.route_id` for stage requests. Stage headers without it are rejected. |
| `OIPS_ALLOW_INSECURE_HTTP` | unset | Set to `1` to allow cleartext `http` to a non-loopback engine. |
| `OIPS_DEFAULT_OUTPUT_TOKENS` | `256` | `est_output_tokens` when the request sets no token limit. |
| `OIPS_EXT_PROC_MAX_BODY_BYTES` | `8388608` | Largest client body that the adapter parses. |
| `OIPS_EXT_PROC_LISTEN` | `127.0.0.1:50051` | gRPC listen address: `host:port` or a `unix:` socket path (`unix:/run/oips/ext_proc.sock`). A plaintext TCP listener needs a loopback IP literal. |
| `OIPS_EXT_PROC_ALLOW_INSECURE_LISTENER` | unset | Set to `1` to allow a plaintext non-loopback listener. |
| `OIPS_EXT_PROC_MAX_WORKERS` | `64` | Threads for body-phase work: body parsing and the placement call. A stream that waits for Envoy holds none. |
| `OIPS_LOG_LEVEL` | `INFO` | Log level of the server. Logs hold reason codes only. |

You can also drive the processor without gRPC: `OipsExtProcProcessor(...).process(requests)`
takes `ProcessingRequest` dictionaries with proto3 field names and yields `ProcessingResponse`
dictionaries.

## Deployment Notes

- Keep `use_remote_address: true` and `xff_num_trusted_hops: 0`. Envoy then sets
  `source.address` to the TCP peer. With trusted XFF hops, Envoy derives that address from
  `x-forwarded-for`, and a trusted peer must then be a proxy that overwrites the header.
- Keep `failure_mode_allow: false`. If the processor is down, Envoy rejects the request instead
  of forwarding unscrubbed `x-oips-*` headers. The same applies when the processor misses
  `message_timeout` (0.5 s in the example): Envoy fails the request; it does not forward it
  unchanged. Keep `message_timeout` well above `OIPS_PLACEMENT_TIMEOUT_S`.
- The gRPC server uses `grpc.aio`. A stream that waits for the next Envoy message, for example
  while Envoy buffers a slow upload, holds no thread. Only the body phase runs in one of the
  `OIPS_EXT_PROC_MAX_WORKERS` threads, and the placement deadline bounds it. If all threads are
  busy, a body waits for a free thread and can miss `message_timeout`.
- The server sets `grpc.max_receive_message_length` and `grpc.max_send_message_length` to the
  larger of `OIPS_EXT_PROC_MAX_BODY_BYTES` and 8 MiB, plus 1 MiB. The gRPC default of 4 MiB would
  otherwise reject a large buffered body before the adapter checks its size.
- With `OIPS_TRUSTED_PEERS` set, the adapter trusts the `source.address` attribute that its gRPC
  peer sends. Authenticate the Envoy-to-ext_proc hop, so that only Envoy can send that attribute.
  Use a `unix:` socket whose file permissions admit only the Envoy user (Envoy cluster address
  `pipe: { path: ... }`), or mTLS (`server_credentials` from `grpc.ssl_server_credentials` with
  `require_client_auth=True`). Any local process can connect to a loopback TCP port, so the
  server logs a warning when trusted peers meet a plaintext TCP listener.
- Keep the ext_proc filter first in `http_filters`, so that scrubbing comes before any
  authorization filter and before the router.
- The body rewrite needs `request_body_mode: BUFFERED`. In that mode Envoy holds the headers
  until the body phase ends, so the `content-length` mutation applies. A body larger than the
  buffer limit gets 413 from Envoy. If the body message does not end the stream (for example,
  when trailers follow), the adapter sends no placement request and leaves the body unchanged.
- The `enforced` rewrite replaces only the JSON lexeme of the top-level `model` value. It does
  not re-serialize the body, so a number such as `9007199254740993.0` reaches the upstream
  exactly as the client sent it.
- `est_input_tokens` is a local estimate (four characters per token). The content stays in the
  processor. Only the integer enters the request.

## Running the Tests

From the repository root:

```sh
python3 -m unittest discover -s implementations/envoy-ext-proc -v
```

The suite needs no third-party packages. It starts a mock engine on `127.0.0.1`. Where a sandbox
forbids local listeners, the mock engine serves the same HTTP handler over a socket pair. The
suite validates each outbound request with the `Validator` in `conformance/oips_conformance.py`,
and it checks the gRPC conversion and the `grpc.aio` server setup with stand-ins for `grpcio` and
the generated protobuf classes.
