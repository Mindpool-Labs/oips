# Implementations (Non-Normative)

This page lists known implementations and integration examples. It is informative. Nothing on
this page is a requirement of the standard, and listing does not imply endorsement or
certification. A conformance claim needs a published `oips-conformance-report-v1` report
([Spec 05](../spec/05-conformance-profiles.md)).

To add an implementation, open a pull request that adds a row and links its report.

| Implementation | Kind | Relevant profile | Notes |
| --- | --- | --- | --- |
| Bowline | Content-free placement and control plane | `placement-engine` | Serves `POST /v1/placement/decision`. Its golden vectors can drive `certify-placement --golden`. |
| Tack | Local System 1 decision engine | `system1-engine` | Serves `GET /health`, `POST /v1/decide`, and `POST /v1/pack/{pack_id}` over a Unix socket or loopback HTTP. Passes live `certify-system1` (`conformant=true`) with `--oips-v1`. |
| [LiteLLM integration example](litellm/README.md) | Gateway hook calling a placement engine | `gateway-integrator` | Pure-stdlib hook (`implementations/litellm/`) converting bearer keys to `api_key_digest`, scrubbing untrusted advisory headers, and failing closed. |
| [Envoy integration example](envoy-ext-proc/README.md) | `ext_proc` service calling a placement engine | `gateway-integrator` | Async `grpc.aio` + stdlib core (`implementations/envoy-ext-proc/`) scrubbing client advisory headers and HTTP/2 trailers at the edge. |

## Wire Name Mapping

The OIPS v1 schemas use neutral names. The reference implementations predate them. This table
maps each OIPS name to the name that the reference implementations use. The structures and the
rules are the same.

| OIPS v1 name | Reference implementation name |
| --- | --- |
| `DecisionPackV1.signal_map` | Tack `bowline_signal_map` |
| Pack response `signals` / `signal_question_id` | Tack `bowline_signals` / `bowline_signal_question_id` |
| Decision `status` (flat `"status": "selected", "label": "..."`) | Tack v1.0.0 nested object `"status": {"status": "selected", "label": "..."}` (flat OIPS v1 alignment planned) |
| `confidence-fit-v1` | Tack `tack-confidence-fit-v1` |
| `calibration-v1` | Tack `tack-calibration-v1` |
| `confidence-selection-v1` | Tack `tack-confidence-selection-v1` |
| `release-acceptance-v1` | Tack `tack-release-acceptance-v1` |
| `marker-choice-v1` | Tack `tack-marker-choice-v1` |
| `compact-json-v1` (digest encoding) | Tack `tack-serde-json-v1` |
| Advisory header prefix `x-oips-` | Bowline `x-bowline-` |
| `x-oips-signals` | Bowline `x-bowline-agent-signals` (alias `x-bowline-signals`) |
| Wire contract name "SignalProjectionV1" | `bowline-tack-signals-v1` |

The placement request and response, the stage routing objects, and the evidence bundle use the
same field names in OIPS v1 and in Bowline.

## Running the Runner Against the Reference Implementations

```sh
# Placement engine (Bowline). The variable holds the complete Authorization header value.
BOWLINE_ROUTING_AUTH='Bearer <secret>' python3 conformance/oips_conformance.py certify-placement \
    --url http://127.0.0.1:8091/v1/placement/decision \
    --authorization-env BOWLINE_ROUTING_AUTH \
    --golden <bowline-checkout>/schemas/golden/placement-decision-v1.golden.json

# System 1 engine (Tack) over loopback HTTP.
TACK_SERVER_TOKEN=<64-hex> python3 conformance/oips_conformance.py certify-system1 \
    --health-url http://127.0.0.1:9000/health --token-env TACK_SERVER_TOKEN \
    --pack triage-ci-v1 --pack-state state.json \
    --signals-field bowline_signals --signal-question-field bowline_signal_question_id
```

The golden file requires the engine to load the fixtures it names and to start with a fresh
routing state store.
