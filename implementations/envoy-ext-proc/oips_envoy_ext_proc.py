# SPDX-License-Identifier: Apache-2.0
"""OIPS v1 placement adapter for the Envoy `ext_proc` filter (non-normative integration example).

The adapter implements the `gateway-integrator` side of OIPS Spec 01 as an Envoy external
processor. Envoy opens one bidirectional `ExternalProcessor.Process` stream per HTTP request.
`OipsExtProcProcessor` answers two phases of that stream:

* `request_headers`: it takes the peer address only from the Envoy `source.address` attribute,
  never from a client header such as `x-forwarded-for`. It removes every `x-oips-*` and
  `x-bowline-*` header with `HeaderMutation.remove_headers`. It reads `x-oips-*` headers only
  from a trusted peer, and it answers a repeated, malformed, or unknown advisory header from a
  trusted peer with `ImmediateResponse` status 400 and a fixed message.
* `request_trailers`: it removes the same reserved names from request trailers. Trailers end the
  request stream, so a body message after them is never placed.
* `request_body`: it sends a content-free `POST /v1/placement/decision` request. The request holds
  the workload identity, token estimates, and an optional stage. Prompt text, messages, tools,
  and raw credentials never leave the processor. A bearer key becomes `api_key_digest`
  (`sha256:` + lowercase hex SHA-256 of the bare key).

The adapter fails closed. A timeout, a busy processor, a non-200 status, a malformed or oversized
body, or any authority other than `enforced` leaves the request body unchanged. A rewrite replaces
only the value of the top-level `model`; every other byte of the body stays as the client sent it.

OIPS v1 responses carry `"authority": "advisory-only"`, so against a conformant engine the
adapter never changes the request. The adapter rewrites the top-level `model` only for an
engine-specific enforcement extension that is outside OIPS v1: HTTP 200, a valid `decision_id`,
`"authority": "enforced"`, and a non-empty `selected_model`.

Messages use the proto3 field names of `envoy.service.ext_proc.v3` as plain dictionaries, and
`bytes` fields hold Python `bytes`. `ImmediateResponse.body` is a `str`, because its proto type
differs between Envoy versions; the gRPC shim converts it. The core needs only the Python 3.9+
standard library. `serve()` runs an asynchronous `grpc.aio` server when `grpcio` and the generated
Envoy protobuf modules are installed. It listens on a loopback address, a `unix:` socket path, or
a TLS address.
"""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import ipaddress
import itertools
import json
import logging
import math
import os
import re
import socket
import ssl
import threading
import types
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

__all__ = [
    "AdvisoryHeaderRejected",
    "ExtProcStream",
    "OipsExtProcProcessor",
    "PlacementOutcome",
    "ProtocolError",
    "api_key_digest",
    "grpc_server_options",
    "make_servicer",
    "placement_request_errors",
    "request_from_proto",
    "response_to_proto",
    "serve",
    "serve_async",
]

LOGGER_NAME = "oips_envoy_ext_proc"
logger = logging.getLogger(LOGGER_NAME)

DEFAULT_PLACEMENT_URL = "http://127.0.0.1:8091/v1/placement/decision"
DEFAULT_AUTHORIZATION_ENV = "OIPS_PLACEMENT_AUTHORIZATION"
DEFAULT_TIMEOUT_S = 0.2
MAX_TIMEOUT_S = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024
MAX_REQUEST_BYTES = 64 * 1024
DEFAULT_MAX_IN_FLIGHT = 32
DEFAULT_OUTPUT_TOKENS = 256
DEFAULT_MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_MODEL_NAME_LENGTH = 256
DEFAULT_LISTEN_ADDRESS = "127.0.0.1:50051"
DEFAULT_MAX_WORKERS = 64
GRPC_MESSAGE_HEADROOM_BYTES = 1_048_576

EXT_PROC_NAMESPACE = "envoy.filters.http.ext_proc"
SOURCE_ADDRESS_ATTRIBUTE = "source.address"

ADVISORY_PREFIX = "x-oips-"
SCRUB_PREFIXES = ("x-oips-", "x-bowline-")

REJECT_STATUS = 400
REJECT_BODY = "Bad Request: invalid advisory header\n"
REJECT_DETAILS = "oips_advisory_header_rejected"

PATH_PROTOCOLS = {
    "/v1/chat/completions": "chat-completions",
    "/v1/responses": "responses",
    "/v1/embeddings": "embeddings",
}
PROTOCOL_ROUTES = {protocol: path for path, protocol in PATH_PROTOCOLS.items()}
ROUTING_SIGNALS = frozenset(
    (
        "exploration",
        "write",
        "test-passed",
        "test-failed",
        "tool-error",
        "no-progress",
        "critical-error",
        "context-pressure",
    )
)
TASK_CLASSES = frozenset(("mechanical", "heavy-lifting", "taste-sensitive", "judgment", "unclassified"))
WORKLOAD_HEADERS = {
    "x-oips-app": "app",
    "x-oips-team": "team",
    "x-oips-environment": "environment",
    "x-oips-cost-center": "cost_center",
    "x-oips-tags": "tags",
}
STAGE_HEADERS = {
    "x-oips-task-id": "task_id",
    "x-oips-step-id": "step_id",
    "x-oips-signals": "signals",
    "x-oips-context-tokens": "context_tokens",
}
REQUIRED_STAGE_HEADERS = ("x-oips-task-id", "x-oips-step-id", "x-oips-signals")

REQUEST_PHASES = (
    "request_headers",
    "response_headers",
    "request_body",
    "response_body",
    "request_trailers",
    "response_trailers",
)

_IDENTIFIER = re.compile(r"[A-Za-z0-9._-]{1,128}", re.ASCII)
_ROUTE = re.compile(r"/[A-Za-z0-9/._-]{0,127}", re.ASCII)
_DECIMAL = re.compile(r"0|[1-9][0-9]{0,19}", re.ASCII)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_PORT = re.compile(r"[0-9]{1,5}", re.ASCII)
_HEADER_UNSAFE = re.compile(r"[\x00-\x1f\x7f]")

_MAX_WALK_DEPTH = 32
_MAX_WALK_ITEMS = 100_000
_IGNORED_CONTENT_KEYS = frozenset(("role", "type", "id", "model", "cache_control"))

_REQUEST_KEYS = frozenset(
    ("schema_version", "workload", "protocol", "declared_task_class", "est_input_tokens", "est_output_tokens", "stage")
)
_REQUIRED_REQUEST_KEYS = ("schema_version", "workload", "protocol", "est_input_tokens", "est_output_tokens")
_WORKLOAD_KEYS = frozenset(("api_key_digest", "route", "app", "team", "environment", "cost_center", "tags"))
_STAGE_KEYS = frozenset(("route_id", "task_id", "step_id", "signals", "context_tokens"))
_REQUIRED_STAGE_KEYS = ("route_id", "task_id", "step_id", "signals")


class AdvisoryHeaderRejected(ValueError):
    """A trusted peer sent a repeated, malformed, or unknown `x-oips-*` header (Spec 01 §10.2).

    `reason` is a fixed code. It never holds a header name or value from the request.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ProtocolError(ValueError):
    """A `ProcessingRequest` that the processor cannot answer. The gRPC shim aborts the stream."""


class _Failure(Exception):
    """A fail-closed condition. `reason` is a short code that is safe to log."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class PlacementOutcome:
    """The result of one placement attempt. It never holds content or credentials."""

    applied: bool
    reason: str
    model: Optional[str] = None
    decision_id: Optional[str] = None
    authority: Optional[str] = None
    recommended_supply_id: Optional[str] = None


@dataclass
class ExtProcStream:
    """Per-stream state between the `request_headers` and `request_body` phases.

    It holds the digest of the client key, never the key itself.
    """

    phase: str = "start"
    trusted: bool = False
    protocol: Optional[str] = None
    workload: Optional[Dict[str, Any]] = None
    stage: Optional[Dict[str, Any]] = None
    removed_headers: Tuple[str, ...] = field(default=(), repr=False)
    skip_reason: Optional[str] = None
    outcome: Optional[PlacementOutcome] = None
    placement_request: Optional[Dict[str, Any]] = field(default=None, repr=False)


def api_key_digest(raw_key: str) -> str:
    """Return `sha256:` + the lowercase hex SHA-256 of the UTF-8 bytes of a bare key."""
    if not isinstance(raw_key, str) or not raw_key:
        raise ValueError("api key must be a non-empty string")
    return "sha256:" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _nullable_identifier(value: Any) -> bool:
    return value is None or (isinstance(value, str) and bool(_IDENTIFIER.fullmatch(value)))


def placement_request_errors(request: Any) -> List[str]:
    """Check `request` against `placement-decision.schema.json#/$defs/placementRequest`.

    Returns error strings; an empty list means valid. The check is stricter than the schema in
    one way: a number with a fraction part (for example `1.0`) never counts as an integer.
    """
    if not isinstance(request, dict):
        return ["$: not an object"]
    errors: List[str] = []
    errors += ["$: unknown field" for key in request if key not in _REQUEST_KEYS]
    errors += ["$: missing %s" % key for key in _REQUIRED_REQUEST_KEYS if key not in request]
    if "schema_version" in request and not (_is_int(request["schema_version"]) and request["schema_version"] == 1):
        errors.append("$.schema_version: not 1")
    if "protocol" in request and request["protocol"] not in PROTOCOL_ROUTES:
        errors.append("$.protocol: not a protocol")
    if request.get("declared_task_class") is not None and request["declared_task_class"] not in TASK_CLASSES:
        errors.append("$.declared_task_class: not a task class")
    for key in ("est_input_tokens", "est_output_tokens"):
        if key in request and not (_is_int(request[key]) and request[key] >= 0):
            errors.append("$.%s: not a non-negative integer" % key)
    workload = request.get("workload")
    if "workload" in request:
        if not isinstance(workload, dict):
            errors.append("$.workload: not an object")
        else:
            errors += ["$.workload: unknown field" for key in workload if key not in _WORKLOAD_KEYS]
            digest = workload.get("api_key_digest")
            if digest is not None and not (isinstance(digest, str) and _DIGEST.fullmatch(digest)):
                errors.append("$.workload.api_key_digest: not a digest")
            route = workload.get("route")
            if route is not None and not (isinstance(route, str) and _ROUTE.fullmatch(route)):
                errors.append("$.workload.route: not a route")
            for key in ("app", "team", "environment", "cost_center"):
                if not _nullable_identifier(workload.get(key)):
                    errors.append("$.workload.%s: not an identifier" % key)
            if "tags" in workload:
                tags = workload["tags"]
                if (
                    not isinstance(tags, list)
                    or len(tags) > 16
                    or not all(isinstance(tag, str) and _IDENTIFIER.fullmatch(tag) for tag in tags)
                ):
                    errors.append("$.workload.tags: not a tag list")
    stage = request.get("stage")
    if stage is not None:
        if not isinstance(stage, dict):
            errors.append("$.stage: not an object")
        else:
            errors += ["$.stage: unknown field" for key in stage if key not in _STAGE_KEYS]
            errors += ["$.stage: missing %s" % key for key in _REQUIRED_STAGE_KEYS if key not in stage]
            for key in ("route_id", "task_id"):
                if key in stage and not (isinstance(stage[key], str) and _IDENTIFIER.fullmatch(stage[key])):
                    errors.append("$.stage.%s: not an identifier" % key)
            if "step_id" in stage and not (_is_int(stage["step_id"]) and stage["step_id"] >= 1):
                errors.append("$.stage.step_id: not a positive integer")
            signals = stage.get("signals")
            if "signals" in stage and (
                not isinstance(signals, list)
                or len(signals) > 32
                or not all(isinstance(signal, str) and signal in ROUTING_SIGNALS for signal in signals)
            ):
                errors.append("$.stage.signals: not a signal list")
            tokens = stage.get("context_tokens")
            if tokens is not None and not (_is_int(tokens) and tokens >= 0):
                errors.append("$.stage.context_tokens: not a non-negative integer")
    return errors


def _is_loopback_literal(host: str) -> bool:
    """Only IP literals count as loopback. A resolved name is not a validated boundary."""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _parse_trusted_peers(peers: Optional[Iterable[str]]) -> Tuple[Any, ...]:
    networks = []
    for peer in peers or ():
        text = str(peer).strip()
        if not text:
            continue
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            raise ValueError("trusted peer %r is not an IP address or network" % text) from None
    return tuple(networks)


def _parse_source_address(value: Any) -> Optional[Any]:
    """Parse the Envoy `source.address` attribute: `ip:port`, `[ipv6]:port`, or a bare IP.

    Anything else, for example a Unix socket path, gives None. An IPv4-mapped IPv6 address
    becomes its IPv4 address.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    host: Optional[str] = None
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            return None
        rest = text[end + 1 :]
        if rest and not (rest.startswith(":") and _PORT.fullmatch(rest[1:])):
            return None
        host = text[1:end]
    else:
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            candidate, separator, port = text.rpartition(":")
            if not separator or not _PORT.fullmatch(port) or ":" in candidate:
                return None
            host = candidate
        else:
            host = str(address)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_constant(_name: str) -> Any:
    raise ValueError("non-finite number")


_STRICT_DECODER = json.JSONDecoder(object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
_JSON_WHITESPACE = re.compile(r"[ \t\n\r]*")


def _strict_json_text(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)


def _strict_json(data: bytes) -> Any:
    return _strict_json_text(data.decode("utf-8"))


def _top_level_value_span(text: str, key: str) -> Optional[Tuple[int, int]]:
    """The `[start, end)` span of the value of `key` in the top-level JSON object `text`.

    Returns None when the object has no such key. Each top-level key and value is skipped with
    the C-accelerated decoder, so the cost is one extra parse and not a Python loop per byte.
    The caller has already checked that `text` is strict JSON without duplicate keys.
    """
    skip = _JSON_WHITESPACE.match
    index = skip(text, 0).end()
    if text[index : index + 1] != "{":
        raise ValueError("not a JSON object")
    index = skip(text, index + 1).end()
    if text[index : index + 1] == "}":
        return None
    while True:
        if text[index : index + 1] != '"':
            raise ValueError("expected an object key")
        name, index = _STRICT_DECODER.raw_decode(text, index)
        index = skip(text, index).end()
        if text[index : index + 1] != ":":
            raise ValueError("expected ':'")
        start = skip(text, index + 1).end()
        _, end = _STRICT_DECODER.raw_decode(text, start)
        if name == key:
            return start, end
        index = skip(text, end).end()
        separator = text[index : index + 1]
        if separator == "}":
            return None
        if separator != ",":
            raise ValueError("expected ',' or '}'")
        index = skip(text, index + 1).end()


def _scrub_names(entries: Sequence[Tuple[str, Optional[str]]]) -> List[str]:
    """The distinct reserved header names in `entries`, in first-seen order."""
    names: List[str] = []
    for name, _ in entries:
        if name.startswith(SCRUB_PREFIXES) and name not in names:
            names.append(name)
    return names


def _header_option(key: str, value: str) -> Dict[str, Any]:
    return {
        "header": {"key": key, "raw_value": value.encode("utf-8")},
        "append_action": "OVERWRITE_IF_EXISTS_OR_ADD",
    }


def _continue(phase: str, header_mutation: Optional[Dict[str, Any]] = None,
              body: Optional[bytes] = None, clear_route_cache: bool = False) -> Dict[str, Any]:
    common: Dict[str, Any] = {"status": "CONTINUE"}
    if header_mutation:
        common["header_mutation"] = header_mutation
    if body is not None:
        common["body_mutation"] = {"body": body}
    if clear_route_cache:
        common["clear_route_cache"] = True
    return {phase: {"response": common}}


def _reject_response() -> Dict[str, Any]:
    """The 400 answer to a bad advisory header. Every field is a constant."""
    return {
        "immediate_response": {
            "status": {"code": REJECT_STATUS},
            "headers": {"set_headers": [_header_option("content-type", "text/plain; charset=utf-8")]},
            "body": REJECT_BODY,
            "details": REJECT_DETAILS,
        }
    }


class _Exchange:
    """Shared state between `decide` and its HTTP worker thread."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.cancelled = False
        # The raw socket, kept here because `HTTPConnection.getresponse()` drops its own
        # reference when the response carries `Connection: close`.
        self.sock: Optional[socket.socket] = None
        self.status: Optional[int] = None
        self.body: Optional[bytes] = None
        self.failure: Optional[str] = None

    def cancel(self) -> None:
        with self.lock:
            self.cancelled = True
            sock = self.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class OipsExtProcProcessor:
    """Envoy `ext_proc` processor that asks an OIPS placement engine for a placement decision."""

    def __init__(
        self,
        placement_url: str = DEFAULT_PLACEMENT_URL,
        *,
        authorization_env: Optional[str] = DEFAULT_AUTHORIZATION_ENV,
        timeout: float = DEFAULT_TIMEOUT_S,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_in_flight: int = DEFAULT_MAX_IN_FLIGHT,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        trusted_peers: Optional[Iterable[str]] = None,
        allow_insecure_http: bool = False,
        stage_route_id: Optional[str] = None,
        default_output_tokens: int = DEFAULT_OUTPUT_TOKENS,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout):
            raise ValueError("timeout must be a finite number of seconds")
        if not 0 < timeout <= MAX_TIMEOUT_S:
            raise ValueError("timeout must be in (0, %g] seconds" % MAX_TIMEOUT_S)
        for name, value in (
            ("max_response_bytes", max_response_bytes),
            ("max_in_flight", max_in_flight),
            ("max_body_bytes", max_body_bytes),
        ):
            if not _is_int(value) or value < 1:
                raise ValueError("%s must be a positive integer" % name)
        if not _is_int(default_output_tokens) or default_output_tokens < 0:
            raise ValueError("default_output_tokens must be a non-negative integer")
        if stage_route_id is not None and not _IDENTIFIER.fullmatch(stage_route_id):
            raise ValueError("stage_route_id must match ^[A-Za-z0-9._-]{1,128}$")
        if authorization_env is not None and not authorization_env:
            raise ValueError("authorization_env must be a variable name or None")

        self.placement_url = placement_url
        self.authorization_env = authorization_env
        self.timeout = float(timeout)
        self.max_response_bytes = max_response_bytes
        self.max_in_flight = max_in_flight
        self.max_body_bytes = max_body_bytes
        self._in_flight = threading.BoundedSemaphore(max_in_flight)
        self.trusted_peers = _parse_trusted_peers(trusted_peers)
        self.allow_insecure_http = bool(allow_insecure_http)
        self.stage_route_id = stage_route_id
        self.default_output_tokens = default_output_tokens
        self._scheme, self._host, self._port, self._path = self._parse_url(placement_url, self.allow_insecure_http)
        self._ssl_context = ssl_context
        if self._scheme == "https" and self._ssl_context is None:
            self._ssl_context = ssl.create_default_context()

    @classmethod
    def from_env(cls, environ: Optional[Dict[str, str]] = None) -> "OipsExtProcProcessor":
        """Build a processor from `OIPS_*` environment variables. See README.md for the list."""
        env = os.environ if environ is None else environ
        peers = [p for p in env.get("OIPS_TRUSTED_PEERS", "").split(",") if p.strip()]
        authorization_env: Optional[str] = env.get("OIPS_PLACEMENT_AUTHORIZATION_ENV", DEFAULT_AUTHORIZATION_ENV)
        if authorization_env == "":
            authorization_env = None
        return cls(
            env.get("OIPS_PLACEMENT_URL", DEFAULT_PLACEMENT_URL),
            authorization_env=authorization_env,
            timeout=float(env.get("OIPS_PLACEMENT_TIMEOUT_S", DEFAULT_TIMEOUT_S)),
            max_response_bytes=int(env.get("OIPS_PLACEMENT_MAX_RESPONSE_BYTES", DEFAULT_MAX_RESPONSE_BYTES)),
            max_in_flight=int(env.get("OIPS_PLACEMENT_MAX_IN_FLIGHT", DEFAULT_MAX_IN_FLIGHT)),
            max_body_bytes=int(env.get("OIPS_EXT_PROC_MAX_BODY_BYTES", DEFAULT_MAX_BODY_BYTES)),
            trusted_peers=peers,
            allow_insecure_http=env.get("OIPS_ALLOW_INSECURE_HTTP", "").lower() in ("1", "true", "yes"),
            stage_route_id=env.get("OIPS_STAGE_ROUTE_ID") or None,
            default_output_tokens=int(env.get("OIPS_DEFAULT_OUTPUT_TOKENS", DEFAULT_OUTPUT_TOKENS)),
        )

    def __repr__(self) -> str:
        return "OipsExtProcProcessor(placement_url=%r, timeout=%r, trusted_peers=%d)" % (
            self.placement_url,
            self.timeout,
            len(self.trusted_peers),
        )

    # -- configuration -------------------------------------------------------

    @staticmethod
    def _parse_url(url: str, allow_insecure_http: bool) -> Tuple[str, str, int, str]:
        if not isinstance(url, str):
            raise ValueError("placement_url must be a string")
        try:
            parts = urllib.parse.urlsplit(url)
            port = parts.port
        except ValueError:
            raise ValueError("placement_url is not a valid URL") from None
        if parts.scheme not in ("http", "https"):
            raise ValueError("placement_url scheme must be http or https")
        if not parts.hostname:
            raise ValueError("placement_url has no host")
        if parts.username is not None or parts.password is not None:
            raise ValueError("placement_url must not carry credentials")
        if parts.query or parts.fragment:
            raise ValueError("placement_url must not carry a query or fragment")
        if parts.scheme == "http" and not _is_loopback_literal(parts.hostname) and not allow_insecure_http:
            raise ValueError(
                "placement_url uses cleartext http to a non-loopback host; use https or set allow_insecure_http"
            )
        if port is None:
            port = 443 if parts.scheme == "https" else 80
        return parts.scheme, parts.hostname, port, parts.path or "/"

    def _is_trusted(self, address: Optional[Any]) -> bool:
        if address is None or not self.trusted_peers:
            return False
        return any(address.version == network.version and address in network for network in self.trusted_peers)

    # -- stream driver ---------------------------------------------------------

    def new_stream(self) -> ExtProcStream:
        return ExtProcStream()

    def process(self, requests: Iterable[Dict[str, Any]]) -> Iterator[Dict[str, Any]]:
        """Answer one `ExternalProcessor.Process` stream: one response per request message.

        The stream ends after an `immediate_response`, because Envoy sends nothing more.
        """
        stream = self.new_stream()
        for request in requests:
            response = self.handle(stream, request)
            yield response
            if "immediate_response" in response:
                return

    def handle(self, stream: ExtProcStream, request: Dict[str, Any]) -> Dict[str, Any]:
        """Answer one `ProcessingRequest`. Raises `ProtocolError` for a request it cannot answer."""
        if not isinstance(request, dict):
            raise ProtocolError("processing request is not a mapping")
        phases = [phase for phase in REQUEST_PHASES if phase in request]
        if len(phases) != 1:
            raise ProtocolError("processing request must carry exactly one phase")
        phase = phases[0]
        message = request[phase]
        if not isinstance(message, dict):
            raise ProtocolError("processing request phase is not a mapping")
        if phase == "request_headers":
            return self._on_request_headers(stream, request, message)
        if phase == "request_body":
            return self._on_request_body(stream, message)
        if phase == "request_trailers":
            # An HTTP/2 client can send trailers. Envoy forwards them, so scrub them too.
            # Trailers end the request stream, so a later body is never placed.
            stream.phase = "done"
            names = _scrub_names(self._header_entries(message.get("trailers")))
            return {phase: {"header_mutation": {"remove_headers": names}}} if names else {phase: {}}
        # The recommended Envoy configuration skips these phases. Pass them through unchanged.
        return {phase: {}}

    # -- request_headers -------------------------------------------------------

    @staticmethod
    def _header_entries(header_map: Any) -> List[Tuple[str, Optional[str]]]:
        """(lowercase name, value) pairs of a `HeaderMap`. The value is None when it is not valid UTF-8."""
        entries = header_map.get("headers") if isinstance(header_map, dict) else None
        found: List[Tuple[str, Optional[str]]] = []
        for entry in entries if isinstance(entries, (list, tuple)) else ():
            if not isinstance(entry, dict):
                continue
            name = entry.get("key")
            if not isinstance(name, str) or not name:
                continue
            raw = entry.get("raw_value")
            text = entry.get("value")
            value: Optional[str]
            if isinstance(raw, (bytes, bytearray)) and raw:
                try:
                    value = bytes(raw).decode("utf-8")
                except UnicodeDecodeError:
                    value = None
            elif isinstance(text, str):
                value = text
            else:
                value = ""
            found.append((name.lower(), value))
        return found

    @staticmethod
    def _source_address(request: Dict[str, Any], message: Dict[str, Any]) -> Optional[Any]:
        """The downstream peer from the Envoy attribute `source.address`. Headers never count."""
        for container in (request.get("attributes"), message.get("attributes")):
            if not isinstance(container, dict):
                continue
            namespace = container.get(EXT_PROC_NAMESPACE)
            if isinstance(namespace, dict) and SOURCE_ADDRESS_ATTRIBUTE in namespace:
                return _parse_source_address(namespace[SOURCE_ADDRESS_ATTRIBUTE])
        return None

    def _on_request_headers(self, stream: ExtProcStream, request: Dict[str, Any],
                            message: Dict[str, Any]) -> Dict[str, Any]:
        if stream.phase != "start":
            raise ProtocolError("request_headers arrived twice")
        stream.phase = "headers"
        # Scrubbing comes first and has no error path that skips it (Spec 01 §10.1, §10.3).
        entries = self._header_entries(message.get("headers"))
        removed = _scrub_names(entries)
        stream.removed_headers = tuple(removed)
        mutation = {"remove_headers": list(removed)} if removed else None
        try:
            stream.trusted = self._is_trusted(self._source_address(request, message))
            advisory: Dict[str, str] = {}
            if stream.trusted:
                advisory = self._advisory_values([(n, v) for n, v in entries if n.startswith(ADVISORY_PREFIX)])
                workload_fields = self._workload_fields(advisory)
                stage = self._stage(advisory)
            else:
                workload_fields, stage = {}, None
            self._plan(stream, entries, bool(message.get("end_of_stream")), workload_fields, stage)
        except AdvisoryHeaderRejected as rejected:
            stream.phase = "rejected"
            stream.outcome = self._finish(PlacementOutcome(applied=False, reason="advisory-header-rejected"))
            logger.info("oips ext_proc rejected advisory header reason=%s", rejected.reason)
            return _reject_response()
        except Exception as error:  # noqa: BLE001 - any defect skips placement, never scrubbing
            logger.warning("oips ext_proc internal error type=%s", type(error).__name__)
            stream.skip_reason = "internal-error"
        return _continue("request_headers", mutation, clear_route_cache=bool(removed))

    def _plan(self, stream: ExtProcStream, entries: Sequence[Tuple[str, Optional[str]]], end_of_stream: bool,
              workload_fields: Dict[str, Any], stage: Optional[Dict[str, Any]]) -> None:
        """Decide whether the body phase sends a placement request, and keep its inputs."""
        pseudo = {name: value for name, value in entries if name in (":method", ":path")}
        path = (pseudo.get(":path") or "").split("?", 1)[0].split("#", 1)[0]
        protocol = PATH_PROTOCOLS.get(path)
        content_types = [value or "" for name, value in entries if name == "content-type"]
        media_type = content_types[0].split(";", 1)[0].strip().lower() if len(content_types) == 1 else ""
        if pseudo.get(":method") != "POST" or protocol is None:
            stream.skip_reason = "unsupported-route"
        elif media_type != "application/json":
            stream.skip_reason = "unsupported-content-type"
        elif end_of_stream:
            stream.skip_reason = "no-body"
        if stream.skip_reason is not None:
            return
        key = self._bearer_token(entries)
        workload: Dict[str, Any] = {
            "api_key_digest": api_key_digest(key) if key else None,
            "route": PROTOCOL_ROUTES[protocol],
            "app": None,
            "team": None,
            "environment": None,
            "cost_center": None,
            "tags": [],
        }
        workload.update(workload_fields)
        stream.protocol = protocol
        stream.workload = workload
        stream.stage = stage

    @staticmethod
    def _bearer_token(entries: Sequence[Tuple[str, Optional[str]]]) -> Optional[str]:
        values = [value for name, value in entries if name == "authorization"]
        if len(values) != 1 or not isinstance(values[0], str):
            return None
        scheme, _, token = values[0].strip().partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token:
            return None
        return token

    @staticmethod
    def _advisory_values(raw: Sequence[Tuple[str, Optional[str]]]) -> Dict[str, str]:
        advisory: Dict[str, str] = {}
        for name, value in raw:
            if name not in WORKLOAD_HEADERS and name not in STAGE_HEADERS:
                raise AdvisoryHeaderRejected("unknown-header")
            if name in advisory:
                raise AdvisoryHeaderRejected("repeated-header")
            if value is None:
                raise AdvisoryHeaderRejected("malformed-header")
            advisory[name] = value
        return advisory

    @staticmethod
    def _workload_fields(advisory: Dict[str, str]) -> Dict[str, Any]:
        fields: Dict[str, Any] = {}
        for header, name in WORKLOAD_HEADERS.items():
            if header not in advisory:
                continue
            value = advisory[header]
            if name == "tags":
                tags = [tag.strip() for tag in value.split(",")]
                if len(tags) > 16 or not all(_IDENTIFIER.fullmatch(tag) for tag in tags):
                    raise AdvisoryHeaderRejected("malformed-header")
                fields["tags"] = tags
            else:
                if not _IDENTIFIER.fullmatch(value):
                    raise AdvisoryHeaderRejected("malformed-header")
                fields[name] = value
        return fields

    def _stage(self, advisory: Dict[str, str]) -> Optional[Dict[str, Any]]:
        if not any(header in advisory for header in STAGE_HEADERS):
            return None
        if any(header not in advisory for header in REQUIRED_STAGE_HEADERS):
            raise AdvisoryHeaderRejected("incomplete-stage")
        if self.stage_route_id is None:
            raise AdvisoryHeaderRejected("stage-not-configured")
        task_id = advisory["x-oips-task-id"]
        if not _IDENTIFIER.fullmatch(task_id):
            raise AdvisoryHeaderRejected("malformed-header")
        step = advisory["x-oips-step-id"]
        if not _DECIMAL.fullmatch(step) or int(step) < 1:
            raise AdvisoryHeaderRejected("malformed-header")
        try:
            signals = _strict_json(advisory["x-oips-signals"].encode("utf-8"))
        except (ValueError, RecursionError):
            raise AdvisoryHeaderRejected("malformed-header") from None
        if (
            not isinstance(signals, list)
            or len(signals) > 32
            or not all(isinstance(signal, str) and signal in ROUTING_SIGNALS for signal in signals)
        ):
            raise AdvisoryHeaderRejected("malformed-header")
        stage: Dict[str, Any] = {
            "route_id": self.stage_route_id,
            "task_id": task_id,
            "step_id": int(step),
            "signals": signals,
        }
        if "x-oips-context-tokens" in advisory:
            tokens = advisory["x-oips-context-tokens"]
            if not _DECIMAL.fullmatch(tokens):
                raise AdvisoryHeaderRejected("malformed-header")
            stage["context_tokens"] = int(tokens)
        return stage

    # -- request_body ----------------------------------------------------------

    def _on_request_body(self, stream: ExtProcStream, message: Dict[str, Any]) -> Dict[str, Any]:
        untouched = _continue("request_body")
        if stream.phase != "headers":
            if stream.phase == "start":
                # Without the headers phase, nothing was scrubbed or checked. Never place.
                stream.phase = "body-skipped"
                stream.outcome = self._finish(PlacementOutcome(applied=False, reason="no-request-headers"))
            elif stream.phase == "done" and stream.outcome is None:
                stream.outcome = self._finish(PlacementOutcome(applied=False, reason="body-after-trailers"))
            return untouched
        if not message.get("end_of_stream"):
            # A partial body cannot be rewritten safely. Later chunks also pass unchanged.
            stream.phase = "body-skipped"
            stream.outcome = self._finish(PlacementOutcome(applied=False, reason="partial-body"))
            return untouched
        stream.phase = "body-done"
        if stream.skip_reason is not None or stream.protocol is None or stream.workload is None:
            stream.outcome = self._finish(PlacementOutcome(applied=False, reason=stream.skip_reason or "skipped"))
            return untouched
        body = message.get("body")
        if not isinstance(body, (bytes, bytearray)):
            stream.outcome = self._finish(PlacementOutcome(applied=False, reason="malformed-request-body"))
            return untouched
        if len(body) > self.max_body_bytes:
            stream.outcome = self._finish(PlacementOutcome(applied=False, reason="request-body-too-large"))
            return untouched
        text: Optional[str] = None
        try:
            text = bytes(body).decode("utf-8")
            document = _strict_json_text(text)
        except (UnicodeDecodeError, ValueError, RecursionError):
            document = None
        if not isinstance(document, dict):
            stream.outcome = self._finish(PlacementOutcome(applied=False, reason="malformed-request-body"))
            return untouched

        request: Dict[str, Any] = {
            "schema_version": 1,
            "workload": dict(stream.workload),
            "protocol": stream.protocol,
            "est_input_tokens": self._estimate_input_tokens(document),
            "est_output_tokens": self._estimate_output_tokens(document, stream.protocol),
        }
        if stream.stage is not None:
            request["stage"] = stream.stage
        stream.placement_request = request
        outcome = self.decide(request)
        stream.outcome = outcome
        if not outcome.applied or outcome.model is None:
            return untouched
        current = document.get("model")
        if not isinstance(current, str):
            stream.outcome = self._finish(
                PlacementOutcome(applied=False, reason="no-model-field", decision_id=outcome.decision_id,
                                 authority=outcome.authority)
            )
            return untouched
        if current == outcome.model:
            return untouched
        try:
            # Replace only the lexeme of the top-level `model` value. Every other byte, including
            # number lexemes that a float round trip would change, stays exactly as the client sent it.
            span = _top_level_value_span(text, "model") if text is not None else None
            if text is None or span is None or text[span[0]] != '"':
                raise ValueError("model value not found")
            replacement = json.dumps(outcome.model, ensure_ascii=True)
            rewritten = (text[: span[0]] + replacement + text[span[1] :]).encode("utf-8")
        except (ValueError, RecursionError):
            stream.outcome = self._finish(
                PlacementOutcome(applied=False, reason="rewrite-failed", decision_id=outcome.decision_id,
                                 authority=outcome.authority)
            )
            return untouched
        mutation = {"set_headers": [_header_option("content-length", str(len(rewritten)))]}
        return _continue("request_body", mutation, body=rewritten)

    @staticmethod
    def _estimate_input_tokens(document: Dict[str, Any]) -> int:
        """Estimate input tokens locally: four characters per token, plus pre-tokenized ints.

        The content stays in the processor. Only the resulting integer enters the request.
        """
        chars = 0
        tokens = 0
        stack: List[Tuple[Any, int, bool]] = [
            (document.get(key), 0, False) for key in ("messages", "input", "prompt", "instructions", "system")
        ]
        # `pushed` counts every entry that ever enters the stack, so a wide container cannot
        # grow the stack (or the work) past `_MAX_WALK_ITEMS`.
        pushed = len(stack)
        while stack:
            value, depth, in_list = stack.pop()
            if depth > _MAX_WALK_DEPTH:
                continue
            if isinstance(value, str):
                chars += len(value)
            elif isinstance(value, bool):
                continue
            elif isinstance(value, int) and in_list:
                tokens += 1
            elif isinstance(value, (list, tuple, dict)):
                budget = _MAX_WALK_ITEMS - pushed
                if budget <= 0:
                    continue
                if isinstance(value, dict):
                    children = (
                        (item, depth + 1, False) for key, item in value.items() if key not in _IGNORED_CONTENT_KEYS
                    )
                else:
                    children = ((item, depth + 1, True) for item in value)
                before = len(stack)
                stack.extend(itertools.islice(children, budget))
                pushed += len(stack) - before
        return tokens + (chars + 3) // 4

    def _estimate_output_tokens(self, document: Dict[str, Any], protocol: str) -> int:
        if protocol == "embeddings":
            return 0
        for key in ("max_tokens", "max_completion_tokens", "max_output_tokens"):
            value = document.get(key)
            if _is_int(value) and value >= 0:
                return value
        return self.default_output_tokens

    # -- transport -------------------------------------------------------------

    def _authorization(self) -> Union[str, None, _Failure]:
        if self.authorization_env is None:
            return None
        value = os.environ.get(self.authorization_env)
        if not value:
            return _Failure("authorization-missing")
        if _HEADER_UNSAFE.search(value):
            return _Failure("authorization-invalid")
        return value

    def _post(self, body: bytes, authorization: Optional[str]) -> Tuple[int, bytes]:
        """POST `body` within `self.timeout` seconds in total, including DNS, connect, and read.

        At most `self.max_in_flight` worker threads exist at once. A worker keeps its slot until
        it exits, also after a timeout, so a stuck engine cannot grow the thread count.
        """
        if not self._in_flight.acquire(blocking=False):
            raise _Failure("busy")
        exchange = _Exchange()
        try:
            worker = threading.Thread(
                target=self._run_exchange,
                args=(exchange, body, authorization),
                name="oips-placement",
                daemon=True,
            )
            worker.start()
        except BaseException:
            self._in_flight.release()
            raise
        worker.join(self.timeout)
        if worker.is_alive():
            exchange.cancel()
            raise _Failure("timeout")
        if exchange.failure is not None:
            raise _Failure(exchange.failure)
        if exchange.status is None or exchange.body is None:
            raise _Failure("network-error")
        return exchange.status, exchange.body

    def _run_exchange(self, exchange: _Exchange, body: bytes, authorization: Optional[str]) -> None:
        try:
            self._exchange(exchange, body, authorization)
        except Exception:  # noqa: BLE001 - any defect fails closed
            exchange.failure = "internal-error"
        finally:
            self._in_flight.release()

    def _exchange(self, exchange: _Exchange, body: bytes, authorization: Optional[str]) -> None:
        connection: Optional[http.client.HTTPConnection] = None
        response: Optional[http.client.HTTPResponse] = None
        sock: Optional[socket.socket] = None
        try:
            if self._scheme == "https":
                connection = http.client.HTTPSConnection(
                    self._host, self._port, timeout=self.timeout, context=self._ssl_context
                )
            else:
                connection = http.client.HTTPConnection(self._host, self._port, timeout=self.timeout)
            connection.connect()
            sock = connection.sock
            with exchange.lock:
                if exchange.cancelled:
                    return
                exchange.sock = sock
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "oips-envoy-ext-proc/1",
                "Connection": "close",
            }
            if authorization is not None:
                headers["Authorization"] = authorization
            connection.request("POST", self._path, body=body, headers=headers)
            response = connection.getresponse()
            declared_text = response.getheader("Content-Length")
            if declared_text is not None and response.getheader("Transfer-Encoding") is not None:
                # Conflicting framing (RFC 9112 §6.3): a smuggling signal, never a valid answer.
                exchange.failure = "malformed-response"
                return
            declared: Optional[int] = None
            if declared_text is not None:
                if not _DECIMAL.fullmatch(declared_text.strip()):
                    exchange.failure = "malformed-response"
                    return
                declared = int(declared_text)
                if declared > self.max_response_bytes:
                    exchange.failure = "response-too-large"
                    return
            payload = response.read(self.max_response_bytes + 1)
            if len(payload) > self.max_response_bytes:
                exchange.failure = "response-too-large"
                return
            if declared is not None and len(payload) != declared:
                exchange.failure = "truncated-response"
                return
            exchange.status = response.status
            exchange.body = payload
        except socket.timeout:
            exchange.failure = "timeout"
        except (OSError, http.client.HTTPException, ValueError):
            exchange.failure = "network-error"
        finally:
            if response is not None:
                response.close()
            if connection is not None:
                connection.close()
            if sock is not None:
                sock.close()

    # -- decision --------------------------------------------------------------

    def _evaluate(self, status: int, body: bytes) -> PlacementOutcome:
        if status != 200:
            return PlacementOutcome(applied=False, reason="http-status-%d" % status)
        try:
            document = _strict_json(body)
        except (UnicodeDecodeError, ValueError, RecursionError):
            return PlacementOutcome(applied=False, reason="malformed-response")
        if not isinstance(document, dict):
            return PlacementOutcome(applied=False, reason="malformed-response")
        decision_id = document.get("decision_id")
        if not isinstance(decision_id, str) or not _DIGEST.fullmatch(decision_id):
            return PlacementOutcome(applied=False, reason="invalid-decision-id")
        authority = document.get("authority")
        recommended = document.get("recommended_supply_id")
        recommended = recommended if isinstance(recommended, str) else None
        if authority == "advisory-only":
            return PlacementOutcome(
                applied=False,
                reason="advisory-only",
                decision_id=decision_id,
                authority=authority,
                recommended_supply_id=recommended,
            )
        if authority != "enforced":
            return PlacementOutcome(applied=False, reason="unexpected-authority", decision_id=decision_id)
        selected = document.get("selected_model")
        if (
            not isinstance(selected, str)
            or not selected
            or selected != selected.strip()
            or len(selected) > MAX_MODEL_NAME_LENGTH
            or _HEADER_UNSAFE.search(selected)
        ):
            return PlacementOutcome(
                applied=False, reason="invalid-selected-model", decision_id=decision_id, authority=authority
            )
        return PlacementOutcome(
            applied=True,
            reason="enforced",
            model=selected,
            decision_id=decision_id,
            authority=authority,
            recommended_supply_id=recommended,
        )

    def decide(self, request: Dict[str, Any]) -> PlacementOutcome:
        """Send one content-free placement request and evaluate the answer. Never raises."""
        try:
            if placement_request_errors(request):
                raise _Failure("invalid-placement-request")
            authorization = self._authorization()
            if isinstance(authorization, _Failure):
                raise authorization
            body = json.dumps(request, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
            if len(body) > MAX_REQUEST_BYTES:
                raise _Failure("request-too-large")
            status, payload = self._post(body, authorization)
            outcome = self._evaluate(status, payload)
        except _Failure as failure:
            outcome = PlacementOutcome(applied=False, reason=failure.reason)
        except Exception as error:  # noqa: BLE001 - any defect fails closed
            logger.warning("oips placement internal error type=%s", type(error).__name__)
            outcome = PlacementOutcome(applied=False, reason="internal-error")
        return self._finish(outcome)

    @staticmethod
    def _finish(outcome: PlacementOutcome) -> PlacementOutcome:
        logger.debug(
            "oips placement reason=%s applied=%s decision_id=%s",
            outcome.reason,
            outcome.applied,
            outcome.decision_id,
        )
        return outcome


# ---------------------------------------------------------------------------
# Optional gRPC shim. It needs `grpcio` and the generated Envoy protobuf modules
# (`envoy.service.ext_proc.v3`, `envoy.config.core.v3`, `envoy.type.v3`). The core above does not.
# ---------------------------------------------------------------------------

_TYPE_BYTES = 12  # google.protobuf.descriptor.FieldDescriptor.TYPE_BYTES


def load_envoy_modules() -> types.SimpleNamespace:
    """Import grpc and the Envoy ext_proc protobuf modules. Raises RuntimeError if one is missing."""
    try:
        import grpc  # type: ignore[import-not-found]
        from envoy.config.core.v3 import base_pb2 as core_pb  # type: ignore[import-not-found]
        from envoy.service.ext_proc.v3 import external_processor_pb2 as pb  # type: ignore[import-not-found]
        from envoy.service.ext_proc.v3 import external_processor_pb2_grpc as pb_grpc  # type: ignore[import-not-found]
        from envoy.type.v3 import http_status_pb2 as status_pb  # type: ignore[import-not-found]
        from google.protobuf import json_format  # type: ignore[import-not-found]
    except ImportError as error:
        raise RuntimeError("the gRPC server needs grpcio and the generated Envoy protobuf modules") from error
    return types.SimpleNamespace(
        grpc=grpc,
        pb=pb,
        pb_grpc=pb_grpc,
        core_pb=core_pb,
        status_pb=status_pb,
        struct_to_dict=json_format.MessageToDict,
    )


def request_from_proto(message: Any, struct_to_dict: Callable[[Any], Dict[str, Any]]) -> Dict[str, Any]:
    """Convert an Envoy `ProcessingRequest` message to the dictionary form that `handle` reads."""
    out: Dict[str, Any] = {}
    attributes = getattr(message, "attributes", None)
    if attributes:
        out["attributes"] = {str(key): struct_to_dict(value) for key, value in attributes.items()}
    phase = message.WhichOneof("request")
    if phase is None:
        return out
    inner = getattr(message, phase)
    entry: Dict[str, Any] = {}
    if phase in ("request_headers", "response_headers"):
        entry["headers"] = {
            "headers": [
                {"key": header.key, "value": header.value, "raw_value": bytes(header.raw_value)}
                for header in inner.headers.headers
            ]
        }
        entry["end_of_stream"] = bool(inner.end_of_stream)
        legacy = getattr(inner, "attributes", None)
        if legacy:
            entry["attributes"] = {str(key): struct_to_dict(value) for key, value in legacy.items()}
    elif phase in ("request_body", "response_body"):
        entry["body"] = bytes(inner.body)
        entry["end_of_stream"] = bool(inner.end_of_stream)
    elif phase in ("request_trailers", "response_trailers"):
        entry["trailers"] = {
            "headers": [
                {"key": header.key, "value": header.value, "raw_value": bytes(header.raw_value)}
                for header in inner.trailers.headers
            ]
        }
    out[phase] = entry
    return out


def _mutation_to_proto(mutation: Dict[str, Any], modules: types.SimpleNamespace) -> Any:
    core_pb = modules.core_pb
    options = [
        core_pb.HeaderValueOption(
            header=core_pb.HeaderValue(key=option["header"]["key"], raw_value=option["header"]["raw_value"]),
            append_action=getattr(core_pb.HeaderValueOption, option["append_action"]),
        )
        for option in mutation.get("set_headers", ())
    ]
    return modules.pb.HeaderMutation(set_headers=options, remove_headers=list(mutation.get("remove_headers", ())))


def _common_to_proto(common: Dict[str, Any], modules: types.SimpleNamespace) -> Any:
    pb = modules.pb
    kwargs: Dict[str, Any] = {"status": getattr(pb.CommonResponse, common.get("status", "CONTINUE"))}
    if common.get("header_mutation"):
        kwargs["header_mutation"] = _mutation_to_proto(common["header_mutation"], modules)
    if "body_mutation" in common:
        kwargs["body_mutation"] = pb.BodyMutation(body=common["body_mutation"]["body"])
    if common.get("clear_route_cache"):
        kwargs["clear_route_cache"] = True
    return pb.CommonResponse(**kwargs)


def _is_bytes_field(message_class: Any, name: str) -> bool:
    try:
        return message_class.DESCRIPTOR.fields_by_name[name].type == _TYPE_BYTES
    except (AttributeError, KeyError):
        return False


_PHASE_RESPONSE_TYPES = {
    "request_headers": "HeadersResponse",
    "response_headers": "HeadersResponse",
    "request_body": "BodyResponse",
    "response_body": "BodyResponse",
    "request_trailers": "TrailersResponse",
    "response_trailers": "TrailersResponse",
}


def response_to_proto(response: Dict[str, Any], modules: types.SimpleNamespace) -> Any:
    """Convert a dictionary from `handle` to an Envoy `ProcessingResponse` message."""
    pb = modules.pb
    if "immediate_response" in response:
        immediate = response["immediate_response"]
        body = immediate.get("body", "")
        # `ImmediateResponse.body` is `string` in older Envoy APIs and `bytes` in newer ones.
        kwargs: Dict[str, Any] = {
            "status": modules.status_pb.HttpStatus(code=immediate["status"]["code"]),
            "body": body.encode("utf-8") if _is_bytes_field(pb.ImmediateResponse, "body") else body,
        }
        if immediate.get("headers"):
            kwargs["headers"] = _mutation_to_proto(immediate["headers"], modules)
        if immediate.get("details"):
            kwargs["details"] = immediate["details"]
        return pb.ProcessingResponse(immediate_response=pb.ImmediateResponse(**kwargs))
    if len(response) != 1:
        raise ProtocolError("processing response must carry exactly one phase")
    (phase, inner), = response.items()
    message_class = getattr(pb, _PHASE_RESPONSE_TYPES[phase])
    if "response" in inner:
        message = message_class(response=_common_to_proto(inner["response"], modules))
    elif "header_mutation" in inner:
        message = message_class(header_mutation=_mutation_to_proto(inner["header_mutation"], modules))
    else:
        message = message_class()
    return pb.ProcessingResponse(**{phase: message})


def make_servicer(processor: OipsExtProcProcessor, modules: types.SimpleNamespace,
                  executor: Optional[Any] = None) -> Any:
    """Build an async `ExternalProcessorServicer` for `grpc.aio` that drives `processor` per stream.

    A stream that waits for Envoy's next message holds no thread. The body phase, which parses
    the body and blocks on the placement call, runs in `executor` (the loop default when None).
    """

    class OipsExternalProcessorServicer(modules.pb_grpc.ExternalProcessorServicer):  # type: ignore[misc]
        async def Process(self, request_iterator: Any, context: Any) -> Any:  # noqa: N802
            loop = asyncio.get_running_loop()
            stream = processor.new_stream()
            async for message in request_iterator:
                request = request_from_proto(message, modules.struct_to_dict)
                try:
                    if "request_body" in request:
                        response = await loop.run_in_executor(executor, processor.handle, stream, request)
                    else:
                        response = processor.handle(stream, request)
                except ProtocolError:
                    await context.abort(modules.grpc.StatusCode.INVALID_ARGUMENT, "unsupported processing request")
                    return
                yield response_to_proto(response, modules)
                if "immediate_response" in response:
                    return

    return OipsExternalProcessorServicer()


def grpc_server_options(processor: OipsExtProcProcessor) -> List[Tuple[str, int]]:
    """gRPC channel options whose message limits fit the largest body Envoy can buffer.

    The default gRPC limit is 4 MiB. Envoy's example buffer limit is 8 MiB, so without these
    options a large body fails gRPC framing before the processor can check its size.
    """
    limit = max(processor.max_body_bytes, DEFAULT_MAX_BODY_BYTES) + GRPC_MESSAGE_HEADROOM_BYTES
    return [("grpc.max_receive_message_length", limit), ("grpc.max_send_message_length", limit)]


def _listen_host(address: str) -> str:
    host = address.rsplit(":", 1)[0] if ":" in address else address
    return host[1:-1] if host.startswith("[") and host.endswith("]") else host


def _listener_kind(address: str, server_credentials: Any, allow_insecure_listener: bool) -> str:
    """Check a listen address. Returns "unix", "tls", or "tcp"; raises ValueError for a refused one.

    A `unix:` path is allowed because file permissions restrict who can connect. An abstract
    socket (`unix-abstract:`) has no permissions and counts as a non-loopback plaintext listener.
    """
    if not isinstance(address, str) or not address:
        raise ValueError("listen address must be a non-empty string")
    if address.startswith("unix:"):
        path = address[len("unix:") :]
        if path.startswith("//"):
            path = path[2:]
            if not path.startswith("/"):
                raise ValueError("a unix:// listen address needs an absolute path")
        if not path:
            raise ValueError("a unix listen address needs a socket path")
        return "unix"
    if server_credentials is not None:
        return "tls"
    if not _is_loopback_literal(_listen_host(address)) and not allow_insecure_listener:
        raise ValueError(
            "a plaintext listener needs a loopback address or a unix: socket path; pass server_credentials for TLS"
        )
    return "tcp"


async def serve_async(
    processor: Optional[OipsExtProcProcessor] = None,
    address: str = DEFAULT_LISTEN_ADDRESS,
    *,
    server_credentials: Any = None,
    allow_insecure_listener: bool = False,
    max_workers: int = DEFAULT_MAX_WORKERS,
    block: bool = True,
) -> Any:
    """Run the `grpc.aio` `ExternalProcessor` server in the running event loop.

    `max_workers` sizes the thread pool for body-phase work. Streams that wait for Envoy hold no
    thread. With `block=False` the started server is returned and the caller owns its shutdown.
    """
    from concurrent import futures

    if not _is_int(max_workers) or max_workers < 1:
        raise ValueError("max_workers must be a positive integer")
    kind = _listener_kind(address, server_credentials, allow_insecure_listener)
    modules = load_envoy_modules()
    processor = processor if processor is not None else OipsExtProcProcessor.from_env()
    if kind == "tcp" and processor.trusted_peers:
        logger.warning(
            "oips ext_proc trusts x-oips-* headers from source.address over a plaintext TCP listener; "
            "any local process can connect and set that attribute. Use a unix: socket path or mTLS."
        )
    executor = futures.ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="oips-ext-proc")
    server = modules.grpc.aio.server(options=grpc_server_options(processor))
    modules.pb_grpc.add_ExternalProcessorServicer_to_server(make_servicer(processor, modules, executor), server)
    if server_credentials is None:
        server.add_insecure_port(address)
    else:
        server.add_secure_port(address, server_credentials)
    await server.start()
    logger.info("oips ext_proc listening address=%s processor=%r", address, processor)
    if block:
        try:
            await server.wait_for_termination()
        finally:
            executor.shutdown(wait=False)
    return server


def serve(
    processor: Optional[OipsExtProcProcessor] = None,
    address: str = DEFAULT_LISTEN_ADDRESS,
    *,
    server_credentials: Any = None,
    allow_insecure_listener: bool = False,
    max_workers: int = DEFAULT_MAX_WORKERS,
) -> None:
    """Run the gRPC server until it terminates. Plaintext TCP needs a loopback IP literal.

    `address` is `host:port` or a `unix:` socket path. Use `serve_async` to embed the server in
    an existing event loop.
    """
    if not _is_int(max_workers) or max_workers < 1:
        raise ValueError("max_workers must be a positive integer")
    _listener_kind(address, server_credentials, allow_insecure_listener)
    asyncio.run(
        serve_async(
            processor,
            address,
            server_credentials=server_credentials,
            allow_insecure_listener=allow_insecure_listener,
            max_workers=max_workers,
            block=True,
        )
    )


if __name__ == "__main__":  # pragma: no cover - needs grpcio and the Envoy protobuf modules
    logging.basicConfig(level=os.environ.get("OIPS_LOG_LEVEL", "INFO"))
    serve(
        OipsExtProcProcessor.from_env(),
        os.environ.get("OIPS_EXT_PROC_LISTEN", DEFAULT_LISTEN_ADDRESS),
        allow_insecure_listener=os.environ.get("OIPS_EXT_PROC_ALLOW_INSECURE_LISTENER", "").lower()
        in ("1", "true", "yes"),
        max_workers=int(os.environ.get("OIPS_EXT_PROC_MAX_WORKERS", DEFAULT_MAX_WORKERS)),
    )
