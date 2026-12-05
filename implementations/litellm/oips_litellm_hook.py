# SPDX-License-Identifier: Apache-2.0
"""OIPS v1 placement hook for the LiteLLM proxy (non-normative integration example).

The hook implements the `gateway-integrator` side of OIPS Spec 01. Before each inference
call it sends a content-free `POST /v1/placement/decision` request to a placement engine:

* It removes `x-oips-*` and `x-bowline-*` headers that do not come from a trusted peer.
* It sends only a workload identity, token estimates, and optional stage signals. Prompt
  text, messages, tools, completions, and raw credentials never leave the gateway. A bearer
  key becomes `api_key_digest` (`sha256:` + lowercase hex SHA-256 of the bare key).
* It fails closed. A timeout, a network error, a non-200 status, a malformed or oversized
  body, or any authority other than `enforced` leaves the requested model unchanged.

OIPS v1 responses carry `"authority": "advisory-only"`, so against a conformant engine the
hook never changes the model. The hook rewrites `data["model"]` only for an engine-specific
enforcement extension: HTTP 200, a valid `decision_id`, `"authority": "enforced"`, and a
non-empty `selected_model`.

Standard library only. Python 3.9 or later. When LiteLLM is installed, the hook subclasses
`litellm.integrations.custom_logger.CustomLogger`; otherwise it uses a compatible base.
"""

from __future__ import annotations

import asyncio
import functools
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
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

try:  # pragma: no cover - exercised only when LiteLLM is installed
    from litellm.integrations.custom_logger import CustomLogger
except Exception:  # pragma: no cover - the fallback is the tested path

    class CustomLogger:  # type: ignore[no-redef]
        """Minimal stand-in for `litellm.integrations.custom_logger.CustomLogger`."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass


__all__ = [
    "AdvisoryHeaderRejected",
    "CustomLogger",
    "OipsPlacementHook",
    "PlacementOutcome",
    "api_key_digest",
    "proxy_handler_instance",
]

LOGGER_NAME = "oips_litellm_hook"
logger = logging.getLogger(LOGGER_NAME)

DEFAULT_PLACEMENT_URL = "http://127.0.0.1:8091/v1/placement/decision"
DEFAULT_AUTHORIZATION_ENV = "OIPS_PLACEMENT_AUTHORIZATION"
DEFAULT_TIMEOUT_S = 0.2
MAX_TIMEOUT_S = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024
MAX_REQUEST_BYTES = 64 * 1024
DEFAULT_MAX_IN_FLIGHT = 32
DEFAULT_OUTPUT_TOKENS = 256
MAX_MODEL_NAME_LENGTH = 256

ADVISORY_PREFIX = "x-oips-"
SCRUB_PREFIXES = ("x-oips-", "x-bowline-")

CALL_TYPE_PROTOCOLS = {
    "completion": "chat-completions",
    "acompletion": "chat-completions",
    "responses": "responses",
    "aresponses": "responses",
    "embedding": "embeddings",
    "embeddings": "embeddings",
    "aembedding": "embeddings",
}
PROTOCOL_ROUTES = {
    "chat-completions": "/v1/chat/completions",
    "responses": "/v1/responses",
    "embeddings": "/v1/embeddings",
}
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

_IDENTIFIER = re.compile(r"[A-Za-z0-9._-]{1,128}", re.ASCII)
_DECIMAL = re.compile(r"0|[1-9][0-9]{0,19}", re.ASCII)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_HEADER_UNSAFE = re.compile(r"[\x00-\x1f\x7f]")

_MAX_WALK_DEPTH = 32
_MAX_WALK_ITEMS = 100_000
_IGNORED_CONTENT_KEYS = frozenset(("role", "type", "id", "model", "cache_control"))


class AdvisoryHeaderRejected(ValueError):
    """A trusted peer sent a repeated, malformed, or unknown `x-oips-*` header (Spec 01 §10.2)."""


class UnsupportedCallType(ValueError):
    """The LiteLLM call type has no OIPS protocol."""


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


def api_key_digest(raw_key: str) -> str:
    """Return `sha256:` + the lowercase hex SHA-256 of the UTF-8 bytes of a bare key."""
    if not isinstance(raw_key, str) or not raw_key:
        raise ValueError("api key must be a non-empty string")
    return "sha256:" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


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


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_constant(_name: str) -> Any:
    raise ValueError("non-finite number")


def _strict_json(data: bytes) -> Any:
    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_constant,
    )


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


class OipsPlacementHook(CustomLogger):
    """LiteLLM pre-call hook that asks an OIPS placement engine for a placement decision."""

    def __init__(
        self,
        placement_url: str = DEFAULT_PLACEMENT_URL,
        *,
        authorization_env: Optional[str] = DEFAULT_AUTHORIZATION_ENV,
        timeout: float = DEFAULT_TIMEOUT_S,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        trusted_peers: Optional[Iterable[str]] = None,
        allow_insecure_http: bool = False,
        stage_route_id: Optional[str] = None,
        default_output_tokens: int = DEFAULT_OUTPUT_TOKENS,
        ssl_context: Optional[ssl.SSLContext] = None,
        max_in_flight: int = DEFAULT_MAX_IN_FLIGHT,
    ) -> None:
        super().__init__()
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout):
            raise ValueError("timeout must be a finite number of seconds")
        if not 0 < timeout <= MAX_TIMEOUT_S:
            raise ValueError("timeout must be in (0, %g] seconds" % MAX_TIMEOUT_S)
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes < 1:
            raise ValueError("max_response_bytes must be a positive integer")
        if isinstance(max_in_flight, bool) or not isinstance(max_in_flight, int) or max_in_flight < 1:
            raise ValueError("max_in_flight must be a positive integer")
        if (
            isinstance(default_output_tokens, bool)
            or not isinstance(default_output_tokens, int)
            or default_output_tokens < 0
        ):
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
    def from_env(cls, environ: Optional[Dict[str, str]] = None) -> "OipsPlacementHook":
        """Build a hook from `OIPS_*` environment variables. See README.md for the list."""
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
            trusted_peers=peers,
            allow_insecure_http=env.get("OIPS_ALLOW_INSECURE_HTTP", "").lower() in ("1", "true", "yes"),
            stage_route_id=env.get("OIPS_STAGE_ROUTE_ID") or None,
            default_output_tokens=int(env.get("OIPS_DEFAULT_OUTPUT_TOKENS", DEFAULT_OUTPUT_TOKENS)),
            max_in_flight=int(env.get("OIPS_PLACEMENT_MAX_IN_FLIGHT", DEFAULT_MAX_IN_FLIGHT)),
        )

    def __repr__(self) -> str:
        return "OipsPlacementHook(placement_url=%r, timeout=%r, trusted_peers=%d)" % (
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

    def _is_trusted(self, peer: Optional[str]) -> bool:
        if not peer or not self.trusted_peers:
            return False
        try:
            address = ipaddress.ip_address(str(peer).strip())
        except ValueError:
            return False
        return any(address.version == network.version and address in network for network in self.trusted_peers)

    # -- request headers -------------------------------------------------------

    @staticmethod
    def _header_dicts(data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Every header mapping in `data` that LiteLLM can read or forward."""
        found: List[Dict[str, Any]] = []
        for container_name in ("proxy_server_request", "metadata", "litellm_metadata"):
            container = data.get(container_name)
            if isinstance(container, dict) and isinstance(container.get("headers"), dict):
                found.append(container["headers"])
        for name in ("extra_headers", "headers"):
            if isinstance(data.get(name), dict):
                found.append(data[name])
        return found

    @classmethod
    def _client_headers(cls, data: Dict[str, Any]) -> Dict[str, Any]:
        """The client request headers: the first LiteLLM container that holds them."""
        for container_name in ("proxy_server_request", "metadata", "litellm_metadata"):
            container = data.get(container_name)
            if isinstance(container, dict) and isinstance(container.get("headers"), dict):
                return container["headers"]
        return {}

    @classmethod
    def _scrub(cls, data: Dict[str, Any]) -> None:
        """Remove every reserved advisory header so none reaches the upstream (Spec 01 §10.3)."""
        for headers in cls._header_dicts(data):
            for name in [n for n in headers if isinstance(n, str) and n.lower().startswith(SCRUB_PREFIXES)]:
                del headers[name]

    @staticmethod
    def _peer_address(data: Dict[str, Any]) -> Optional[str]:
        """The proxy-internal peer address. A client can set `data["metadata"]`, so it never counts."""
        container = data.get("litellm_metadata")
        if isinstance(container, dict):
            peer = container.get("requester_ip_address")
            if isinstance(peer, str) and peer:
                return peer
        return None

    def raw_api_key(self, user_api_key_dict: Any, data: Dict[str, Any]) -> Optional[str]:
        """Return the bare client key, or None. Override to read it from another source.

        The default reads the client `Authorization: Bearer <key>` header. It does not use the
        proxy auth object, because that object can hold a key that the proxy already hashed.
        """
        return self._bearer_token(data)

    @classmethod
    def _bearer_token(cls, data: Dict[str, Any]) -> Optional[str]:
        values = [v for n, v in cls._client_headers(data).items() if isinstance(n, str) and n.lower() == "authorization"]
        if len(values) != 1:
            return None
        value = values[0]
        if isinstance(value, (list, tuple)):
            if len(value) != 1:
                return None
            value = value[0]
        if not isinstance(value, str):
            return None
        scheme, _, token = value.strip().partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token:
            return None
        return token

    # -- placement request -----------------------------------------------------

    def build_placement_request(
        self,
        data: Dict[str, Any],
        call_type: str,
        *,
        peer_address: Optional[str] = None,
        api_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Build the content-free placement request and scrub advisory headers in `data`.

        Raises `UnsupportedCallType` for a call type without an OIPS protocol and
        `AdvisoryHeaderRejected` for a bad advisory header from a trusted peer.
        """
        protocol = CALL_TYPE_PROTOCOLS.get(call_type)
        if protocol is None:
            self._scrub(data)
            raise UnsupportedCallType("call type has no OIPS protocol")
        peer = peer_address if peer_address is not None else self._peer_address(data)
        trusted = self._is_trusted(peer)
        raw_advisory: List[Tuple[str, Any]] = []
        if trusted:
            raw_advisory = [
                (name.lower(), value)
                for name, value in self._client_headers(data).items()
                if isinstance(name, str) and name.lower().startswith(ADVISORY_PREFIX)
            ]
        key = api_key if api_key is not None else self._bearer_token(data)
        self._scrub(data)
        advisory = self._advisory_values(raw_advisory)

        workload: Dict[str, Any] = {
            "api_key_digest": api_key_digest(key) if key else None,
            "route": PROTOCOL_ROUTES[protocol],
            "app": None,
            "team": None,
            "environment": None,
            "cost_center": None,
            "tags": [],
        }
        for header, field in WORKLOAD_HEADERS.items():
            if header not in advisory:
                continue
            value = advisory[header]
            if field == "tags":
                tags = [tag.strip() for tag in value.split(",")]
                if len(tags) > 16 or not all(_IDENTIFIER.fullmatch(tag) for tag in tags):
                    raise AdvisoryHeaderRejected("x-oips-tags header is malformed")
                workload["tags"] = tags
            else:
                if not _IDENTIFIER.fullmatch(value):
                    raise AdvisoryHeaderRejected("%s header is malformed" % header)
                workload[field] = value

        request: Dict[str, Any] = {
            "schema_version": 1,
            "workload": workload,
            "protocol": protocol,
            "est_input_tokens": self._estimate_input_tokens(data),
            "est_output_tokens": self._estimate_output_tokens(data, protocol),
        }
        stage = self._stage(advisory)
        if stage is not None:
            request["stage"] = stage
        return request

    @staticmethod
    def _advisory_values(raw: Sequence[Tuple[str, Any]]) -> Dict[str, str]:
        advisory: Dict[str, str] = {}
        for name, value in raw:
            if name not in WORKLOAD_HEADERS and name not in STAGE_HEADERS:
                raise AdvisoryHeaderRejected("unknown advisory header")
            if name in advisory:
                raise AdvisoryHeaderRejected("advisory header %s is repeated" % name)
            if isinstance(value, (list, tuple)):
                if len(value) != 1:
                    raise AdvisoryHeaderRejected("advisory header %s is repeated" % name)
                value = value[0]
            if not isinstance(value, str):
                raise AdvisoryHeaderRejected("advisory header %s is malformed" % name)
            advisory[name] = value
        return advisory

    def _stage(self, advisory: Dict[str, str]) -> Optional[Dict[str, Any]]:
        if not any(header in advisory for header in STAGE_HEADERS):
            return None
        if any(header not in advisory for header in REQUIRED_STAGE_HEADERS):
            raise AdvisoryHeaderRejected("stage headers are incomplete")
        if self.stage_route_id is None:
            raise AdvisoryHeaderRejected("stage headers arrived but no stage_route_id is configured")
        task_id = advisory["x-oips-task-id"]
        if not _IDENTIFIER.fullmatch(task_id):
            raise AdvisoryHeaderRejected("x-oips-task-id header is malformed")
        step = advisory["x-oips-step-id"]
        if not _DECIMAL.fullmatch(step) or int(step) < 1:
            raise AdvisoryHeaderRejected("x-oips-step-id header is malformed")
        try:
            signals = _strict_json(advisory["x-oips-signals"].encode("utf-8"))
        except ValueError:
            raise AdvisoryHeaderRejected("x-oips-signals header is not JSON") from None
        if (
            not isinstance(signals, list)
            or len(signals) > 32
            or not all(isinstance(signal, str) and signal in ROUTING_SIGNALS for signal in signals)
        ):
            raise AdvisoryHeaderRejected("x-oips-signals header is not a canonical signal list")
        stage: Dict[str, Any] = {
            "route_id": self.stage_route_id,
            "task_id": task_id,
            "step_id": int(step),
            "signals": signals,
        }
        if "x-oips-context-tokens" in advisory:
            tokens = advisory["x-oips-context-tokens"]
            if not _DECIMAL.fullmatch(tokens):
                raise AdvisoryHeaderRejected("x-oips-context-tokens header is malformed")
            stage["context_tokens"] = int(tokens)
        return stage

    @staticmethod
    def _estimate_input_tokens(data: Dict[str, Any]) -> int:
        """Estimate input tokens locally: four characters per token, plus pre-tokenized ints.

        The content stays in the gateway. Only the resulting integer enters the request.
        """
        chars = 0
        tokens = 0
        stack: List[Tuple[Any, int, bool]] = [
            (data.get(key), 0, False) for key in ("messages", "input", "prompt", "instructions", "system")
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

    def _estimate_output_tokens(self, data: Dict[str, Any], protocol: str) -> int:
        if protocol == "embeddings":
            return 0
        for key in ("max_tokens", "max_completion_tokens", "max_output_tokens"):
            value = data.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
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
                "User-Agent": "oips-litellm-hook/1",
                "Connection": "close",
            }
            if authorization is not None:
                headers["Authorization"] = authorization
            connection.request("POST", self._path, body=body, headers=headers)
            response = connection.getresponse()
            declared_text = response.getheader("Content-Length")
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

    def decide(
        self,
        data: Dict[str, Any],
        call_type: str = "acompletion",
        *,
        peer_address: Optional[str] = None,
        api_key: Optional[str] = None,
    ) -> PlacementOutcome:
        """Run one placement attempt for a LiteLLM request body and apply it to `data`.

        Advisory headers in `data` are always scrubbed. `data["model"]` changes only for an
        enforced decision. Every other path leaves it unchanged. Raises
        `AdvisoryHeaderRejected` for a bad advisory header from a trusted peer.
        """
        try:
            request = self.build_placement_request(data, call_type, peer_address=peer_address, api_key=api_key)
        except UnsupportedCallType:
            return self._finish(PlacementOutcome(applied=False, reason="unsupported-call-type"))
        try:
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
        if outcome.applied and outcome.model is not None:
            data["model"] = outcome.model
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

    async def async_pre_call_hook(self, user_api_key_dict: Any, cache: Any, data: Dict[str, Any], call_type: str) -> Dict[str, Any]:
        """LiteLLM proxy pre-call hook. Runs `decide` off the event loop and returns `data`."""
        api_key = self.raw_api_key(user_api_key_dict, data)
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, functools.partial(self.decide, data, call_type, api_key=api_key))
        return data


proxy_handler_instance = OipsPlacementHook.from_env()
