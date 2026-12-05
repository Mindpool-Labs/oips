# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the OIPS LiteLLM placement hook. Standard library only.

Run from the repository root:

    python3 -m unittest discover -s implementations/litellm -v
"""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import http.server
import io
import json
import logging
import os
import socket
import sys
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO_ROOT / "conformance"))

import oips_conformance as oc  # noqa: E402
import oips_litellm_hook as hook_module  # noqa: E402
from oips_litellm_hook import (  # noqa: E402
    AdvisoryHeaderRejected,
    OipsPlacementHook,
    PlacementOutcome,
    api_key_digest,
)

VALIDATOR = oc.Validator.from_directory()
REQUEST_SCHEMA = "placement-decision.schema.json#/$defs/placementRequest"
RESPONSE_SCHEMA = "placement-decision.schema.json#/$defs/placementResponse"

RAW_KEY = "sk-test-RAW-KEY-7f3a9c1e5b2d4f60"
ENGINE_SECRET = "Bearer engine-SECRET-token-0d9e8f7a6b5c"
AUTH_ENV = "OIPS_TEST_PLACEMENT_AUTHORIZATION"
PROMPT_SENTINEL = "PROMPT-SENTINEL-do-not-leak-4b1e"
SYSTEM_SENTINEL = "SYSTEM-SENTINEL-do-not-leak-91ac"
TOOL_SENTINEL = "TOOL-SENTINEL-do-not-leak-c3d2"
COMPLETION_SENTINEL = "COMPLETION-SENTINEL-do-not-leak-77aa"

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
DIGEST_C = "sha256:" + "c" * 64


def advisory_response(**overrides: Any) -> Dict[str, Any]:
    body: Dict[str, Any] = {
        "schema_version": 1,
        "decision_id": DIGEST_A,
        "policy_digest": DIGEST_B,
        "registry_digest": DIGEST_C,
        "task_class": "mechanical",
        "floor": 0.5,
        "feasible_supply_ids": ["local-small", "hosted-large"],
        "recommended_supply_id": "local-small",
        "recommended_est_cost_usd": 0.0001,
        "unplaceable_reason": None,
        "stage_decision": None,
        "authority": "advisory-only",
    }
    body.update(overrides)
    return body


def enforced_response(**overrides: Any) -> Dict[str, Any]:
    body: Dict[str, Any] = {
        "decision_id": DIGEST_A,
        "authority": "enforced",
        "selected_model": "local-small",
    }
    body.update(overrides)
    return body


def chat_data(headers: Optional[Dict[str, Any]] = None, peer: Optional[str] = None,
              client_peer: Optional[str] = None, **extra: Any) -> Dict[str, Any]:
    """`peer` is the proxy-internal peer; `client_peer` is a client-supplied `metadata` value."""
    request_headers = {"authorization": "Bearer " + RAW_KEY, "content-type": "application/json"}
    request_headers.update(headers or {})
    metadata: Dict[str, Any] = {"headers": dict(request_headers)}
    if client_peer is not None:
        metadata["requester_ip_address"] = client_peer
    data: Dict[str, Any] = {
        "model": "requested-model",
        "messages": [
            {"role": "system", "content": SYSTEM_SENTINEL},
            {"role": "user", "content": [{"type": "text", "text": PROMPT_SENTINEL * 10}]},
            {"role": "assistant", "content": COMPLETION_SENTINEL},
        ],
        "tools": [{"type": "function", "function": {"name": TOOL_SENTINEL, "parameters": {}}}],
        "max_tokens": 64,
        "user": "end-user-" + PROMPT_SENTINEL,
        "metadata": metadata,
        "proxy_server_request": {
            "url": "http://gateway.local/v1/chat/completions",
            "method": "POST",
            "headers": dict(request_headers),
            "body": {"messages": [{"role": "user", "content": PROMPT_SENTINEL}]},
        },
    }
    if peer is not None:
        data["litellm_metadata"] = {"requester_ip_address": peer}
    data.update(extra)
    return data


def all_header_dicts(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    found = []
    for container in (data.get("proxy_server_request"), data.get("metadata")):
        if isinstance(container, dict) and isinstance(container.get("headers"), dict):
            found.append(container["headers"])
    return found


# ---------------------------------------------------------------------------
# Loopback mock placement engine
# ---------------------------------------------------------------------------


def loopback_bind_allowed() -> bool:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        probe.listen(1)
        return True
    except PermissionError:
        return False
    finally:
        probe.close()


LOOPBACK_BIND = loopback_bind_allowed()
CLOSED_PORT_URL = "http://127.0.0.1:1/v1/placement/decision"


class MockEngine:
    """A loopback HTTP engine whose behaviour each test sets through `respond`.

    It listens on 127.0.0.1. Where a sandbox forbids local listeners, it serves the same
    handler over a socket pair: the client and server HTTP stacks are unchanged.
    """

    def __init__(self) -> None:
        self.requests: List[Tuple[Dict[str, str], bytes]] = []
        self.respond: Callable[[http.server.BaseHTTPRequestHandler], None] = self.json_reply(200, advisory_response())
        engine = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                engine.requests.append(({k.lower(): v for k, v in self.headers.items()}, body))
                try:
                    engine.respond(self)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *args: Any) -> None:
                pass

        self.handler = Handler
        self.server: Optional[http.server.ThreadingHTTPServer] = None
        self.patcher: Any = None
        if LOOPBACK_BIND:
            self.transport = "tcp-loopback"
            self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            self.server.daemon_threads = True
            self.url = "http://127.0.0.1:%d/v1/placement/decision" % self.server.server_address[1]
            threading.Thread(target=self.server.serve_forever, daemon=True).start()
        else:
            self.transport = "socketpair"
            self.url = "http://127.0.0.1:8/v1/placement/decision"

            def connect(connection: Any) -> None:
                client, server_side = socket.socketpair()
                client.settimeout(connection.timeout)
                connection.sock = client
                threading.Thread(target=engine._serve_pair, args=(server_side,), daemon=True).start()

            self.patcher = mock.patch.object(http.client.HTTPConnection, "connect", connect)
            self.patcher.start()

    def _serve_pair(self, server_side: socket.socket) -> None:
        try:
            self.handler(server_side, ("127.0.0.1", 0), self)
        except OSError:
            pass
        finally:
            try:
                server_side.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            server_side.close()

    def close(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        if self.patcher is not None:
            self.patcher.stop()

    @staticmethod
    def raw_reply(status: int, body: bytes, content_type: str = "application/json", delay: float = 0.0,
                  send_length: bool = True) -> Callable[[http.server.BaseHTTPRequestHandler], None]:
        def respond(handler: http.server.BaseHTTPRequestHandler) -> None:
            if delay:
                time.sleep(delay)
            handler.send_response(status)
            handler.send_header("Content-Type", content_type)
            if send_length:
                handler.send_header("Content-Length", str(len(body)))
            else:
                handler.send_header("Connection", "close")
                handler.close_connection = True
            handler.end_headers()
            handler.wfile.write(body)
            handler.wfile.flush()

        return respond

    @classmethod
    def json_reply(cls, status: int, document: Any, delay: float = 0.0) -> Callable[[http.server.BaseHTTPRequestHandler], None]:
        return cls.raw_reply(status, json.dumps(document).encode("utf-8"), delay=delay)


class EngineTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = MockEngine()
        self.addCleanup(self.engine.close)
        patcher = mock.patch.dict(os.environ, {AUTH_ENV: ENGINE_SECRET})
        patcher.start()
        self.addCleanup(patcher.stop)

    def make_hook(self, **kwargs: Any) -> OipsPlacementHook:
        options: Dict[str, Any] = {"placement_url": self.engine.url, "authorization_env": AUTH_ENV}
        options.update(kwargs)
        return OipsPlacementHook(**options)

    def last_outbound(self) -> Tuple[Dict[str, str], Dict[str, Any], bytes]:
        self.assertTrue(self.engine.requests, "the engine received no request")
        headers, body = self.engine.requests[-1]
        return headers, json.loads(body.decode("utf-8")), body


# ---------------------------------------------------------------------------
# api_key_digest and raw key handling
# ---------------------------------------------------------------------------


class ApiKeyDigestTests(unittest.TestCase):
    def test_digest_matches_spec_form(self) -> None:
        expected = "sha256:" + hashlib.sha256(RAW_KEY.encode("utf-8")).hexdigest()
        self.assertEqual(api_key_digest(RAW_KEY), expected)
        self.assertRegex(api_key_digest(RAW_KEY), r"^sha256:[0-9a-f]{64}\Z")

    def test_digest_matches_conformance_reference(self) -> None:
        for key in (RAW_KEY, "abc", "kéy-unicode"):
            self.assertEqual(api_key_digest(key), oc.api_key_digest(key))

    def test_digest_rejects_empty_or_non_string(self) -> None:
        for bad in ("", None, b"bytes", 42):
            with self.assertRaises(ValueError):
                api_key_digest(bad)  # type: ignore[arg-type]

    def test_only_bearer_token_is_hashed_not_scheme(self) -> None:
        hook = OipsPlacementHook(placement_url="http://127.0.0.1:9/v1/placement/decision", authorization_env=None)
        request = hook.build_placement_request(chat_data(), "acompletion")
        self.assertEqual(request["workload"]["api_key_digest"], api_key_digest(RAW_KEY))
        self.assertNotEqual(request["workload"]["api_key_digest"], api_key_digest("Bearer " + RAW_KEY))

    def test_explicit_api_key_argument(self) -> None:
        hook = OipsPlacementHook(placement_url="http://127.0.0.1:9/v1/placement/decision", authorization_env=None)
        data = chat_data()
        for headers in all_header_dicts(data):
            headers.pop("authorization")
        request = hook.build_placement_request(data, "acompletion", api_key="explicit-key")
        self.assertEqual(request["workload"]["api_key_digest"], api_key_digest("explicit-key"))

    def test_no_credential_gives_null_digest(self) -> None:
        hook = OipsPlacementHook(placement_url="http://127.0.0.1:9/v1/placement/decision", authorization_env=None)
        data = chat_data()
        for headers in all_header_dicts(data):
            headers.pop("authorization")
        request = hook.build_placement_request(data, "acompletion")
        self.assertIsNone(request["workload"]["api_key_digest"])
        self.assertEqual(VALIDATOR.validate(request, REQUEST_SCHEMA), [])

    def test_non_bearer_authorization_is_not_hashed(self) -> None:
        hook = OipsPlacementHook(placement_url="http://127.0.0.1:9/v1/placement/decision", authorization_env=None)
        data = chat_data({"authorization": "Basic " + RAW_KEY})
        request = hook.build_placement_request(data, "acompletion")
        self.assertIsNone(request["workload"]["api_key_digest"])
        self.assertNotIn(RAW_KEY, json.dumps(request))


class ZeroLeakageTests(EngineTestCase):
    def test_outbound_body_has_no_raw_key_or_content(self) -> None:
        hook = self.make_hook()
        data = chat_data()
        hook.decide(data, "acompletion")
        headers, request, body = self.last_outbound()
        text = body.decode("utf-8")
        for forbidden in (RAW_KEY, PROMPT_SENTINEL, SYSTEM_SENTINEL, TOOL_SENTINEL, COMPLETION_SENTINEL,
                          "messages", "prompt", "tools", "authorization", "Bearer"):
            self.assertNotIn(forbidden, text)
        self.assertNotIn(RAW_KEY, json.dumps(headers))
        self.assertEqual(request["workload"]["api_key_digest"], api_key_digest(RAW_KEY))

    def test_engine_authorization_comes_from_env(self) -> None:
        hook = self.make_hook()
        hook.decide(chat_data(), "acompletion")
        headers, _, _ = self.last_outbound()
        self.assertEqual(headers["authorization"], ENGINE_SECRET)

    def test_engine_secret_never_logged_or_exposed(self) -> None:
        hook = self.make_hook()
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        logger = logging.getLogger(hook_module.LOGGER_NAME)
        old_level = logger.level
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        try:
            outcomes = [hook.decide(chat_data(), "acompletion")]
            self.engine.respond = MockEngine.raw_reply(500, b'{"error":"internal"}')
            outcomes.append(hook.decide(chat_data(), "acompletion"))
            self.engine.respond = MockEngine.raw_reply(200, b"{not json")
            outcomes.append(hook.decide(chat_data(), "acompletion"))
        finally:
            logger.removeHandler(handler)
            logger.setLevel(old_level)
        secret_token = ENGINE_SECRET.split(" ", 1)[1]
        exposed = stream.getvalue() + repr(hook) + str(vars(hook)) + "".join(repr(o) for o in outcomes)
        for forbidden in (secret_token, RAW_KEY, PROMPT_SENTINEL):
            self.assertNotIn(forbidden, exposed)

    def test_missing_engine_authorization_fails_closed_without_network(self) -> None:
        hook = self.make_hook()
        data = chat_data()
        with mock.patch.dict(os.environ, {}, clear=True):
            outcome = hook.decide(data, "acompletion")
        self.assertFalse(outcome.applied)
        self.assertEqual(outcome.reason, "authorization-missing")
        self.assertEqual(data["model"], "requested-model")
        self.assertEqual(self.engine.requests, [])

    def test_authorization_disabled_sends_no_header(self) -> None:
        hook = self.make_hook(authorization_env=None)
        hook.decide(chat_data(), "acompletion")
        headers, _, _ = self.last_outbound()
        self.assertNotIn("authorization", headers)


# ---------------------------------------------------------------------------
# Advisory header scrubbing
# ---------------------------------------------------------------------------


class HeaderScrubbingTests(unittest.TestCase):
    URL = "http://127.0.0.1:9/v1/placement/decision"

    def hook(self, **kwargs: Any) -> OipsPlacementHook:
        options: Dict[str, Any] = {"placement_url": self.URL, "authorization_env": None}
        options.update(kwargs)
        return OipsPlacementHook(**options)

    ADVISORY = {
        "X-OIPS-App": "billing",
        "x-oips-team": "payments",
        "x-oips-environment": "prod",
        "x-oips-cost-center": "cc-42",
        "x-oips-tags": "batch, nightly",
        "x-bowline-agent-signals": '["write"]',
        "X-Bowline-App": "spoofed",
    }

    def test_untrusted_peer_headers_are_removed_and_ignored(self) -> None:
        hook = self.hook(trusted_peers=["10.0.0.0/8"])
        data = chat_data(dict(self.ADVISORY), peer="203.0.113.7")
        request = hook.build_placement_request(data, "acompletion")
        workload = request["workload"]
        for field in ("app", "team", "environment", "cost_center"):
            self.assertIsNone(workload[field])
        self.assertEqual(workload["tags"], [])
        self.assertNotIn("stage", request)
        for headers in all_header_dicts(data):
            self.assertFalse([h for h in headers if h.lower().startswith(("x-oips-", "x-bowline-"))])
            self.assertIn("content-type", headers)

    def test_no_trusted_peers_configured_means_untrusted(self) -> None:
        hook = self.hook()
        data = chat_data(dict(self.ADVISORY), peer="127.0.0.1")
        request = hook.build_placement_request(data, "acompletion")
        self.assertIsNone(request["workload"]["app"])

    def test_missing_peer_address_is_untrusted(self) -> None:
        hook = self.hook(trusted_peers=["0.0.0.0/0"])
        data = chat_data(dict(self.ADVISORY))
        request = hook.build_placement_request(data, "acompletion")
        self.assertIsNone(request["workload"]["app"])

    def test_trusted_peer_headers_pass_into_workload(self) -> None:
        hook = self.hook(trusted_peers=["10.0.0.0/8", "::1"])
        data = chat_data(dict(self.ADVISORY), peer="10.1.2.3")
        request = hook.build_placement_request(data, "acompletion")
        workload = request["workload"]
        self.assertEqual(workload["app"], "billing")
        self.assertEqual(workload["team"], "payments")
        self.assertEqual(workload["environment"], "prod")
        self.assertEqual(workload["cost_center"], "cc-42")
        self.assertEqual(workload["tags"], ["batch", "nightly"])
        self.assertEqual(VALIDATOR.validate(request, REQUEST_SCHEMA), [])
        for headers in all_header_dicts(data):
            self.assertFalse([h for h in headers if h.lower().startswith(("x-oips-", "x-bowline-"))])

    def test_trusted_ipv6_peer(self) -> None:
        hook = self.hook(trusted_peers=["::1"])
        data = chat_data({"x-oips-app": "svc"}, peer="::1")
        self.assertEqual(hook.build_placement_request(data, "acompletion")["workload"]["app"], "svc")

    def test_explicit_peer_address_overrides_metadata(self) -> None:
        hook = self.hook(trusted_peers=["10.0.0.0/8"])
        data = chat_data({"x-oips-app": "svc"}, peer="10.0.0.1")
        request = hook.build_placement_request(data, "acompletion", peer_address="198.51.100.1")
        self.assertIsNone(request["workload"]["app"])

    def test_client_supplied_metadata_peer_is_never_trusted(self) -> None:
        hook = self.hook(trusted_peers=["10.0.0.0/8"])
        data = chat_data(dict(self.ADVISORY), client_peer="10.0.0.1")
        request = hook.build_placement_request(data, "acompletion")
        for field in ("app", "team", "environment", "cost_center"):
            self.assertIsNone(request["workload"][field])
        self.assertEqual(request["workload"]["tags"], [])
        for headers in all_header_dicts(data):
            self.assertFalse([h for h in headers if h.lower().startswith(("x-oips-", "x-bowline-"))])

    def test_client_metadata_peer_does_not_override_internal_peer(self) -> None:
        hook = self.hook(trusted_peers=["10.0.0.0/8"])
        data = chat_data({"x-oips-app": "svc"}, peer="203.0.113.9", client_peer="10.0.0.1")
        self.assertIsNone(hook.build_placement_request(data, "acompletion")["workload"]["app"])

    def test_explicit_trusted_peer_address_without_metadata(self) -> None:
        hook = self.hook(trusted_peers=["10.0.0.0/8"])
        data = chat_data({"x-oips-app": "svc"})
        request = hook.build_placement_request(data, "acompletion", peer_address="10.0.0.1")
        self.assertEqual(request["workload"]["app"], "svc")

    def test_unknown_header_message_omits_untrusted_name(self) -> None:
        hook = self.hook(trusted_peers=["10.0.0.0/8"])
        data = chat_data({"x-oips-EVIL-injected <script>": "1"}, peer="10.0.0.5")
        with self.assertRaises(AdvisoryHeaderRejected) as caught:
            hook.build_placement_request(data, "acompletion")
        self.assertEqual(str(caught.exception), "unknown advisory header")
        self.assertNotIn("evil", str(caught.exception).lower())

    def test_trusted_stage_headers_build_stage(self) -> None:
        hook = self.hook(trusted_peers=["10.0.0.0/8"], stage_route_id="coding-agent")
        data = chat_data({
            "x-oips-task-id": "task-1",
            "x-oips-step-id": "3",
            "x-oips-signals": '["write","test-passed"]',
            "x-oips-context-tokens": "1200",
        }, peer="10.0.0.5")
        request = hook.build_placement_request(data, "acompletion")
        self.assertEqual(request["stage"], {
            "route_id": "coding-agent",
            "task_id": "task-1",
            "step_id": 3,
            "signals": ["write", "test-passed"],
            "context_tokens": 1200,
        })
        self.assertEqual(VALIDATOR.validate(request, REQUEST_SCHEMA), [])

    def test_trusted_malformed_headers_are_rejected(self) -> None:
        hook = self.hook(trusted_peers=["10.0.0.0/8"], stage_route_id="coding-agent")
        bad_cases = [
            {"x-oips-app": "has space"},
            {"x-oips-unknown": "x"},
            {"x-oips-tags": ",".join("t%d" % i for i in range(17))},
            {"x-oips-tags": "ok,,bad"},
            {"x-oips-task-id": "t", "x-oips-step-id": "1"},
            {"x-oips-task-id": "t", "x-oips-step-id": "0", "x-oips-signals": "[]"},
            {"x-oips-task-id": "t", "x-oips-step-id": "01", "x-oips-signals": "[]"},
            {"x-oips-task-id": "t", "x-oips-step-id": "1", "x-oips-signals": '["bogus"]'},
            {"x-oips-task-id": "t", "x-oips-step-id": "1", "x-oips-signals": "not-json"},
            {"x-oips-task-id": "t", "x-oips-step-id": "1", "x-oips-signals": "[]", "x-oips-context-tokens": "-1"},
            {"x-oips-app": ["a", "b"]},
            {"x-oips-app": "a", "X-OIPS-APP": "b"},
        ]
        for headers in bad_cases:
            with self.subTest(headers=headers):
                data = chat_data(headers, peer="10.0.0.5")
                with self.assertRaises(AdvisoryHeaderRejected):
                    hook.build_placement_request(data, "acompletion")
                for found in all_header_dicts(data):
                    self.assertFalse([h for h in found if h.lower().startswith("x-oips-")])

    def test_stage_headers_without_configured_route_id_are_rejected(self) -> None:
        hook = self.hook(trusted_peers=["10.0.0.0/8"])
        data = chat_data({"x-oips-task-id": "t", "x-oips-step-id": "1", "x-oips-signals": "[]"}, peer="10.0.0.5")
        with self.assertRaises(AdvisoryHeaderRejected):
            hook.build_placement_request(data, "acompletion")

    def test_untrusted_malformed_headers_are_dropped_not_rejected(self) -> None:
        hook = self.hook(trusted_peers=["10.0.0.0/8"])
        data = chat_data({"x-oips-unknown": "x", "x-oips-app": "bad value"}, peer="192.0.2.1")
        request = hook.build_placement_request(data, "acompletion")
        self.assertIsNone(request["workload"]["app"])

    def test_extra_headers_from_body_are_scrubbed(self) -> None:
        hook = self.hook(trusted_peers=["10.0.0.0/8"])
        data = chat_data({"x-oips-app": "svc"}, peer="10.0.0.5",
                         extra_headers={"x-oips-team": "spoof", "x-bowline-app": "spoof", "x-keep": "1"})
        request = hook.build_placement_request(data, "acompletion")
        self.assertIsNone(request["workload"]["team"])
        self.assertEqual(data["extra_headers"], {"x-keep": "1"})

    def test_invalid_trusted_peer_config_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.hook(trusted_peers=["not-an-ip"])


# ---------------------------------------------------------------------------
# Outbound request shape and schema conformance
# ---------------------------------------------------------------------------


class PlacementRequestSchemaTests(unittest.TestCase):
    URL = "http://127.0.0.1:9/v1/placement/decision"

    def hook(self, **kwargs: Any) -> OipsPlacementHook:
        options: Dict[str, Any] = {"placement_url": self.URL, "authorization_env": None}
        options.update(kwargs)
        return OipsPlacementHook(**options)

    def test_chat_request_validates_against_schema(self) -> None:
        request = self.hook().build_placement_request(chat_data(), "acompletion")
        self.assertEqual(VALIDATOR.validate(request, REQUEST_SCHEMA), [])
        self.assertEqual(request["schema_version"], 1)
        self.assertEqual(request["protocol"], "chat-completions")
        self.assertEqual(request["workload"]["route"], "/v1/chat/completions")
        self.assertEqual(request["est_output_tokens"], 64)
        self.assertGreater(request["est_input_tokens"], 0)
        self.assertEqual(set(request), {"schema_version", "workload", "protocol", "est_input_tokens", "est_output_tokens"})

    def test_protocol_mapping_for_call_types(self) -> None:
        cases = {
            "completion": ("chat-completions", "/v1/chat/completions"),
            "acompletion": ("chat-completions", "/v1/chat/completions"),
            "responses": ("responses", "/v1/responses"),
            "aresponses": ("responses", "/v1/responses"),
            "embeddings": ("embeddings", "/v1/embeddings"),
            "aembedding": ("embeddings", "/v1/embeddings"),
        }
        for call_type, (protocol, route) in cases.items():
            with self.subTest(call_type=call_type):
                data = {"model": "m", "input": ["alpha beta", "gamma"], "metadata": {}}
                request = self.hook().build_placement_request(data, call_type)
                self.assertEqual(request["protocol"], protocol)
                self.assertEqual(request["workload"]["route"], route)
                self.assertEqual(VALIDATOR.validate(request, REQUEST_SCHEMA), [])

    def test_embeddings_have_zero_output_estimate(self) -> None:
        request = self.hook().build_placement_request({"model": "m", "input": [1, 2, 3, 4]}, "aembedding")
        self.assertEqual(request["est_output_tokens"], 0)
        self.assertEqual(request["est_input_tokens"], 4)

    def test_output_estimate_defaults_and_ignores_bad_values(self) -> None:
        hook = self.hook(default_output_tokens=321)
        for value in (None, -5, True, "100", 1.5):
            with self.subTest(value=value):
                data = {"model": "m", "messages": [], "max_tokens": value}
                self.assertEqual(hook.build_placement_request(data, "acompletion")["est_output_tokens"], 321)
        data = {"model": "m", "messages": [], "max_completion_tokens": 77}
        self.assertEqual(hook.build_placement_request(data, "acompletion")["est_output_tokens"], 77)

    def test_unsupported_call_type_is_skipped(self) -> None:
        hook = self.hook()
        data = {"model": "requested-model", "prompt": "x"}
        outcome = hook.decide(data, "image_generation")
        self.assertFalse(outcome.applied)
        self.assertEqual(outcome.reason, "unsupported-call-type")
        self.assertEqual(data["model"], "requested-model")

    def test_outbound_matches_schema_with_and_without_stage(self) -> None:
        hook = self.hook(trusted_peers=["127.0.0.1"], stage_route_id="r1")
        plain = hook.build_placement_request(chat_data(), "acompletion")
        staged = hook.build_placement_request(chat_data({
            "x-oips-task-id": "task", "x-oips-step-id": "1", "x-oips-signals": "[]",
        }, peer="127.0.0.1"), "acompletion")
        for request in (plain, staged):
            self.assertEqual(VALIDATOR.validate(request, REQUEST_SCHEMA), [])
            # The request must not also validate as a response: oneOf stays unambiguous.
            self.assertEqual(VALIDATOR.validate(request, "placement-decision.schema.json"), [])

    def test_wide_list_does_not_grow_walk_past_item_limit(self) -> None:
        class CountingList(list):
            pulled = 0

            def __iter__(self):  # type: ignore[override]
                for item in list.__iter__(self):
                    CountingList.pulled += 1
                    yield item

        wide = CountingList(range(10_000))
        with mock.patch.object(hook_module, "_MAX_WALK_ITEMS", 50):
            estimate = self.hook().build_placement_request({"model": "m", "input": wide}, "aembedding")
        self.assertLessEqual(CountingList.pulled, 50)
        self.assertLessEqual(estimate["est_input_tokens"], 50)

    def test_wide_dict_does_not_grow_walk_past_item_limit(self) -> None:
        class CountingDict(dict):
            pulled = 0

            def items(self):  # type: ignore[override]
                for pair in dict.items(self):
                    CountingDict.pulled += 1
                    yield pair

        wide = CountingDict(("k%d" % i, "abcd") for i in range(10_000))
        with mock.patch.object(hook_module, "_MAX_WALK_ITEMS", 50):
            estimate = self.hook().build_placement_request({"model": "m", "messages": [wide]}, "acompletion")
        self.assertLessEqual(CountingDict.pulled, 50)
        self.assertLessEqual(estimate["est_input_tokens"], 50)

    def test_deep_branch_does_not_skip_sibling_fields(self) -> None:
        deep: Any = "hidden"
        for _ in range(hook_module._MAX_WALK_DEPTH + 10):
            deep = [deep]
        # The walk pops the deep branch before its siblings in both orders below.
        in_list = {"model": "m", "messages": [{"content": "x" * 400}, deep]}
        across_keys = {"model": "m", "messages": [{"content": "x" * 400}], "input": deep}
        for data in (in_list, across_keys):
            with self.subTest(keys=sorted(data)):
                self.assertEqual(self.hook().build_placement_request(data, "acompletion")["est_input_tokens"], 100)

    def test_mock_advisory_response_is_schema_valid(self) -> None:
        self.assertEqual(VALIDATOR.validate(advisory_response(), RESPONSE_SCHEMA), [])


class OutboundOverHttpSchemaTests(EngineTestCase):
    def test_wire_body_validates_against_schema(self) -> None:
        hook = self.make_hook(trusted_peers=["127.0.0.1"], stage_route_id="r1")
        hook.decide(chat_data(), "acompletion")
        hook.decide(chat_data({"x-oips-app": "svc", "x-oips-task-id": "t1", "x-oips-step-id": "2",
                               "x-oips-signals": '["tool-error"]'}, peer="127.0.0.1"), "acompletion")
        self.assertEqual(len(self.engine.requests), 2)
        for headers, body in self.engine.requests:
            document = oc.loads_strict(body.decode("utf-8"))
            self.assertEqual(VALIDATOR.validate(document, REQUEST_SCHEMA), [])
            self.assertTrue(headers["content-type"].startswith("application/json"))
        self.assertLessEqual(max(len(body) for _, body in self.engine.requests), 64 * 1024)


# ---------------------------------------------------------------------------
# Live loopback engine: decision handling and fail-closed behaviour
# ---------------------------------------------------------------------------


class DecisionTests(EngineTestCase):
    def assert_untouched(self, outcome: PlacementOutcome, data: Dict[str, Any], reason: str) -> None:
        self.assertFalse(outcome.applied)
        self.assertEqual(outcome.reason, reason)
        self.assertEqual(data["model"], "requested-model")

    def test_advisory_only_never_rewrites(self) -> None:
        data = chat_data()
        outcome = self.make_hook().decide(data, "acompletion")
        self.assert_untouched(outcome, data, "advisory-only")
        self.assertEqual(outcome.decision_id, DIGEST_A)
        self.assertEqual(outcome.authority, "advisory-only")
        self.assertEqual(outcome.recommended_supply_id, "local-small")

    def test_enforced_rewrites_model(self) -> None:
        self.engine.respond = MockEngine.json_reply(200, enforced_response())
        data = chat_data()
        outcome = self.make_hook().decide(data, "acompletion")
        self.assertTrue(outcome.applied)
        self.assertEqual(outcome.reason, "enforced")
        self.assertEqual(outcome.model, "local-small")
        self.assertEqual(data["model"], "local-small")

    def test_enforced_requires_valid_decision_id(self) -> None:
        for decision_id in (None, "", "sha256:" + "A" * 64, "sha256:" + "a" * 63, "sha256:" + "a" * 64 + "\n", 7):
            with self.subTest(decision_id=decision_id):
                body = enforced_response(decision_id=decision_id)
                if decision_id is None:
                    body.pop("decision_id")
                self.engine.respond = MockEngine.json_reply(200, body)
                data = chat_data()
                self.assert_untouched(self.make_hook().decide(data, "acompletion"), data, "invalid-decision-id")

    def test_enforced_requires_non_empty_selected_model(self) -> None:
        for selected in (None, "", "   ", 5, ["m"], "bad\nmodel", "x" * 257):
            with self.subTest(selected=selected):
                body = enforced_response(selected_model=selected)
                if selected is None:
                    body.pop("selected_model")
                self.engine.respond = MockEngine.json_reply(200, body)
                data = chat_data()
                self.assert_untouched(self.make_hook().decide(data, "acompletion"), data, "invalid-selected-model")

    def test_unknown_or_missing_authority_fails_closed(self) -> None:
        for authority in (None, "Enforced", "enforce", "", 1):
            with self.subTest(authority=authority):
                body = enforced_response(authority=authority)
                if authority is None:
                    body.pop("authority")
                self.engine.respond = MockEngine.json_reply(200, body)
                data = chat_data()
                self.assert_untouched(self.make_hook().decide(data, "acompletion"), data, "unexpected-authority")

    def test_enforced_body_with_non_200_status_fails_closed(self) -> None:
        for status in (201, 202, 203, 409, 503):
            with self.subTest(status=status):
                self.engine.respond = MockEngine.json_reply(status, enforced_response())
                data = chat_data()
                self.assert_untouched(self.make_hook().decide(data, "acompletion"), data, "http-status-%d" % status)

    def test_http_500_fails_closed(self) -> None:
        self.engine.respond = MockEngine.raw_reply(500, b'{"error":"internal"}')
        data = chat_data()
        self.assert_untouched(self.make_hook().decide(data, "acompletion"), data, "http-status-500")

    def test_redirect_is_not_followed(self) -> None:
        def respond(handler: http.server.BaseHTTPRequestHandler) -> None:
            handler.send_response(307)
            handler.send_header("Location", "http://127.0.0.1:9/elsewhere")
            handler.send_header("Content-Length", "0")
            handler.end_headers()

        self.engine.respond = respond
        data = chat_data()
        self.assert_untouched(self.make_hook().decide(data, "acompletion"), data, "http-status-307")
        self.assertEqual(len(self.engine.requests), 1)

    def test_malformed_json_fails_closed(self) -> None:
        bodies = [
            b"{not json",
            b"",
            b"[]",
            b'"string"',
            b'{"decision_id":"%s","authority":"enforced","selected_model":"a","selected_model":"b"}' % DIGEST_A.encode(),
            b'{"decision_id":"%s","authority":"enforced","selected_model":"a","x":NaN}' % DIGEST_A.encode(),
            b"\xff\xfe{}",
        ]
        for body in bodies:
            with self.subTest(body=body[:40]):
                self.engine.respond = MockEngine.raw_reply(200, body)
                data = chat_data()
                self.assert_untouched(self.make_hook().decide(data, "acompletion"), data, "malformed-response")

    def test_oversized_response_with_length_fails_closed(self) -> None:
        document = enforced_response(padding="p" * (64 * 1024))
        self.engine.respond = MockEngine.json_reply(200, document)
        data = chat_data()
        self.assert_untouched(self.make_hook().decide(data, "acompletion"), data, "response-too-large")

    def test_oversized_response_without_length_fails_closed(self) -> None:
        body = json.dumps(enforced_response(padding="p" * (64 * 1024))).encode("utf-8")
        self.engine.respond = MockEngine.raw_reply(200, body, send_length=False)
        data = chat_data()
        self.assert_untouched(self.make_hook().decide(data, "acompletion"), data, "response-too-large")

    def test_endless_response_stops_at_size_bound(self) -> None:
        def respond(handler: http.server.BaseHTTPRequestHandler) -> None:
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Connection", "close")
            handler.end_headers()
            chunk = b"p" * 16384
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                handler.wfile.write(chunk)
                handler.wfile.flush()
                time.sleep(0.001)

        self.engine.respond = respond
        data = chat_data()
        self.assert_untouched(self.make_hook(timeout=2.0).decide(data, "acompletion"), data, "response-too-large")

    def test_response_at_limit_is_accepted(self) -> None:
        base = json.dumps(enforced_response(padding="")).encode("utf-8")
        body = json.dumps(enforced_response(padding="p" * (64 * 1024 - len(base)))).encode("utf-8")
        self.assertEqual(len(body), 64 * 1024)
        self.engine.respond = MockEngine.raw_reply(200, body)
        data = chat_data()
        self.assertTrue(self.make_hook().decide(data, "acompletion").applied)

    def test_timeout_fails_closed_within_budget(self) -> None:
        self.engine.respond = MockEngine.json_reply(200, enforced_response(), delay=1.0)
        data = chat_data()
        hook = self.make_hook()
        self.assertEqual(hook.timeout, 0.2)
        started = time.monotonic()
        outcome = hook.decide(data, "acompletion")
        elapsed = time.monotonic() - started
        self.assert_untouched(outcome, data, "timeout")
        self.assertLess(elapsed, 0.6)

    def test_slow_drip_headers_fail_closed_within_budget(self) -> None:
        def respond(handler: http.server.BaseHTTPRequestHandler) -> None:
            for byte in b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n":
                handler.wfile.write(bytes([byte]))
                handler.wfile.flush()
                time.sleep(0.02)

        self.engine.respond = respond
        data = chat_data()
        started = time.monotonic()
        outcome = self.make_hook().decide(data, "acompletion")
        self.assert_untouched(outcome, data, "timeout")
        self.assertLess(time.monotonic() - started, 0.6)

    def test_truncated_response_fails_closed(self) -> None:
        body = json.dumps(enforced_response()).encode("utf-8")

        def respond(handler: http.server.BaseHTTPRequestHandler) -> None:
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(body) + 100))
            handler.send_header("Connection", "close")
            handler.close_connection = True
            handler.end_headers()
            handler.wfile.write(body)
            handler.wfile.flush()

        self.engine.respond = respond
        data = chat_data()
        self.assert_untouched(self.make_hook().decide(data, "acompletion"), data, "truncated-response")

    def test_malformed_content_length_fails_closed(self) -> None:
        body = json.dumps(enforced_response()).encode("utf-8")
        for declared in ("-1", "+%d" % len(body), "%d, %d" % (len(body), len(body)), "abc"):
            with self.subTest(declared=declared):
                def respond(handler: http.server.BaseHTTPRequestHandler, declared: str = declared) -> None:
                    handler.send_response(200)
                    handler.send_header("Content-Type", "application/json")
                    handler.send_header("Content-Length", declared)
                    handler.send_header("Connection", "close")
                    handler.close_connection = True
                    handler.end_headers()
                    handler.wfile.write(body)
                    handler.wfile.flush()

                self.engine.respond = respond
                data = chat_data()
                self.assert_untouched(self.make_hook().decide(data, "acompletion"), data, "malformed-response")

    def test_saturated_in_flight_slots_fail_closed_as_busy(self) -> None:
        release = threading.Event()
        started = threading.Semaphore(0)

        def stuck_exchange(exchange: Any, body: bytes, authorization: Optional[str]) -> None:
            started.release()
            release.wait(5.0)

        hook = self.make_hook(max_in_flight=2)
        try:
            with mock.patch.object(hook, "_exchange", side_effect=stuck_exchange):
                first = [hook.decide(chat_data(), "acompletion") for _ in range(2)]
                self.assertTrue(started.acquire(timeout=1.0) and started.acquire(timeout=1.0))
                data = chat_data()
                busy_started = time.monotonic()
                busy = hook.decide(data, "acompletion")
                busy_elapsed = time.monotonic() - busy_started
        finally:
            release.set()
        self.assertEqual([o.reason for o in first], ["timeout", "timeout"])
        self.assert_untouched(busy, data, "busy")
        self.assertLess(busy_elapsed, 0.1)
        self.assertEqual(self.engine.requests, [])
        deadline = time.monotonic() + 2.0
        outcome = hook.decide(chat_data(), "acompletion")
        while outcome.reason == "busy" and time.monotonic() < deadline:
            time.sleep(0.02)
            outcome = hook.decide(chat_data(), "acompletion")
        self.assertEqual(outcome.reason, "advisory-only")

    def test_in_flight_slot_released_after_worker_error(self) -> None:
        hook = self.make_hook(max_in_flight=1)
        with mock.patch.object(hook, "_exchange", side_effect=RuntimeError("boom")):
            for _ in range(3):
                self.assertEqual(hook.decide(chat_data(), "acompletion").reason, "internal-error")
        self.assertEqual(hook.decide(chat_data(), "acompletion").reason, "advisory-only")

    def test_timeout_during_body_read_closes_socket_and_frees_worker(self) -> None:
        def respond(handler: http.server.BaseHTTPRequestHandler) -> None:
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", "4096")
            handler.send_header("Connection", "close")
            handler.close_connection = True
            handler.end_headers()
            handler.wfile.flush()
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                handler.wfile.write(b" ")
                handler.wfile.flush()
                time.sleep(0.02)

        self.engine.respond = respond
        hook = self.make_hook(max_in_flight=1)
        before = {t for t in threading.enumerate() if t.name == "oips-placement"}
        data = chat_data()
        self.assert_untouched(hook.decide(data, "acompletion"), data, "timeout")
        workers = [t for t in threading.enumerate() if t.name == "oips-placement" and t not in before]
        for worker in workers:
            worker.join(1.0)
        self.assertFalse([t for t in workers if t.is_alive()], "the cancelled worker is still reading")
        self.engine.respond = MockEngine.json_reply(200, advisory_response())
        self.assertEqual(hook.decide(chat_data(), "acompletion").reason, "advisory-only")

    def test_rejected_advisory_headers_raise_from_decide_without_network(self) -> None:
        hook = self.make_hook(trusted_peers=["127.0.0.1"])
        data = chat_data({"x-oips-unknown": "1"}, peer="127.0.0.1")
        with self.assertRaises(AdvisoryHeaderRejected):
            hook.decide(data, "acompletion")
        self.assertEqual(self.engine.requests, [])
        self.assertEqual(data["model"], "requested-model")


# ---------------------------------------------------------------------------
# Transport configuration
# ---------------------------------------------------------------------------


class TransportConfigTests(unittest.TestCase):
    def test_connection_refused_fails_closed(self) -> None:
        url = CLOSED_PORT_URL
        if LOOPBACK_BIND:
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.bind(("127.0.0.1", 0))
            url = "http://127.0.0.1:%d/v1/placement/decision" % probe.getsockname()[1]
            probe.close()
        hook = OipsPlacementHook(placement_url=url, authorization_env=None)
        data = chat_data()
        outcome = hook.decide(data, "acompletion")
        self.assertFalse(outcome.applied)
        self.assertEqual(outcome.reason, "network-error")
        self.assertEqual(data["model"], "requested-model")

    def test_non_loopback_cleartext_is_rejected(self) -> None:
        for url in ("http://10.0.0.5:8091/v1/placement/decision",
                    "http://engine.example:8091/v1/placement/decision",
                    "http://localhost:8091/v1/placement/decision"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    OipsPlacementHook(placement_url=url)

    def test_non_loopback_cleartext_allowed_when_explicit(self) -> None:
        hook = OipsPlacementHook(placement_url="http://10.0.0.5:8091/v1/placement/decision", allow_insecure_http=True)
        self.assertEqual(hook.placement_url, "http://10.0.0.5:8091/v1/placement/decision")

    def test_loopback_and_https_are_accepted(self) -> None:
        for url in ("http://127.0.0.1:8091/v1/placement/decision",
                    "http://[::1]:8091/v1/placement/decision",
                    "https://engine.example/v1/placement/decision"):
            with self.subTest(url=url):
                OipsPlacementHook(placement_url=url)

    def test_bad_urls_are_rejected(self) -> None:
        for url in ("ftp://127.0.0.1/x", "http://user:pw@127.0.0.1/x", "http://127.0.0.1/x?q=1",
                    "http://127.0.0.1/x#f", "http:///x", "http://127.0.0.1:99999/x", "not a url"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    OipsPlacementHook(placement_url=url)

    def test_bad_limits_are_rejected(self) -> None:
        url = "http://127.0.0.1:8091/v1/placement/decision"
        for kwargs in ({"timeout": 0}, {"timeout": -1}, {"timeout": float("nan")}, {"timeout": 31},
                       {"max_response_bytes": 0}, {"default_output_tokens": -1},
                       {"max_in_flight": 0}, {"max_in_flight": True}, {"max_in_flight": 1.5}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    OipsPlacementHook(placement_url=url, **kwargs)

    def test_defaults(self) -> None:
        hook = OipsPlacementHook()
        self.assertEqual(hook.timeout, 0.2)
        self.assertEqual(hook.max_response_bytes, 64 * 1024)
        self.assertEqual(hook.max_in_flight, 32)
        self.assertEqual(hook.placement_url, "http://127.0.0.1:8091/v1/placement/decision")

    def test_from_env(self) -> None:
        env = {
            "OIPS_PLACEMENT_URL": "http://127.0.0.1:7000/v1/placement/decision",
            "OIPS_PLACEMENT_TIMEOUT_S": "0.5",
            "OIPS_TRUSTED_PEERS": "10.0.0.0/8, 127.0.0.1",
            "OIPS_STAGE_ROUTE_ID": "agent",
            "OIPS_PLACEMENT_MAX_IN_FLIGHT": "8",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            hook = OipsPlacementHook.from_env()
        self.assertEqual(hook.placement_url, env["OIPS_PLACEMENT_URL"])
        self.assertEqual(hook.timeout, 0.5)
        self.assertEqual(hook.max_in_flight, 8)
        self.assertEqual(hook.stage_route_id, "agent")


# ---------------------------------------------------------------------------
# LiteLLM-compatible async hook
# ---------------------------------------------------------------------------


class AsyncHookTests(EngineTestCase):
    def test_inherits_custom_logger_base(self) -> None:
        self.assertTrue(issubclass(OipsPlacementHook, hook_module.CustomLogger))

    def test_async_pre_call_hook_rewrites_on_enforced(self) -> None:
        self.engine.respond = MockEngine.json_reply(200, enforced_response(selected_model="hosted-large"))
        data = chat_data()
        result = asyncio.run(self.make_hook().async_pre_call_hook(None, None, data, "acompletion"))
        self.assertIs(result, data)
        self.assertEqual(result["model"], "hosted-large")

    def test_async_pre_call_hook_advisory_returns_data_untouched(self) -> None:
        data = chat_data()
        result = asyncio.run(self.make_hook().async_pre_call_hook(None, None, data, "acompletion"))
        self.assertEqual(result["model"], "requested-model")

    def test_async_pre_call_hook_timeout_does_not_block_loop(self) -> None:
        self.engine.respond = MockEngine.json_reply(200, enforced_response(), delay=1.0)
        hook = self.make_hook()
        ticks: List[float] = []

        async def ticker() -> None:
            for _ in range(5):
                ticks.append(time.monotonic())
                await asyncio.sleep(0.02)

        async def main() -> Dict[str, Any]:
            result, _ = await asyncio.gather(hook.async_pre_call_hook(None, None, chat_data(), "acompletion"), ticker())
            return result

        result = asyncio.run(main())
        self.assertEqual(result["model"], "requested-model")
        self.assertEqual(len(ticks), 5)
        self.assertLess(ticks[-1] - ticks[0], 0.2)

    def test_auth_object_key_is_not_hashed_by_default(self) -> None:
        # The proxy auth object can hold an already-hashed key; hashing it again gives a wrong digest.
        class KeyObject:
            api_key = "object-key"

        data = chat_data()
        for headers in all_header_dicts(data):
            headers.pop("authorization")
        asyncio.run(self.make_hook().async_pre_call_hook(KeyObject(), None, data, "acompletion"))
        _, request, body = self.last_outbound()
        self.assertIsNone(request["workload"]["api_key_digest"])
        self.assertNotIn(b"object-key", body)

    def test_raw_api_key_override_point(self) -> None:
        class KeyObject:
            api_key = "object-raw-key"

        class CustomHook(OipsPlacementHook):
            def raw_api_key(self, user_api_key_dict: Any, data: Dict[str, Any]) -> Optional[str]:
                return user_api_key_dict.api_key

        hook = CustomHook(placement_url=self.engine.url, authorization_env=AUTH_ENV)
        data = chat_data()
        asyncio.run(hook.async_pre_call_hook(KeyObject(), None, data, "acompletion"))
        _, request, body = self.last_outbound()
        self.assertEqual(request["workload"]["api_key_digest"], api_key_digest("object-raw-key"))
        self.assertNotIn(b"object-raw-key", body)

    def test_async_pre_call_hook_rejects_malformed_trusted_headers(self) -> None:
        hook = self.make_hook(trusted_peers=["127.0.0.1"])
        data = chat_data({"x-oips-step-id": "1"}, peer="127.0.0.1")
        with self.assertRaises(AdvisoryHeaderRejected):
            asyncio.run(hook.async_pre_call_hook(None, None, data, "acompletion"))

    def test_unexpected_internal_error_fails_closed(self) -> None:
        hook = self.make_hook()
        data = chat_data()
        with mock.patch.object(hook, "_post", side_effect=RuntimeError("boom " + ENGINE_SECRET)):
            with self.assertLogs(hook_module.LOGGER_NAME, "WARNING") as captured:
                outcome = hook.decide(data, "acompletion")
        self.assertNotIn(ENGINE_SECRET, "".join(captured.output))
        self.assertFalse(outcome.applied)
        self.assertEqual(outcome.reason, "internal-error")
        self.assertEqual(data["model"], "requested-model")


if __name__ == "__main__":
    unittest.main()
