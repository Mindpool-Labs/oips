# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the OIPS Envoy ext_proc adapter. Standard library only.

Run from the repository root:

    python3 -m unittest discover -s implementations/envoy-ext-proc -v
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import http.client
import http.server
import io
import json
import logging
import os
import re
import socket
import sys
import threading
import time
import types
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO_ROOT / "conformance"))

import oips_conformance as oc  # noqa: E402
import oips_envoy_ext_proc as ext  # noqa: E402
from oips_envoy_ext_proc import (  # noqa: E402
    OipsExtProcProcessor,
    PlacementOutcome,
    ProtocolError,
    api_key_digest,
    placement_request_errors,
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
HEADER_NAME_SENTINEL = "x-oips-name-sentinel-5e2a"
HEADER_VALUE_SENTINEL = "VALUE-SENTINEL-9d1f"

TRUSTED_NET = "10.0.0.0/8"
TRUSTED_PEER = "10.1.2.3:41000"
UNTRUSTED_PEER = "203.0.113.7:52000"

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
    body: Dict[str, Any] = {"decision_id": DIGEST_A, "authority": "enforced", "selected_model": "local-small"}
    body.update(overrides)
    return body


# ---------------------------------------------------------------------------
# ext_proc message builders (proto3 field names, bytes as Python bytes)
# ---------------------------------------------------------------------------


def headers_message(extra: Optional[Sequence[Tuple[str, str]]] = None, *, peer: Optional[str] = UNTRUSTED_PEER,
                    path: str = "/v1/chat/completions", method: str = "POST",
                    content_type: Optional[str] = "application/json", authorization: Optional[str] = None,
                    end_of_stream: bool = False, legacy_attributes: bool = False,
                    raw: bool = False) -> Dict[str, Any]:
    pairs: List[Tuple[str, str]] = [(":method", method), (":path", path), (":authority", "gateway.local")]
    if content_type is not None:
        pairs.append(("content-type", content_type))
    pairs.append(("authorization", authorization if authorization is not None else "Bearer " + RAW_KEY))
    pairs.extend(extra or ())
    if raw:
        entries = [{"key": k, "raw_value": v.encode("utf-8")} for k, v in pairs]
    else:
        entries = [{"key": k, "value": v} for k, v in pairs]
    inner: Dict[str, Any] = {"headers": {"headers": entries}, "end_of_stream": end_of_stream}
    request: Dict[str, Any] = {"request_headers": inner}
    if peer is not None:
        attributes = {ext.EXT_PROC_NAMESPACE: {"source.address": peer}}
        if legacy_attributes:
            inner["attributes"] = attributes
        else:
            request["attributes"] = attributes
    return request


def chat_document(**extra: Any) -> Dict[str, Any]:
    document: Dict[str, Any] = {
        "model": "requested-model",
        "messages": [
            {"role": "system", "content": SYSTEM_SENTINEL},
            {"role": "user", "content": [{"type": "text", "text": PROMPT_SENTINEL * 10}]},
        ],
        "tools": [{"type": "function", "function": {"name": TOOL_SENTINEL, "parameters": {}}}],
        "max_tokens": 64,
        "user": "end-user-" + PROMPT_SENTINEL,
        "temperature": 0.25,
    }
    document.update(extra)
    return document


def body_message(document: Any = None, *, end_of_stream: bool = True, raw: Optional[bytes] = None) -> Dict[str, Any]:
    data = raw if raw is not None else json.dumps(chat_document() if document is None else document).encode("utf-8")
    return {"request_body": {"body": data, "end_of_stream": end_of_stream}}


def common(response: Dict[str, Any], phase: str) -> Dict[str, Any]:
    return response[phase]["response"]


def removed(response: Dict[str, Any]) -> List[str]:
    return common(response, "request_headers").get("header_mutation", {}).get("remove_headers", [])


def flatten(value: Any) -> str:
    """Every string and bytes value inside `value`, joined, for leak checks."""
    parts: List[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
        elif isinstance(item, (bytes, bytearray)):
            parts.append(bytes(item).decode("utf-8", "replace"))
        elif item is not None:
            parts.append(str(item))
    return "\n".join(parts)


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
            self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            self.server.daemon_threads = True
            self.url = "http://127.0.0.1:%d/v1/placement/decision" % self.server.server_address[1]
            threading.Thread(target=self.server.serve_forever, daemon=True).start()
        else:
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
    def raw_reply(status: int, body: bytes, delay: float = 0.0, send_length: bool = True,
                  extra_headers: Sequence[Tuple[str, str]] = ()) -> Callable[[http.server.BaseHTTPRequestHandler], None]:
        def respond(handler: http.server.BaseHTTPRequestHandler) -> None:
            if delay:
                time.sleep(delay)
            handler.send_response(status)
            handler.send_header("Content-Type", "application/json")
            for name, value in extra_headers:
                handler.send_header(name, value)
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

    @staticmethod
    def declared_length_reply(body: bytes, declared: str) -> Callable[[http.server.BaseHTTPRequestHandler], None]:
        def respond(handler: http.server.BaseHTTPRequestHandler) -> None:
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", declared)
            handler.send_header("Connection", "close")
            handler.close_connection = True
            handler.end_headers()
            handler.wfile.write(body)
            handler.wfile.flush()

        return respond


class EngineTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = MockEngine()
        self.addCleanup(self.engine.close)
        patcher = mock.patch.dict(os.environ, {AUTH_ENV: ENGINE_SECRET})
        patcher.start()
        self.addCleanup(patcher.stop)

    def make_processor(self, **kwargs: Any) -> OipsExtProcProcessor:
        options: Dict[str, Any] = {"placement_url": self.engine.url, "authorization_env": AUTH_ENV}
        options.update(kwargs)
        return OipsExtProcProcessor(**options)

    def run_stream(self, processor: OipsExtProcProcessor, headers: Dict[str, Any],
                   body: Optional[Dict[str, Any]] = None) -> Tuple[ext.ExtProcStream, List[Dict[str, Any]]]:
        stream = processor.new_stream()
        responses = [processor.handle(stream, headers)]
        if body is not None and "immediate_response" not in responses[0]:
            responses.append(processor.handle(stream, body))
        return stream, responses

    def last_outbound(self) -> Tuple[Dict[str, str], Dict[str, Any], bytes]:
        self.assertTrue(self.engine.requests, "the engine received no request")
        headers, body = self.engine.requests[-1]
        return headers, json.loads(body.decode("utf-8")), body

    def assert_untouched(self, stream: ext.ExtProcStream, response: Dict[str, Any], reason: str) -> None:
        self.assertEqual(response, {"request_body": {"response": {"status": "CONTINUE"}}})
        self.assertIsNotNone(stream.outcome)
        self.assertFalse(stream.outcome.applied)
        self.assertEqual(stream.outcome.reason, reason)

    def body_outcome(self, processor: Optional[OipsExtProcProcessor] = None,
                     document: Any = None) -> Tuple[ext.ExtProcStream, Dict[str, Any]]:
        stream, responses = self.run_stream(processor or self.make_processor(), headers_message(),
                                            body_message(document))
        return stream, responses[-1]


# ---------------------------------------------------------------------------
# api_key_digest
# ---------------------------------------------------------------------------


class ApiKeyDigestTests(unittest.TestCase):
    def test_digest_matches_spec_form(self) -> None:
        expected = "sha256:" + hashlib.sha256(RAW_KEY.encode("utf-8")).hexdigest()
        self.assertEqual(api_key_digest(RAW_KEY), expected)
        self.assertRegex(api_key_digest(RAW_KEY), r"^sha256:[0-9a-f]{64}\Z")

    def test_digest_matches_conformance_reference(self) -> None:
        self.assertEqual(api_key_digest(RAW_KEY), oc.api_key_digest(RAW_KEY))

    def test_digest_rejects_empty_or_non_string(self) -> None:
        for bad in ("", None, b"key"):
            with self.assertRaises(ValueError):
                api_key_digest(bad)  # type: ignore[arg-type]

    def test_only_bare_bearer_token_is_hashed(self) -> None:
        processor = OipsExtProcProcessor(authorization_env=None)
        cases = [
            ("Bearer " + RAW_KEY, api_key_digest(RAW_KEY)),
            ("bearer   " + RAW_KEY + "  ", api_key_digest(RAW_KEY)),
            ("Basic dXNlcjpwYXNz", None),
            ("Bearer ", None),
        ]
        for authorization, expected in cases:
            with self.subTest(authorization=authorization):
                stream = processor.new_stream()
                processor.handle(stream, headers_message(authorization=authorization))
                self.assertEqual(stream.workload["api_key_digest"], expected)

    def test_repeated_authorization_gives_null_digest(self) -> None:
        processor = OipsExtProcProcessor(authorization_env=None)
        stream = processor.new_stream()
        processor.handle(stream, headers_message([("authorization", "Bearer other")]))
        self.assertIsNone(stream.workload["api_key_digest"])


# ---------------------------------------------------------------------------
# Edge scrubbing in request_headers
# ---------------------------------------------------------------------------


ADVISORY_SET = [
    ("x-oips-app", "billing"),
    ("X-OIPS-Team", "payments"),
    ("x-bowline-agent-signals", '["write"]'),
    ("X-Bowline-Anything", "x"),
    ("x-oips-environment", "prod"),
]


class EdgeScrubbingTests(unittest.TestCase):
    def processor(self, **kwargs: Any) -> OipsExtProcProcessor:
        options: Dict[str, Any] = {"authorization_env": None, "trusted_peers": [TRUSTED_NET]}
        options.update(kwargs)
        return OipsExtProcProcessor(**options)

    def headers(self, processor: OipsExtProcProcessor, request: Dict[str, Any]) -> Tuple[ext.ExtProcStream, Dict[str, Any]]:
        stream = processor.new_stream()
        return stream, processor.handle(stream, request)

    def test_untrusted_peer_headers_are_removed_and_ignored(self) -> None:
        stream, response = self.headers(self.processor(), headers_message(ADVISORY_SET, peer=UNTRUSTED_PEER))
        self.assertEqual(
            removed(response),
            ["x-oips-app", "x-oips-team", "x-bowline-agent-signals", "x-bowline-anything", "x-oips-environment"],
        )
        self.assertEqual(common(response, "request_headers")["status"], "CONTINUE")
        self.assertTrue(common(response, "request_headers")["clear_route_cache"])
        self.assertFalse(stream.trusted)
        self.assertIsNone(stream.workload["app"])
        self.assertIsNone(stream.workload["team"])
        self.assertIsNone(stream.workload["environment"])

    def test_untrusted_malformed_and_unknown_headers_are_removed_not_rejected(self) -> None:
        bad = [("x-oips-app", "bad value!"), (HEADER_NAME_SENTINEL, HEADER_VALUE_SENTINEL), ("x-oips-app", "dup")]
        _, response = self.headers(self.processor(), headers_message(bad, peer=UNTRUSTED_PEER))
        self.assertNotIn("immediate_response", response)
        self.assertEqual(removed(response), ["x-oips-app", HEADER_NAME_SENTINEL])

    def test_forwarding_headers_never_make_a_peer_trusted(self) -> None:
        spoofed = [
            ("x-forwarded-for", "10.0.0.5"),
            ("x-real-ip", "10.0.0.5"),
            ("forwarded", "for=10.0.0.5"),
            ("x-envoy-external-address", "10.0.0.5"),
            ("x-oips-app", "billing"),
        ]
        for peer in (UNTRUSTED_PEER, None):
            with self.subTest(peer=peer):
                stream, response = self.headers(self.processor(), headers_message(spoofed, peer=peer))
                self.assertFalse(stream.trusted)
                self.assertEqual(removed(response), ["x-oips-app"])
                self.assertIsNone(stream.workload["app"])

    def test_no_trusted_peers_configured_means_untrusted(self) -> None:
        stream, _ = self.headers(self.processor(trusted_peers=None), headers_message(ADVISORY_SET, peer=TRUSTED_PEER))
        self.assertFalse(stream.trusted)
        self.assertIsNone(stream.workload["app"])

    def test_unparseable_source_address_is_untrusted(self) -> None:
        for peer in ("/var/run/envoy.sock", "10.1.2.3:port", "[10.1.2.3", "fe80::1:x", "", "10.1.2.3:123456"):
            with self.subTest(peer=peer):
                stream, response = self.headers(self.processor(), headers_message(ADVISORY_SET, peer=peer))
                self.assertFalse(stream.trusted)
                self.assertEqual(len(removed(response)), 5)
        request = headers_message(ADVISORY_SET)
        request["attributes"][ext.EXT_PROC_NAMESPACE]["source.address"] = 167838211
        stream, _ = self.headers(self.processor(), request)
        self.assertFalse(stream.trusted)

    def test_trusted_peer_headers_flow_into_workload_and_are_still_removed(self) -> None:
        trusted = [("x-oips-app", "billing"), ("x-oips-team", "payments"), ("x-oips-cost-center", "cc-42"),
                   ("x-oips-tags", "batch, nightly"), ("x-bowline-agent-signals", "anything")]
        stream, response = self.headers(self.processor(), headers_message(trusted, peer=TRUSTED_PEER))
        self.assertTrue(stream.trusted)
        self.assertEqual(
            removed(response),
            ["x-oips-app", "x-oips-team", "x-oips-cost-center", "x-oips-tags", "x-bowline-agent-signals"],
        )
        self.assertEqual(stream.workload["app"], "billing")
        self.assertEqual(stream.workload["team"], "payments")
        self.assertEqual(stream.workload["cost_center"], "cc-42")
        self.assertEqual(stream.workload["tags"], ["batch", "nightly"])

    def test_trusted_peer_address_forms(self) -> None:
        processor = self.processor(trusted_peers=[TRUSTED_NET, "fd00::/8"])
        for peer in ("10.1.2.3:41000", "10.1.2.3", "[::ffff:10.1.2.3]:41000", "[fd00::5]:443", "fd00::5"):
            with self.subTest(peer=peer):
                stream, _ = self.headers(processor, headers_message([("x-oips-app", "billing")], peer=peer))
                self.assertTrue(stream.trusted)
                self.assertEqual(stream.workload["app"], "billing")

    def test_legacy_header_attributes_location(self) -> None:
        stream, _ = self.headers(
            self.processor(), headers_message([("x-oips-app", "billing")], peer=TRUSTED_PEER, legacy_attributes=True)
        )
        self.assertTrue(stream.trusted)
        self.assertEqual(stream.workload["app"], "billing")

    def test_raw_value_header_form(self) -> None:
        stream, response = self.headers(
            self.processor(), headers_message([("x-oips-app", "billing")], peer=TRUSTED_PEER, raw=True)
        )
        self.assertEqual(removed(response), ["x-oips-app"])
        self.assertEqual(stream.workload["app"], "billing")
        self.assertEqual(stream.workload["api_key_digest"], api_key_digest(RAW_KEY))

    def test_no_reserved_headers_means_no_mutation(self) -> None:
        _, response = self.headers(self.processor(), headers_message([("x-request-id", "abc")]))
        self.assertEqual(response, {"request_headers": {"response": {"status": "CONTINUE"}}})

    def test_scrubbing_survives_an_internal_error(self) -> None:
        processor = self.processor()
        with mock.patch.object(processor, "_plan", side_effect=RuntimeError("boom")):
            stream, response = self.headers(processor, headers_message(ADVISORY_SET, peer=TRUSTED_PEER))
        self.assertEqual(len(removed(response)), 5)
        self.assertEqual(stream.skip_reason, "internal-error")

    def test_scrubbing_applies_on_routes_without_placement(self) -> None:
        stream, response = self.headers(
            self.processor(), headers_message(ADVISORY_SET, method="GET", path="/v1/models", end_of_stream=True)
        )
        self.assertEqual(len(removed(response)), 5)
        self.assertEqual(stream.skip_reason, "unsupported-route")


# ---------------------------------------------------------------------------
# Trusted-peer rejection
# ---------------------------------------------------------------------------


class TrustedRejectionTests(unittest.TestCase):
    def processor(self, **kwargs: Any) -> OipsExtProcProcessor:
        options: Dict[str, Any] = {"authorization_env": None, "trusted_peers": [TRUSTED_NET],
                                   "stage_route_id": "agent-route"}
        options.update(kwargs)
        return OipsExtProcProcessor(**options)

    def assert_rejected(self, response: Dict[str, Any], *sentinels: str) -> None:
        self.assertEqual(set(response), {"immediate_response"})
        immediate = response["immediate_response"]
        self.assertEqual(immediate["status"], {"code": 400})
        self.assertEqual(immediate["body"], ext.REJECT_BODY)
        self.assertEqual(immediate["details"], ext.REJECT_DETAILS)
        text = flatten(response).lower()
        for sentinel in sentinels:
            self.assertNotIn(sentinel.lower(), text)

    def test_unknown_header_is_rejected_without_echo(self) -> None:
        processor = self.processor()
        logs = io.StringIO()
        handler = logging.StreamHandler(logs)
        handler.setLevel(logging.DEBUG)
        logger = logging.getLogger(ext.LOGGER_NAME)
        logger.addHandler(handler)
        previous = logger.level
        logger.setLevel(logging.DEBUG)
        try:
            stream = processor.new_stream()
            response = processor.handle(
                stream, headers_message([(HEADER_NAME_SENTINEL, HEADER_VALUE_SENTINEL)], peer=TRUSTED_PEER)
            )
        finally:
            logger.removeHandler(handler)
            logger.setLevel(previous)
        self.assert_rejected(response, HEADER_NAME_SENTINEL, HEADER_VALUE_SENTINEL, "name-sentinel")
        self.assertNotIn("sentinel", logs.getvalue().lower())
        self.assertEqual(stream.outcome.reason, "advisory-header-rejected")
        self.assertNotIn("sentinel", repr(stream).lower())

    def test_malformed_values_are_rejected_without_echo(self) -> None:
        stage = [("x-oips-task-id", "task-1"), ("x-oips-step-id", "1"), ("x-oips-signals", '["write"]')]
        cases: Dict[str, List[Tuple[str, str]]] = {
            "bad identifier": [("x-oips-app", "bad " + HEADER_VALUE_SENTINEL + "!")],
            "too many tags": [("x-oips-tags", ",".join("t%d" % i for i in range(17)))],
            "bad tag": [("x-oips-tags", "ok,b@d" + HEADER_VALUE_SENTINEL)],
            "repeated": [("x-oips-app", "billing"), ("x-oips-app", "billing")],
            "step zero": stage[:1] + [("x-oips-step-id", "0")] + stage[2:],
            "step not decimal": stage[:1] + [("x-oips-step-id", "+1")] + stage[2:],
            "signals not json": stage[:2] + [("x-oips-signals", HEADER_VALUE_SENTINEL)],
            "unknown signal": stage[:2] + [("x-oips-signals", '["' + HEADER_VALUE_SENTINEL + '"]')],
            "signals not list": stage[:2] + [("x-oips-signals", '{"write": 1}')],
            "partial stage": stage[:2],
            "bad context tokens": stage + [("x-oips-context-tokens", "-5")],
            "bad task id": [("x-oips-task-id", "t " + HEADER_VALUE_SENTINEL)] + stage[1:],
        }
        for label, headers in cases.items():
            with self.subTest(case=label):
                processor = self.processor()
                response = processor.handle(processor.new_stream(), headers_message(headers, peer=TRUSTED_PEER))
                self.assert_rejected(response, HEADER_VALUE_SENTINEL)

    def test_non_utf8_raw_value_is_rejected(self) -> None:
        request = headers_message(peer=TRUSTED_PEER, raw=True)
        request["request_headers"]["headers"]["headers"].append({"key": "x-oips-app", "raw_value": b"\xff\xfe"})
        processor = self.processor()
        self.assert_rejected(processor.handle(processor.new_stream(), request))

    def test_stage_headers_without_configured_route_id_are_rejected(self) -> None:
        stage = [("x-oips-task-id", "task-1"), ("x-oips-step-id", "1"), ("x-oips-signals", '["write"]')]
        processor = self.processor(stage_route_id=None)
        self.assert_rejected(processor.handle(processor.new_stream(), headers_message(stage, peer=TRUSTED_PEER)))

    def test_valid_stage_headers_build_stage(self) -> None:
        stage = [("x-oips-task-id", "task-1"), ("x-oips-step-id", "3"),
                 ("x-oips-signals", '["write","test-failed"]'), ("x-oips-context-tokens", "1200")]
        processor = self.processor()
        stream = processor.new_stream()
        response = processor.handle(stream, headers_message(stage, peer=TRUSTED_PEER))
        self.assertNotIn("immediate_response", response)
        self.assertEqual(stream.stage, {"route_id": "agent-route", "task_id": "task-1", "step_id": 3,
                                        "signals": ["write", "test-failed"], "context_tokens": 1200})

    def test_bowline_headers_from_trusted_peer_are_removed_not_validated(self) -> None:
        processor = self.processor()
        response = processor.handle(processor.new_stream(),
                                    headers_message([("x-bowline-unknown", "@@@")], peer=TRUSTED_PEER))
        self.assertEqual(removed(response), ["x-bowline-unknown"])

    def test_process_ends_stream_after_rejection_without_network(self) -> None:
        processor = self.processor(placement_url=CLOSED_PORT_URL)
        with mock.patch.object(processor, "_post", side_effect=AssertionError("network used")):
            responses = list(processor.process(iter([
                headers_message([(HEADER_NAME_SENTINEL, "1")], peer=TRUSTED_PEER),
                body_message(),
            ])))
        self.assertEqual(len(responses), 1)
        self.assert_rejected(responses[0], HEADER_NAME_SENTINEL)


# ---------------------------------------------------------------------------
# Zero leakage
# ---------------------------------------------------------------------------


class ZeroLeakageTests(EngineTestCase):
    def test_outbound_body_has_no_raw_key_or_content(self) -> None:
        self.body_outcome()
        headers, document, raw = self.last_outbound()
        text = raw.decode("utf-8")
        for sentinel in (RAW_KEY, PROMPT_SENTINEL, SYSTEM_SENTINEL, TOOL_SENTINEL, "requested-model"):
            self.assertNotIn(sentinel, text)
        self.assertEqual(document["workload"]["api_key_digest"], api_key_digest(RAW_KEY))
        self.assertNotIn(RAW_KEY, json.dumps(headers))
        self.assertEqual(headers["authorization"], ENGINE_SECRET)
        self.assertEqual(headers["content-type"], "application/json")

    def test_secrets_and_content_never_logged_or_kept(self) -> None:
        logs = io.StringIO()
        handler = logging.StreamHandler(logs)
        handler.setLevel(logging.DEBUG)
        logger = logging.getLogger(ext.LOGGER_NAME)
        logger.addHandler(handler)
        previous = logger.level
        logger.setLevel(logging.DEBUG)
        try:
            processor = self.make_processor()
            stream, responses = self.run_stream(processor, headers_message(), body_message())
            self.engine.respond = MockEngine.json_reply(500, {"error": "internal"})
            self.run_stream(processor, headers_message(), body_message())
        finally:
            logger.removeHandler(handler)
            logger.setLevel(previous)
        visible = logs.getvalue() + repr(processor) + repr(stream) + flatten(vars(stream)) + flatten(responses[0])
        for secret in (RAW_KEY, ENGINE_SECRET, "engine-SECRET", PROMPT_SENTINEL, SYSTEM_SENTINEL):
            self.assertNotIn(secret, visible)
        self.assertIn("reason=advisory-only", logs.getvalue())

    def test_missing_engine_authorization_fails_closed_without_network(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            stream, response = self.body_outcome()
        self.assert_untouched(stream, response, "authorization-missing")
        self.assertEqual(self.engine.requests, [])

    def test_control_character_in_engine_authorization_fails_closed(self) -> None:
        with mock.patch.dict(os.environ, {AUTH_ENV: "Bearer x\r\nInjected: 1"}):
            stream, response = self.body_outcome()
        self.assert_untouched(stream, response, "authorization-invalid")
        self.assertEqual(self.engine.requests, [])

    def test_authorization_disabled_sends_no_header(self) -> None:
        self.body_outcome(self.make_processor(authorization_env=None))
        headers, _, _ = self.last_outbound()
        self.assertNotIn("authorization", headers)

    def test_untrusted_advisory_and_stage_headers_never_reach_outbound_request(self) -> None:
        processor = self.make_processor(trusted_peers=[TRUSTED_NET], stage_route_id="agent-route")
        untrusted = [("x-oips-app", "billing"), ("x-oips-tags", "a,b"), ("x-oips-task-id", "task-1"),
                     ("x-oips-step-id", "2"), ("x-oips-signals", '["write"]'), ("x-oips-context-tokens", "9")]
        stream, responses = self.run_stream(processor, headers_message(untrusted, peer=UNTRUSTED_PEER),
                                            body_message())
        self.assertEqual(removed(responses[0]), [name for name, _ in untrusted])
        self.assertIsNone(stream.stage)
        _, document, raw = self.last_outbound()
        self.assertNotIn("stage", document)
        self.assertIsNone(document["workload"]["app"])
        self.assertEqual(document["workload"]["tags"], [])
        self.assertNotIn(b"task-1", raw)
        self.assertEqual(VALIDATOR.validate(document, REQUEST_SCHEMA), [])


# ---------------------------------------------------------------------------
# Schema validation
# ---------------------------------------------------------------------------


class SchemaTests(EngineTestCase):
    def test_wire_body_validates_against_schema(self) -> None:
        self.body_outcome()
        _, document, _ = self.last_outbound()
        self.assertEqual(VALIDATOR.validate(document, REQUEST_SCHEMA), [])
        self.assertEqual(document["protocol"], "chat-completions")
        self.assertEqual(document["workload"]["route"], "/v1/chat/completions")
        self.assertEqual(document["est_output_tokens"], 64)
        self.assertEqual(set(document), {"schema_version", "workload", "protocol", "est_input_tokens",
                                         "est_output_tokens"})

    def test_wire_body_with_stage_validates_against_schema(self) -> None:
        processor = self.make_processor(trusted_peers=[TRUSTED_NET], stage_route_id="agent-route")
        trusted = [("x-oips-app", "billing"), ("x-oips-tags", "a,b"), ("x-oips-task-id", "task-1"),
                   ("x-oips-step-id", "2"), ("x-oips-signals", '["exploration"]'), ("x-oips-context-tokens", "0")]
        self.run_stream(processor, headers_message(trusted, peer=TRUSTED_PEER), body_message())
        _, document, _ = self.last_outbound()
        self.assertEqual(VALIDATOR.validate(document, REQUEST_SCHEMA), [])
        self.assertEqual(document["stage"]["step_id"], 2)
        self.assertEqual(document["workload"]["app"], "billing")

    def test_protocols_for_each_route(self) -> None:
        cases = [
            ("/v1/chat/completions", chat_document(), "chat-completions", 64),
            ("/v1/responses?stream=false", {"model": "m", "input": "hello", "max_output_tokens": 9}, "responses", 9),
            ("/v1/embeddings", {"model": "m", "input": [1, 2, 3]}, "embeddings", 0),
        ]
        processor = self.make_processor()
        for path, document, protocol, output_tokens in cases:
            with self.subTest(path=path):
                self.run_stream(processor, headers_message(path=path), body_message(document))
                _, outbound, _ = self.last_outbound()
                self.assertEqual(VALIDATOR.validate(outbound, REQUEST_SCHEMA), [])
                self.assertEqual(outbound["protocol"], protocol)
                self.assertEqual(outbound["est_output_tokens"], output_tokens)
        _, outbound, _ = self.last_outbound()
        self.assertEqual(outbound["est_input_tokens"], 3)

    def test_mock_advisory_response_is_schema_valid(self) -> None:
        self.assertEqual(VALIDATOR.validate(advisory_response(), RESPONSE_SCHEMA), [])

    def test_local_check_agrees_with_conformance_validator(self) -> None:
        valid = {
            "schema_version": 1,
            "workload": {"api_key_digest": DIGEST_A, "route": "/v1/chat/completions", "app": "a", "team": None,
                         "environment": None, "cost_center": None, "tags": ["x"]},
            "protocol": "chat-completions",
            "est_input_tokens": 0,
            "est_output_tokens": 5,
            "stage": {"route_id": "r", "task_id": "t", "step_id": 1, "signals": ["write"], "context_tokens": None},
        }

        def variant(path: Sequence[str], value: Any) -> Dict[str, Any]:
            document = json.loads(json.dumps(valid))
            target = document
            for key in path[:-1]:
                target = target[key]
            if value is KeyError:
                del target[path[-1]]
            else:
                target[path[-1]] = value
            return document

        documents = [valid, variant(["stage"], None), variant(["stage"], KeyError),
                     variant(["declared_task_class"], "judgment"), variant(["workload", "tags"], KeyError)]
        negatives = [
            variant(["schema_version"], 2),
            variant(["schema_version"], True),
            variant(["protocol"], "completions"),
            variant(["est_input_tokens"], -1),
            variant(["est_output_tokens"], "5"),
            variant(["declared_task_class"], "other"),
            variant(["raw_api_key"], RAW_KEY),
            variant(["messages"], []),
            variant(["workload", "api_key"], RAW_KEY),
            variant(["workload", "api_key_digest"], "sha256:" + "A" * 64),
            variant(["workload", "api_key_digest"], DIGEST_A + "\n"),
            variant(["workload", "route"], "v1/chat"),
            variant(["workload", "app"], "has space"),
            variant(["workload", "tags"], ["t"] * 17),
            variant(["workload"], []),
            variant(["stage", "step_id"], 0),
            variant(["stage", "signals"], ["unknown"]),
            variant(["stage", "extra"], 1),
            variant(["stage", "task_id"], KeyError),
            variant(["stage", "context_tokens"], -1),
            variant(["workload"], KeyError),
            [],
        ]
        for document in documents:
            with self.subTest(valid=json.dumps(document)[:80]):
                self.assertEqual(VALIDATOR.validate(document, REQUEST_SCHEMA), [])
                self.assertEqual(placement_request_errors(document), [])
        for document in negatives:
            with self.subTest(invalid=json.dumps(document)[:80]):
                self.assertNotEqual(VALIDATOR.validate(document, REQUEST_SCHEMA), [])
                self.assertNotEqual(placement_request_errors(document), [])

    def test_invalid_outbound_request_is_never_sent(self) -> None:
        processor = self.make_processor()
        outcome = processor.decide({"schema_version": 1, "workload": {"api_key": RAW_KEY}, "protocol": "responses",
                                    "est_input_tokens": 1, "est_output_tokens": 1})
        self.assertEqual(outcome.reason, "invalid-placement-request")
        self.assertEqual(self.engine.requests, [])


# ---------------------------------------------------------------------------
# JSON walk bounds
# ---------------------------------------------------------------------------


class WalkBoundTests(unittest.TestCase):
    def test_wide_list_does_not_grow_walk_past_item_limit(self) -> None:
        with mock.patch.object(ext, "_MAX_WALK_ITEMS", 50):
            wide = {"messages": ["abcd"] * 10_000}
            self.assertLessEqual(OipsExtProcProcessor._estimate_input_tokens(wide), 50)

    def test_wide_dict_does_not_grow_walk_past_item_limit(self) -> None:
        with mock.patch.object(ext, "_MAX_WALK_ITEMS", 50):
            wide = {"messages": {"k%d" % i: "abcd" for i in range(10_000)}}
            self.assertLessEqual(OipsExtProcProcessor._estimate_input_tokens(wide), 50)

    def test_many_wide_containers_share_one_budget(self) -> None:
        with mock.patch.object(ext, "_MAX_WALK_ITEMS", 100):
            wide = {"messages": [["abcd"] * 1000 for _ in range(1000)]}
            self.assertLessEqual(OipsExtProcProcessor._estimate_input_tokens(wide), 100)

    def test_deep_branch_does_not_skip_sibling_fields(self) -> None:
        deep: Any = "x" * 4000
        for _ in range(ext._MAX_WALK_DEPTH + 20):
            deep = [deep]
        document = {"messages": [deep, "abcd" * 10], "system": "abcd" * 5}
        self.assertEqual(OipsExtProcProcessor._estimate_input_tokens(document), 15)

    def test_counts_text_and_pretokenized_ints_but_not_ignored_keys(self) -> None:
        document = {"messages": [{"role": "user" * 100, "content": "abcdefgh"}], "input": [1, 2, True], "prompt": 7}
        self.assertEqual(OipsExtProcProcessor._estimate_input_tokens(document), 4)

    def test_deeply_nested_request_body_fails_closed(self) -> None:
        processor = OipsExtProcProcessor(authorization_env=None)
        stream = processor.new_stream()
        processor.handle(stream, headers_message())
        nested = b'{"model":"m","messages":' + b"[" * 100_000 + b"]" * 100_000 + b"}"
        advisory = PlacementOutcome(applied=False, reason="advisory-only")
        with mock.patch.object(processor, "decide", return_value=advisory):
            response = processor.handle(stream, body_message(raw=nested))
        self.assertEqual(response, {"request_body": {"response": {"status": "CONTINUE"}}})
        # The JSON parser either refuses the depth or the bounded walk estimates it.
        self.assertIn(stream.outcome.reason, ("malformed-request-body", "advisory-only"))


# ---------------------------------------------------------------------------
# Decisions and body mutation
# ---------------------------------------------------------------------------


class DecisionTests(EngineTestCase):
    def test_advisory_only_never_rewrites(self) -> None:
        stream, response = self.body_outcome()
        self.assert_untouched(stream, response, "advisory-only")
        self.assertEqual(stream.outcome.recommended_supply_id, "local-small")
        self.assertEqual(stream.outcome.decision_id, DIGEST_A)

    def test_enforced_rewrites_model_and_content_length(self) -> None:
        self.engine.respond = MockEngine.json_reply(200, enforced_response())
        original = chat_document()
        stream, response = self.body_outcome(document=original)
        self.assertTrue(stream.outcome.applied)
        self.assertEqual(stream.outcome.reason, "enforced")
        body_common = common(response, "request_body")
        self.assertEqual(body_common["status"], "CONTINUE")
        new_body = body_common["body_mutation"]["body"]
        rewritten = json.loads(new_body)
        self.assertEqual(rewritten["model"], "local-small")
        expected = dict(original, model="local-small")
        self.assertEqual(rewritten, expected)
        self.assertEqual(
            body_common["header_mutation"],
            {"set_headers": [{"header": {"key": "content-length", "raw_value": str(len(new_body)).encode("ascii")},
                              "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}]},
        )

    def test_enforced_with_same_model_leaves_body_untouched(self) -> None:
        self.engine.respond = MockEngine.json_reply(200, enforced_response(selected_model="requested-model"))
        _, response = self.body_outcome()
        self.assertEqual(response, {"request_body": {"response": {"status": "CONTINUE"}}})

    def test_enforced_without_model_field_leaves_body_untouched(self) -> None:
        self.engine.respond = MockEngine.json_reply(200, enforced_response())
        document = chat_document()
        del document["model"]
        stream, response = self.body_outcome(document=document)
        self.assert_untouched(stream, response, "no-model-field")

    def test_enforced_requires_valid_decision_id(self) -> None:
        for decision_id in (None, "sha256:" + "A" * 64, DIGEST_A + "\n", 7):
            with self.subTest(decision_id=decision_id):
                self.engine.respond = MockEngine.json_reply(200, enforced_response(decision_id=decision_id))
                stream, response = self.body_outcome()
                self.assert_untouched(stream, response, "invalid-decision-id")

    def test_enforced_requires_non_empty_safe_selected_model(self) -> None:
        for selected in ("", None, " padded", "a\nb", "m" * 257, 5):
            with self.subTest(selected=selected):
                self.engine.respond = MockEngine.json_reply(200, enforced_response(selected_model=selected))
                stream, response = self.body_outcome()
                self.assert_untouched(stream, response, "invalid-selected-model")

    def test_unknown_or_missing_authority_fails_closed(self) -> None:
        for authority in ("Enforced", "", None, "advisory"):
            with self.subTest(authority=authority):
                self.engine.respond = MockEngine.json_reply(200, enforced_response(authority=authority))
                stream, response = self.body_outcome()
                self.assert_untouched(stream, response, "unexpected-authority")

    def test_non_200_status_fails_closed(self) -> None:
        for status in (201, 400, 401, 409, 500, 503):
            with self.subTest(status=status):
                self.engine.respond = MockEngine.json_reply(status, enforced_response())
                stream, response = self.body_outcome()
                self.assert_untouched(stream, response, "http-status-%d" % status)

    def test_redirect_is_not_followed(self) -> None:
        self.engine.respond = MockEngine.raw_reply(
            307, json.dumps(enforced_response()).encode(), extra_headers=[("Location", "http://127.0.0.1:1/x")]
        )
        stream, response = self.body_outcome()
        self.assert_untouched(stream, response, "http-status-307")
        self.assertEqual(len(self.engine.requests), 1)

    def test_malformed_json_fails_closed(self) -> None:
        for body in (b"{", b"[]", b'{"decision_id": "x", "decision_id": "y"}', b'{"a": NaN}', b"\xff"):
            with self.subTest(body=body):
                self.engine.respond = MockEngine.raw_reply(200, body)
                stream, response = self.body_outcome()
                self.assert_untouched(stream, response, "malformed-response")

    def enforced_raw_rewrite(self, raw: bytes) -> Tuple[ext.ExtProcStream, Dict[str, Any]]:
        self.engine.respond = MockEngine.json_reply(200, enforced_response())
        stream, responses = self.run_stream(self.make_processor(), headers_message(), body_message(raw=raw))
        return stream, responses[-1]

    def test_enforced_rewrite_preserves_exact_number_lexemes(self) -> None:
        raw = (b'{"model":"requested-model","temperature":9007199254740993.0,"top_p":1.10,'
               b'"seed":123456789012345678901234567890,"big":1e400,"neg":-0.0,"exp":2.5E-3,'
               b'"messages":[{"role":"user","content":"caf\xc3\xa9 \\u00e9"}],"max_tokens":64}')
        stream, response = self.enforced_raw_rewrite(raw)
        self.assertTrue(stream.outcome.applied)
        new_body = common(response, "request_body")["body_mutation"]["body"]
        self.assertEqual(new_body, raw.replace(b'"requested-model"', b'"local-small"', 1))
        self.assertIn(b"9007199254740993.0", new_body)
        self.assertEqual(common(response, "request_body")["header_mutation"]["set_headers"][0]["header"]["raw_value"],
                         str(len(new_body)).encode("ascii"))

    def test_enforced_rewrite_touches_only_top_level_model(self) -> None:
        raw = (b'{ "messages" : [ {"model": "requested-model", "content": "\\"model\\": \\"x\\""} ],\n'
               b'  "metadata": {"model": "requested-model"},\n'
               b'  "\\u006dodel" :\t"requested-model" , "n": 0.30000000000000004 }')
        stream, response = self.enforced_raw_rewrite(raw)
        self.assertTrue(stream.outcome.applied)
        new_body = common(response, "request_body")["body_mutation"]["body"]
        expected = raw.replace(b'"\\u006dodel" :\t"requested-model"', b'"\\u006dodel" :\t"local-small"')
        self.assertNotEqual(expected, raw)
        self.assertEqual(new_body, expected)

    def test_enforced_rewrite_escapes_selected_model(self) -> None:
        self.engine.respond = MockEngine.json_reply(200, enforced_response(selected_model='m"\\é'))
        stream, responses = self.run_stream(self.make_processor(), headers_message(),
                                            body_message(raw=b'{"model":"a","x":1.0}'))
        new_body = common(responses[-1], "request_body")["body_mutation"]["body"]
        self.assertEqual(new_body, b'{"model":"m\\"\\\\\\u00e9","x":1.0}')
        self.assertEqual(json.loads(new_body)["model"], 'm"\\é')


# ---------------------------------------------------------------------------
# Transport bounds
# ---------------------------------------------------------------------------


class TransportTests(EngineTestCase):
    def test_timeout_fails_closed_within_budget(self) -> None:
        self.engine.respond = MockEngine.json_reply(200, enforced_response(), delay=1.0)
        processor = self.make_processor()
        self.assertEqual(processor.timeout, 0.2)
        started = time.monotonic()
        stream, response = self.body_outcome(processor)
        self.assert_untouched(stream, response, "timeout")
        self.assertLess(time.monotonic() - started, 0.6)

    def test_slow_drip_headers_fail_closed_within_budget(self) -> None:
        def respond(handler: http.server.BaseHTTPRequestHandler) -> None:
            for byte in b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n":
                handler.wfile.write(bytes([byte]))
                handler.wfile.flush()
                time.sleep(0.02)

        self.engine.respond = respond
        started = time.monotonic()
        stream, response = self.body_outcome()
        self.assert_untouched(stream, response, "timeout")
        self.assertLess(time.monotonic() - started, 0.6)

    def test_timeout_closes_socket_and_frees_worker(self) -> None:
        peer_closed = threading.Event()

        def respond(handler: http.server.BaseHTTPRequestHandler) -> None:
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", "4096")
            handler.send_header("Connection", "close")
            handler.close_connection = True
            handler.end_headers()
            handler.wfile.flush()
            deadline = time.monotonic() + 4.0
            try:
                while time.monotonic() < deadline:
                    handler.wfile.write(b" ")
                    handler.wfile.flush()
                    time.sleep(0.02)
            except OSError:
                peer_closed.set()

        self.engine.respond = respond
        processor = self.make_processor(max_in_flight=1)
        before = {t for t in threading.enumerate() if t.name == "oips-placement"}
        stream, response = self.body_outcome(processor)
        self.assert_untouched(stream, response, "timeout")
        workers = [t for t in threading.enumerate() if t.name == "oips-placement" and t not in before]
        for worker in workers:
            worker.join(1.0)
        self.assertFalse([t for t in workers if t.is_alive()], "the cancelled worker is still reading")
        self.assertTrue(peer_closed.wait(2.0), "the engine never saw the socket close")
        self.engine.respond = MockEngine.json_reply(200, advisory_response())
        stream, _ = self.body_outcome(processor)
        self.assertEqual(stream.outcome.reason, "advisory-only")

    def test_cancel_shuts_down_registered_socket(self) -> None:
        exchange = ext._Exchange()
        sock = mock.Mock()
        exchange.sock = sock
        exchange.cancel()
        self.assertTrue(exchange.cancelled)
        sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)

    def test_truncated_response_fails_closed(self) -> None:
        body = json.dumps(enforced_response()).encode("utf-8")
        self.engine.respond = MockEngine.declared_length_reply(body, str(len(body) + 100))
        stream, response = self.body_outcome()
        self.assert_untouched(stream, response, "truncated-response")

    def test_malformed_content_length_fails_closed(self) -> None:
        body = json.dumps(enforced_response()).encode("utf-8")
        for declared in ("-1", "+%d" % len(body), "%d, %d" % (len(body), len(body)), "abc", "0x10"):
            with self.subTest(declared=declared):
                self.engine.respond = MockEngine.declared_length_reply(body, declared)
                stream, response = self.body_outcome()
                self.assert_untouched(stream, response, "malformed-response")

    def test_transfer_encoding_with_content_length_fails_closed(self) -> None:
        body = json.dumps(enforced_response()).encode("utf-8")

        def respond(handler: http.server.BaseHTTPRequestHandler) -> None:
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Transfer-Encoding", "chunked")
            handler.send_header("Content-Length", str(len(body)))
            handler.send_header("Connection", "close")
            handler.close_connection = True
            handler.end_headers()
            handler.wfile.write(b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body))
            handler.wfile.flush()

        self.engine.respond = respond
        stream, response = self.body_outcome()
        self.assert_untouched(stream, response, "malformed-response")

    def test_chunked_response_without_content_length_is_accepted(self) -> None:
        body = json.dumps(enforced_response()).encode("utf-8")

        def respond(handler: http.server.BaseHTTPRequestHandler) -> None:
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Transfer-Encoding", "chunked")
            handler.send_header("Connection", "close")
            handler.close_connection = True
            handler.end_headers()
            handler.wfile.write(b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body))
            handler.wfile.flush()

        self.engine.respond = respond
        stream, _ = self.body_outcome()
        self.assertTrue(stream.outcome.applied)

    def test_oversized_response_with_length_fails_closed(self) -> None:
        self.engine.respond = MockEngine.raw_reply(200, b" " * (64 * 1024 + 1))
        stream, response = self.body_outcome()
        self.assert_untouched(stream, response, "response-too-large")

    def test_oversized_response_without_length_fails_closed(self) -> None:
        self.engine.respond = MockEngine.raw_reply(200, b" " * (64 * 1024 + 1), send_length=False)
        stream, response = self.body_outcome()
        self.assert_untouched(stream, response, "response-too-large")

    def test_response_at_limit_is_accepted(self) -> None:
        document = json.dumps(enforced_response()).encode("utf-8")
        body = document + b" " * (64 * 1024 - len(document))
        self.engine.respond = MockEngine.raw_reply(200, body)
        stream, _ = self.body_outcome()
        self.assertTrue(stream.outcome.applied)

    def test_saturated_in_flight_slots_fail_closed_as_busy(self) -> None:
        release = threading.Event()
        started = threading.Semaphore(0)

        def stuck_exchange(exchange: Any, body: bytes, authorization: Optional[str]) -> None:
            started.release()
            release.wait(5.0)

        processor = self.make_processor(max_in_flight=2)
        try:
            with mock.patch.object(processor, "_exchange", side_effect=stuck_exchange):
                first = [self.body_outcome(processor)[0].outcome.reason for _ in range(2)]
                self.assertTrue(started.acquire(timeout=1.0) and started.acquire(timeout=1.0))
                busy_started = time.monotonic()
                stream, response = self.body_outcome(processor)
                busy_elapsed = time.monotonic() - busy_started
        finally:
            release.set()
        self.assertEqual(first, ["timeout", "timeout"])
        self.assert_untouched(stream, response, "busy")
        self.assertLess(busy_elapsed, 0.1)
        self.assertEqual(self.engine.requests, [])
        deadline = time.monotonic() + 2.0
        reason = self.body_outcome(processor)[0].outcome.reason
        while reason == "busy" and time.monotonic() < deadline:
            time.sleep(0.02)
            reason = self.body_outcome(processor)[0].outcome.reason
        self.assertEqual(reason, "advisory-only")

    def test_in_flight_slot_released_after_worker_error(self) -> None:
        processor = self.make_processor(max_in_flight=1)
        with mock.patch.object(processor, "_exchange", side_effect=RuntimeError("boom")):
            for _ in range(3):
                self.assertEqual(self.body_outcome(processor)[0].outcome.reason, "internal-error")
        self.assertEqual(self.body_outcome(processor)[0].outcome.reason, "advisory-only")


class TransportConfigTests(unittest.TestCase):
    def test_connection_refused_fails_closed(self) -> None:
        processor = OipsExtProcProcessor(CLOSED_PORT_URL, authorization_env=None)
        stream = processor.new_stream()
        processor.handle(stream, headers_message())
        response = processor.handle(stream, body_message())
        self.assertEqual(response, {"request_body": {"response": {"status": "CONTINUE"}}})
        self.assertIn(stream.outcome.reason, ("network-error", "timeout"))

    def test_non_loopback_cleartext_is_rejected(self) -> None:
        for url in ("http://10.0.0.5:8091/v1/placement/decision", "http://placement.internal/v1/placement/decision",
                    "http://localhost:8091/v1/placement/decision"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    OipsExtProcProcessor(url)

    def test_non_loopback_cleartext_allowed_when_explicit(self) -> None:
        processor = OipsExtProcProcessor("http://10.0.0.5:8091/v1/placement/decision", allow_insecure_http=True)
        self.assertEqual(processor._host, "10.0.0.5")

    def test_loopback_and_https_are_accepted(self) -> None:
        for url in ("http://127.0.0.1:8091/v1/placement/decision", "http://[::1]:8091/v1/placement/decision",
                    "https://placement.example/v1/placement/decision"):
            with self.subTest(url=url):
                OipsExtProcProcessor(url)

    def test_bad_urls_are_rejected(self) -> None:
        for url in ("ftp://127.0.0.1/x", "http:///x", "http://u:p@127.0.0.1/x", "http://127.0.0.1/x?q=1",
                    "http://127.0.0.1:99999/x", 7):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    OipsExtProcProcessor(url)  # type: ignore[arg-type]

    def test_bad_limits_are_rejected(self) -> None:
        for kwargs in ({"timeout": 0}, {"timeout": float("nan")}, {"timeout": 31}, {"timeout": True},
                       {"max_response_bytes": 0}, {"max_in_flight": 0}, {"max_body_bytes": True},
                       {"default_output_tokens": -1}, {"stage_route_id": "bad id"}, {"authorization_env": ""},
                       {"trusted_peers": ["not-an-ip"]}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    OipsExtProcProcessor(**kwargs)

    def test_defaults(self) -> None:
        processor = OipsExtProcProcessor()
        self.assertEqual(processor.timeout, 0.2)
        self.assertEqual(processor.max_response_bytes, 64 * 1024)
        self.assertEqual(processor.max_in_flight, 32)
        self.assertEqual(processor.trusted_peers, ())
        self.assertFalse(processor.allow_insecure_http)

    def test_from_env(self) -> None:
        processor = OipsExtProcProcessor.from_env({
            "OIPS_PLACEMENT_URL": "https://placement.example/v1/placement/decision",
            "OIPS_PLACEMENT_AUTHORIZATION_ENV": "",
            "OIPS_PLACEMENT_TIMEOUT_S": "0.5",
            "OIPS_PLACEMENT_MAX_RESPONSE_BYTES": "1024",
            "OIPS_PLACEMENT_MAX_IN_FLIGHT": "4",
            "OIPS_EXT_PROC_MAX_BODY_BYTES": "2048",
            "OIPS_TRUSTED_PEERS": "10.0.0.0/8, ::1",
            "OIPS_STAGE_ROUTE_ID": "agent-route",
            "OIPS_DEFAULT_OUTPUT_TOKENS": "128",
        })
        self.assertIsNone(processor.authorization_env)
        self.assertEqual(processor.timeout, 0.5)
        self.assertEqual(processor.max_response_bytes, 1024)
        self.assertEqual(processor.max_in_flight, 4)
        self.assertEqual(processor.max_body_bytes, 2048)
        self.assertEqual(len(processor.trusted_peers), 2)
        self.assertEqual(processor.stage_route_id, "agent-route")
        self.assertEqual(processor.default_output_tokens, 128)


# ---------------------------------------------------------------------------
# Stream phases
# ---------------------------------------------------------------------------


class PhaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.processor = OipsExtProcProcessor(CLOSED_PORT_URL, authorization_env=None)
        patcher = mock.patch.object(self.processor, "_post", side_effect=AssertionError("network used"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_pair(self, headers: Dict[str, Any], *bodies: Dict[str, Any]) -> Tuple[ext.ExtProcStream, List[Dict[str, Any]]]:
        stream = self.processor.new_stream()
        responses = [self.processor.handle(stream, headers)]
        responses += [self.processor.handle(stream, body) for body in bodies]
        return stream, responses

    def test_routes_without_placement_send_nothing(self) -> None:
        cases = {
            "unsupported-route": headers_message(method="GET"),
            "unsupported-content-type": headers_message(content_type="text/plain"),
        }
        cases["unsupported-route"]["request_headers"]["headers"]["headers"][1]["value"] = "/v1/models"
        for reason, headers in cases.items():
            with self.subTest(reason=reason):
                stream, responses = self.run_pair(headers, body_message())
                self.assertEqual(responses[1], {"request_body": {"response": {"status": "CONTINUE"}}})
                self.assertEqual(stream.outcome.reason, reason)
        stream, _ = self.run_pair(headers_message(path="/v2/chat/completions"), body_message())
        self.assertEqual(stream.outcome.reason, "unsupported-route")
        stream, _ = self.run_pair(headers_message(content_type=None), body_message())
        self.assertEqual(stream.outcome.reason, "unsupported-content-type")

    def test_headers_only_request_needs_no_body_phase(self) -> None:
        stream, responses = self.run_pair(headers_message(end_of_stream=True))
        self.assertEqual(responses[0], {"request_headers": {"response": {"status": "CONTINUE"}}})
        self.assertEqual(stream.skip_reason, "no-body")

    def test_partial_body_is_never_placed_or_rewritten(self) -> None:
        stream, responses = self.run_pair(headers_message(), body_message(end_of_stream=False),
                                          body_message(end_of_stream=True))
        for response in responses[1:]:
            self.assertEqual(response, {"request_body": {"response": {"status": "CONTINUE"}}})
        self.assertEqual(stream.outcome.reason, "partial-body")

    def test_body_without_headers_phase_is_never_placed(self) -> None:
        stream = self.processor.new_stream()
        response = self.processor.handle(stream, body_message())
        self.assertEqual(response, {"request_body": {"response": {"status": "CONTINUE"}}})
        self.assertEqual(stream.outcome.reason, "no-request-headers")

    def test_malformed_request_body_is_untouched(self) -> None:
        for raw in (b"not json", b"[1]", b'{"model":"a","model":"b"}', b"\xff\xfe", b'{"x": Infinity}'):
            with self.subTest(raw=raw):
                stream, responses = self.run_pair(headers_message(), body_message(raw=raw))
                self.assertEqual(responses[1], {"request_body": {"response": {"status": "CONTINUE"}}})
                self.assertEqual(stream.outcome.reason, "malformed-request-body")

    def test_oversized_request_body_is_untouched(self) -> None:
        processor = OipsExtProcProcessor(CLOSED_PORT_URL, authorization_env=None, max_body_bytes=16)
        stream = processor.new_stream()
        processor.handle(stream, headers_message())
        response = processor.handle(stream, body_message())
        self.assertEqual(response, {"request_body": {"response": {"status": "CONTINUE"}}})
        self.assertEqual(stream.outcome.reason, "request-body-too-large")

    def test_request_trailers_are_scrubbed(self) -> None:
        stream = self.processor.new_stream()
        trailers = {"request_trailers": {"trailers": {"headers": [
            {"key": "X-OIPS-App", "value": "billing"},
            {"key": "x-bowline-agent-signals", "raw_value": b'["write"]'},
            {"key": "x-oips-app", "value": "again"},
            {"key": "grpc-status", "value": "0"},
        ]}}}
        self.assertEqual(self.processor.handle(stream, trailers), {"request_trailers": {
            "header_mutation": {"remove_headers": ["x-oips-app", "x-bowline-agent-signals"]}}})
        clean = {"request_trailers": {"trailers": {"headers": [{"key": "grpc-status", "value": "0"}]}}}
        self.assertEqual(self.processor.handle(stream, clean), {"request_trailers": {}})

    def test_body_after_trailers_is_never_placed(self) -> None:
        trailers = {"request_trailers": {"trailers": {"headers": [{"key": "grpc-status", "value": "0"}]}}}
        stream, responses = self.run_pair(headers_message(), trailers, body_message())
        self.assertEqual(responses[2], {"request_body": {"response": {"status": "CONTINUE"}}})
        self.assertEqual(stream.phase, "done")
        self.assertIsNone(stream.placement_request)
        self.assertEqual(stream.outcome.reason, "body-after-trailers")

    def test_trailers_after_partial_body_end_the_stream(self) -> None:
        trailers = {"request_trailers": {"trailers": {"headers": [{"key": "x-oips-app", "value": "a"}]}}}
        stream, responses = self.run_pair(headers_message(), body_message(end_of_stream=False), trailers,
                                          body_message())
        self.assertEqual(responses[2], {"request_trailers": {"header_mutation": {"remove_headers": ["x-oips-app"]}}})
        self.assertEqual(responses[3], {"request_body": {"response": {"status": "CONTINUE"}}})
        self.assertEqual(stream.phase, "done")
        self.assertEqual(stream.outcome.reason, "partial-body")
        with self.assertRaises(ProtocolError):
            self.processor.handle(stream, headers_message())

    def test_other_phases_pass_through(self) -> None:
        stream = self.processor.new_stream()
        for phase in ("response_headers", "response_body", "response_trailers"):
            with self.subTest(phase=phase):
                self.assertEqual(self.processor.handle(stream, {phase: {}}), {phase: {}})

    def test_protocol_errors(self) -> None:
        for request in ({}, {"request_headers": {}, "request_body": {}}, {"request_headers": []}, [], None):
            with self.subTest(request=request):
                with self.assertRaises(ProtocolError):
                    self.processor.handle(self.processor.new_stream(), request)  # type: ignore[arg-type]
        stream = self.processor.new_stream()
        self.processor.handle(stream, headers_message())
        with self.assertRaises(ProtocolError):
            self.processor.handle(stream, headers_message())

    def test_process_drives_a_full_stream(self) -> None:
        responses = list(self.processor.process(iter([headers_message([("x-oips-app", "a")], end_of_stream=True)])))
        self.assertEqual(responses, [{"request_headers": {"response": {
            "status": "CONTINUE", "header_mutation": {"remove_headers": ["x-oips-app"]}, "clear_route_cache": True}}}])


# ---------------------------------------------------------------------------
# gRPC shim conversion, with stand-ins for the generated protobuf classes
# ---------------------------------------------------------------------------


class _Message:
    """A stand-in for a generated protobuf message: it records its constructor arguments."""

    def __init__(self, **fields: Any) -> None:
        self.fields = fields

    def __eq__(self, other: Any) -> bool:
        return type(self) is type(other) and self.fields == other.fields

    def __repr__(self) -> str:
        return "%s(%r)" % (type(self).__name__, self.fields)


def fake_modules(bytes_body: bool = False) -> types.SimpleNamespace:
    def message_type(name: str, **constants: Any) -> type:
        return type(name, (_Message,), dict(constants))

    immediate = message_type("ImmediateResponse")
    immediate.DESCRIPTOR = types.SimpleNamespace(  # type: ignore[attr-defined]
        fields_by_name={"body": types.SimpleNamespace(type=12 if bytes_body else 9)}
    )
    pb = types.SimpleNamespace(
        ProcessingResponse=message_type("ProcessingResponse"),
        HeadersResponse=message_type("HeadersResponse"),
        BodyResponse=message_type("BodyResponse"),
        TrailersResponse=message_type("TrailersResponse"),
        CommonResponse=message_type("CommonResponse", CONTINUE=0, CONTINUE_AND_REPLACE=1),
        HeaderMutation=message_type("HeaderMutation"),
        BodyMutation=message_type("BodyMutation"),
        ImmediateResponse=immediate,
    )
    core_pb = types.SimpleNamespace(
        HeaderValue=message_type("HeaderValue"),
        HeaderValueOption=message_type("HeaderValueOption", OVERWRITE_IF_EXISTS_OR_ADD=2),
    )
    status_pb = types.SimpleNamespace(HttpStatus=message_type("HttpStatus"))
    servers: List[FakeAioServer] = []

    def aio_server(**kwargs: Any) -> FakeAioServer:
        server = FakeAioServer(**kwargs)
        servers.append(server)
        return server

    def sync_server(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("the synchronous grpc.server must not be used")

    grpc = types.SimpleNamespace(StatusCode=types.SimpleNamespace(INVALID_ARGUMENT="INVALID_ARGUMENT"),
                                 aio=types.SimpleNamespace(server=aio_server), server=sync_server)

    def add_servicer(servicer: Any, server: FakeAioServer) -> None:
        server.servicer = servicer

    pb_grpc = types.SimpleNamespace(ExternalProcessorServicer=object,
                                    add_ExternalProcessorServicer_to_server=add_servicer)
    return types.SimpleNamespace(grpc=grpc, pb=pb, pb_grpc=pb_grpc, core_pb=core_pb, status_pb=status_pb,
                                 struct_to_dict=lambda struct: dict(struct), servers=servers)


class FakeAioServer:
    """A stand-in for `grpc.aio.Server`. It records its options and listen addresses."""

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.servicer: Any = None
        self.insecure: List[str] = []
        self.secure: List[Tuple[str, Any]] = []
        self.started = False

    def add_insecure_port(self, address: str) -> int:
        self.insecure.append(address)
        return 1

    def add_secure_port(self, address: str, credentials: Any) -> int:
        self.secure.append((address, credentials))
        return 1

    async def start(self) -> None:
        self.started = True

    async def wait_for_termination(self, timeout: Optional[float] = None) -> bool:
        return True


async def _requests(messages: Sequence[Any]) -> Any:
    for message in messages:
        yield message


def drive(servicer: Any, messages: Sequence[Any], context: Any = None) -> List[Any]:
    """Run one async `Process` stream to its end and collect the responses."""

    async def collect() -> List[Any]:
        return [response async for response in servicer.Process(_requests(messages), context)]

    return asyncio.run(collect())


class _Request:
    """A stand-in for a `ProcessingRequest` message."""

    def __init__(self, phase: Optional[str], inner: Any = None, attributes: Optional[Dict[str, Any]] = None) -> None:
        self._phase = phase
        self.attributes = attributes or {}
        if phase is not None:
            setattr(self, phase, inner)

    def WhichOneof(self, name: str) -> Optional[str]:  # noqa: N802
        assert name == "request"
        return self._phase


def proto_headers(pairs: Sequence[Tuple[str, bytes]], end_of_stream: bool = False) -> Any:
    entries = [types.SimpleNamespace(key=k, value="", raw_value=v) for k, v in pairs]
    return types.SimpleNamespace(headers=types.SimpleNamespace(headers=entries), end_of_stream=end_of_stream,
                                 attributes={})


class GrpcShimTests(unittest.TestCase):
    def test_request_from_proto_headers_and_body(self) -> None:
        message = _Request("request_headers", proto_headers([(":path", b"/v1/chat/completions")]),
                           {ext.EXT_PROC_NAMESPACE: {"source.address": TRUSTED_PEER}})
        converted = ext.request_from_proto(message, dict)
        self.assertEqual(converted["attributes"], {ext.EXT_PROC_NAMESPACE: {"source.address": TRUSTED_PEER}})
        self.assertEqual(converted["request_headers"]["headers"]["headers"],
                         [{"key": ":path", "value": "", "raw_value": b"/v1/chat/completions"}])
        body = _Request("request_body", types.SimpleNamespace(body=b"{}", end_of_stream=True))
        self.assertEqual(ext.request_from_proto(body, dict), {"request_body": {"body": b"{}", "end_of_stream": True}})
        self.assertEqual(ext.request_from_proto(_Request(None), dict), {})

    def test_response_to_proto_scrub_and_body_mutation(self) -> None:
        modules = fake_modules()
        pb, core_pb = modules.pb, modules.core_pb
        scrub = ext._continue("request_headers", {"remove_headers": ["x-oips-app"]}, clear_route_cache=True)
        self.assertEqual(
            ext.response_to_proto(scrub, modules),
            pb.ProcessingResponse(request_headers=pb.HeadersResponse(response=pb.CommonResponse(
                status=0, header_mutation=pb.HeaderMutation(set_headers=[], remove_headers=["x-oips-app"]),
                clear_route_cache=True))),
        )
        rewrite = ext._continue("request_body", {"set_headers": [ext._header_option("content-length", "2")]},
                                body=b"{}")
        expected_option = core_pb.HeaderValueOption(header=core_pb.HeaderValue(key="content-length", raw_value=b"2"),
                                                    append_action=2)
        self.assertEqual(
            ext.response_to_proto(rewrite, modules),
            pb.ProcessingResponse(request_body=pb.BodyResponse(response=pb.CommonResponse(
                status=0, header_mutation=pb.HeaderMutation(set_headers=[expected_option], remove_headers=[]),
                body_mutation=pb.BodyMutation(body=b"{}")))),
        )
        self.assertEqual(ext.response_to_proto({"response_trailers": {}}, modules),
                         pb.ProcessingResponse(response_trailers=pb.TrailersResponse()))
        trailers = {"request_trailers": {"header_mutation": {"remove_headers": ["x-oips-app"]}}}
        self.assertEqual(
            ext.response_to_proto(trailers, modules),
            pb.ProcessingResponse(request_trailers=pb.TrailersResponse(
                header_mutation=pb.HeaderMutation(set_headers=[], remove_headers=["x-oips-app"]))),
        )

    def test_request_from_proto_trailers(self) -> None:
        trailers = types.SimpleNamespace(trailers=types.SimpleNamespace(headers=[
            types.SimpleNamespace(key="x-oips-app", value="", raw_value=b"billing")]))
        self.assertEqual(ext.request_from_proto(_Request("request_trailers", trailers), dict),
                         {"request_trailers": {"trailers": {"headers": [
                             {"key": "x-oips-app", "value": "", "raw_value": b"billing"}]}}})

    def test_response_to_proto_immediate_response_string_and_bytes_body(self) -> None:
        for bytes_body, expected_body in ((False, ext.REJECT_BODY), (True, ext.REJECT_BODY.encode("utf-8"))):
            with self.subTest(bytes_body=bytes_body):
                modules = fake_modules(bytes_body)
                converted = ext.response_to_proto(ext._reject_response(), modules)
                immediate = converted.fields["immediate_response"]
                self.assertEqual(immediate.fields["status"], modules.status_pb.HttpStatus(code=400))
                self.assertEqual(immediate.fields["body"], expected_body)
                self.assertEqual(immediate.fields["details"], ext.REJECT_DETAILS)

    def test_servicer_drives_stream_and_stops_after_rejection(self) -> None:
        modules = fake_modules()
        processor = OipsExtProcProcessor(CLOSED_PORT_URL, authorization_env=None, trusted_peers=[TRUSTED_NET])
        servicer = ext.make_servicer(processor, modules)
        headers = proto_headers([(":method", b"POST"), (":path", b"/v1/chat/completions"),
                                 (HEADER_NAME_SENTINEL, b"1")])
        attributes = {ext.EXT_PROC_NAMESPACE: {"source.address": TRUSTED_PEER}}
        body = _Request("request_body", types.SimpleNamespace(body=b"{}", end_of_stream=True))
        responses = drive(servicer, [_Request("request_headers", headers, attributes), body])
        self.assertEqual(len(responses), 1)
        self.assertIn("immediate_response", responses[0].fields)
        self.assertNotIn("sentinel", repr(responses[0]).lower())

    def test_servicer_aborts_on_protocol_error(self) -> None:
        modules = fake_modules()
        processor = OipsExtProcProcessor(CLOSED_PORT_URL, authorization_env=None)
        context = mock.AsyncMock()
        responses = drive(ext.make_servicer(processor, modules), [_Request(None)], context)
        self.assertEqual(responses, [])
        context.abort.assert_awaited_once_with("INVALID_ARGUMENT", "unsupported processing request")

    def test_servicer_process_is_async(self) -> None:
        servicer = ext.make_servicer(OipsExtProcProcessor(authorization_env=None), fake_modules())
        self.assertTrue(inspect.isasyncgenfunction(type(servicer).Process))

    def test_waiting_streams_hold_no_worker_thread(self) -> None:
        modules = fake_modules()
        processor = OipsExtProcProcessor(CLOSED_PORT_URL, authorization_env=None)
        advisory = PlacementOutcome(applied=False, reason="advisory-only")
        headers = proto_headers([(":method", b"POST"), (":path", b"/v1/chat/completions"),
                                 ("content-type", b"application/json")])
        body = types.SimpleNamespace(body=json.dumps(chat_document()).encode("utf-8"), end_of_stream=True)
        from concurrent import futures

        executor = futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="oips-test-placement")
        self.addCleanup(executor.shutdown, wait=True)
        servicer = ext.make_servicer(processor, modules, executor=executor)
        waiting = 64

        async def scenario() -> Tuple[List[Any], int, int]:
            release = asyncio.Event()

            async def slow_upload() -> Any:
                yield _Request("request_headers", headers)
                await release.wait()
                yield _Request("request_body", body)

            async def run(requests: Any) -> List[Any]:
                return [response async for response in servicer.Process(requests, None)]

            threads_before = threading.active_count()
            slow = [asyncio.ensure_future(run(slow_upload())) for _ in range(waiting)]
            await asyncio.sleep(0.05)
            fast = await asyncio.wait_for(
                run(_requests([_Request("request_headers", headers), _Request("request_body", body)])), 2.0)
            threads_during = threading.active_count()
            release.set()
            done = await asyncio.wait_for(asyncio.gather(*slow), 5.0)
            return [fast] + list(done), threads_before, threads_during

        with mock.patch.object(processor, "decide", return_value=advisory):
            results, threads_before, threads_during = asyncio.run(scenario())
        self.assertEqual(len(results), waiting + 1)
        self.assertTrue(all(len(responses) == 2 for responses in results))
        self.assertLessEqual(threads_during - threads_before, 2)

    def test_body_phase_runs_off_the_event_loop(self) -> None:
        modules = fake_modules()
        processor = OipsExtProcProcessor(CLOSED_PORT_URL, authorization_env=None)
        seen: List[str] = []

        def decide(request: Dict[str, Any]) -> PlacementOutcome:
            seen.append(threading.current_thread().name)
            return PlacementOutcome(applied=False, reason="advisory-only")

        from concurrent import futures

        executor = futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="oips-test-placement")
        self.addCleanup(executor.shutdown, wait=True)
        headers = proto_headers([(":method", b"POST"), (":path", b"/v1/chat/completions"),
                                 ("content-type", b"application/json")])
        body = types.SimpleNamespace(body=json.dumps(chat_document()).encode("utf-8"), end_of_stream=True)
        with mock.patch.object(processor, "decide", side_effect=decide):
            responses = drive(ext.make_servicer(processor, modules, executor=executor),
                              [_Request("request_headers", headers), _Request("request_body", body)])
        self.assertEqual(len(responses), 2)
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0].startswith("oips-test-placement"), seen)

    def test_serve_rejects_plaintext_non_loopback_listener(self) -> None:
        for address in ("0.0.0.0:50051", "[::]:50051", "unix-abstract:oips", "unix:", "unix://", "unix://relative"):
            with self.subTest(address=address):
                with mock.patch.object(ext, "load_envoy_modules", side_effect=AssertionError("modules loaded")):
                    with self.assertRaises(ValueError):
                        ext.serve(OipsExtProcProcessor(), address)

    def run_serve(self, processor: OipsExtProcProcessor, address: str, **kwargs: Any) -> FakeAioServer:
        modules = fake_modules()
        with mock.patch.object(ext, "load_envoy_modules", return_value=modules):
            ext.serve(processor, address, **kwargs)
        self.assertEqual(len(modules.servers), 1)
        server = modules.servers[0]
        self.assertTrue(server.started)
        self.assertIsNotNone(server.servicer)
        return server

    def test_serve_uses_async_server_with_body_sized_message_limits(self) -> None:
        server = self.run_serve(OipsExtProcProcessor(authorization_env=None), "127.0.0.1:50051")
        options = dict(server.kwargs["options"])
        self.assertEqual(options["grpc.max_receive_message_length"], 8 * 1024 * 1024 + 1_048_576)
        self.assertEqual(options["grpc.max_send_message_length"], 8 * 1024 * 1024 + 1_048_576)
        self.assertGreaterEqual(options["grpc.max_receive_message_length"], 9 * 1024 * 1024)
        self.assertEqual(server.insecure, ["127.0.0.1:50051"])

    def test_message_limits_follow_body_limit(self) -> None:
        large = OipsExtProcProcessor(authorization_env=None, max_body_bytes=32 * 1024 * 1024)
        self.assertEqual(dict(ext.grpc_server_options(large))["grpc.max_receive_message_length"],
                         32 * 1024 * 1024 + 1_048_576)
        small = OipsExtProcProcessor(authorization_env=None, max_body_bytes=2048)
        self.assertEqual(dict(ext.grpc_server_options(small))["grpc.max_send_message_length"],
                         8 * 1024 * 1024 + 1_048_576)

    def test_serve_accepts_unix_socket_paths(self) -> None:
        for address in ("unix:/run/oips/ext_proc.sock", "unix:///run/oips/ext_proc.sock", "unix:ext_proc.sock"):
            with self.subTest(address=address):
                server = self.run_serve(OipsExtProcProcessor(authorization_env=None), address)
                self.assertEqual(server.insecure, [address])

    def test_serve_secure_port_with_credentials(self) -> None:
        credentials = object()
        server = self.run_serve(OipsExtProcProcessor(authorization_env=None), "0.0.0.0:50051",
                                server_credentials=credentials)
        self.assertEqual(server.secure, [("0.0.0.0:50051", credentials)])
        self.assertEqual(server.insecure, [])

    def test_trusted_peers_over_plaintext_tcp_logs_a_warning(self) -> None:
        processor = OipsExtProcProcessor(authorization_env=None, trusted_peers=[TRUSTED_NET])
        with self.assertLogs(ext.LOGGER_NAME, level="WARNING") as captured:
            self.run_serve(processor, "127.0.0.1:50051")
        self.assertTrue(any("unix" in line and "mTLS" in line for line in captured.output))
        with self.assertNoLogs(ext.LOGGER_NAME, level="WARNING"):
            self.run_serve(processor, "unix:/run/oips/ext_proc.sock")
            self.run_serve(processor, "127.0.0.1:50051", server_credentials=object())

    def test_serve_rejects_bad_worker_count(self) -> None:
        for workers in (0, -1, True):
            with self.subTest(workers=workers):
                with self.assertRaises(ValueError):
                    ext.serve(OipsExtProcProcessor(authorization_env=None), "127.0.0.1:50051", max_workers=workers)


# ---------------------------------------------------------------------------
# Example Envoy configuration
# ---------------------------------------------------------------------------


class EnvoyConfigTests(unittest.TestCase):
    def test_example_listener_binds_loopback_only(self) -> None:
        text = (HERE / "envoy.yaml").read_text(encoding="utf-8")
        listener = text.split("http_filters:", 1)[0]
        self.assertRegex(listener, r"socket_address:\s*\{\s*address:\s*127\.0\.0\.1,\s*port_value:\s*8080\s*\}")
        self.assertIsNone(re.search(r"address:\s*0\.0\.0\.0", text))
        self.assertIn("transport_socket", listener)


if __name__ == "__main__":
    unittest.main()
