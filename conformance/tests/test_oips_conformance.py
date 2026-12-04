# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the OIPS v1 conformance runner. Standard library only."""

from __future__ import annotations

import copy
import hashlib
import http.client
import http.server
import io
import json
import os
import socket
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import oips_conformance as oc  # noqa: E402

VALIDATOR = oc.Validator.from_directory()
VECTORS = oc.load_vectors()
BY_ID = {vector["id"]: vector for vector in VECTORS["vectors"]}


def run_main(*argv: str) -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = oc.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def inline_validator(schema: Dict[str, Any], extra: Optional[Dict[str, Any]] = None) -> oc.Validator:
    schema = dict(schema)
    schema.setdefault("$schema", "https://json-schema.org/draft/2020-12/schema")
    schema.setdefault("$id", "https://example.test/root.json")
    registry = {schema["$id"]: schema}
    registry.update(extra or {})
    return oc.Validator(registry)


# ---------------------------------------------------------------------------
# Validator
# ---------------------------------------------------------------------------


class ValidatorKeywordTests(unittest.TestCase):
    def check(self, schema: Dict[str, Any], valid: list, invalid: list) -> None:
        validator = inline_validator(schema)
        self.assertEqual(validator.check_schema("https://example.test/root.json"), [])
        for instance in valid:
            self.assertEqual(validator.validate(instance, "https://example.test/root.json"), [], instance)
        for instance in invalid:
            self.assertNotEqual(validator.validate(instance, "https://example.test/root.json"), [], instance)

    def test_type_distinguishes_boolean_from_integer(self) -> None:
        self.check({"type": "integer"}, [0, 7, 2.0], [True, False, 2.5, "1", None])
        self.check({"type": "number"}, [0, 1.5], [True, "1"])
        self.check({"type": ["string", "null"]}, ["a", None], [0, []])

    def test_enum_and_const_use_json_equality(self) -> None:
        self.check({"enum": [1, "a", None]}, [1, 1.0, "a", None], [True, "b"])
        self.check({"const": False}, [False], [0, None])
        self.check({"const": {"a": [1, 2]}}, [{"a": [1, 2.0]}], [{"a": [2, 1]}])

    def test_required_properties_and_additional_properties(self) -> None:
        schema = {
            "type": "object",
            "required": ["a"],
            "properties": {"a": {"type": "integer"}},
            "additionalProperties": False,
        }
        self.check(schema, [{"a": 1}], [{}, {"a": "x"}, {"a": 1, "b": 2}])
        schema = {"type": "object", "additionalProperties": {"type": "integer"}}
        self.check(schema, [{"x": 1}], [{"x": "1"}])

    def test_pattern_properties_and_property_names(self) -> None:
        schema = {
            "patternProperties": {"^n_": {"type": "integer"}},
            "additionalProperties": False,
            "propertyNames": {"maxLength": 4},
        }
        self.check(schema, [{"n_a": 1}], [{"n_a": "x"}, {"zz": 1}, {"n_abc": 1}])

    def test_min_and_max_properties(self) -> None:
        self.check({"minProperties": 1, "maxProperties": 2}, [{"a": 1}], [{}, {"a": 1, "b": 2, "c": 3}])

    def test_ecma_dollar_rejects_trailing_newline(self) -> None:
        schema = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
        good = "sha256:" + "a" * 64
        self.check(schema, [good], [good + "\n", "sha256:" + "A" * 64, "x" + good])

    def test_pattern_is_unanchored_search(self) -> None:
        self.check({"type": "string", "pattern": "\\S"}, ["a", "  a "], ["", "   "])

    def test_dollar_inside_character_class_is_literal(self) -> None:
        self.assertEqual(oc.translate_ecma_pattern("^[$]a$"), "^[$]a\\Z")
        self.assertEqual(oc.translate_ecma_pattern("a\\$"), "a\\$")

    def test_string_length_counts_code_points(self) -> None:
        self.check({"type": "string", "minLength": 2, "maxLength": 2}, ["ab", "éé"], ["a", "abc"])

    def test_numeric_bounds(self) -> None:
        self.check({"minimum": 0, "maximum": 1}, [0, 0.5, 1], [-0.01, 1.01])
        self.check({"exclusiveMinimum": 0, "exclusiveMaximum": 1}, [0.5], [0, 1])

    def test_array_keywords(self) -> None:
        self.check({"minItems": 1, "maxItems": 2}, [[1]], [[], [1, 2, 3]])
        self.check({"uniqueItems": True}, [[1, True], ["1", 1]], [[1, 1.0], [{"a": 1}, {"a": 1}]])
        self.check(
            {"prefixItems": [{"type": "integer"}, {"type": "string"}], "items": False},
            [[1, "a"], [1]],
            [[1, "a", 2], ["a"]],
        )
        self.check({"items": {"type": "integer"}}, [[1, 2]], [[1, "2"]])

    def test_contains_and_not_contains(self) -> None:
        self.check({"contains": {"const": "write"}}, [["write"], ["a", "write"]], [[], ["a"]])
        self.check({"not": {"contains": {"enum": ["write", "test-passed"]}}}, [[], ["exploration"]], [["write"], ["x", "test-passed"]])
        self.check({"contains": {"const": 1}, "minContains": 2, "maxContains": 2}, [[1, 1]], [[1], [1, 1, 1]])

    def test_one_of_requires_exactly_one_branch(self) -> None:
        schema = {"oneOf": [{"type": "integer"}, {"type": "number", "minimum": 5}]}
        validator = inline_validator(schema)
        self.assertEqual(validator.validate(3, "https://example.test/root.json"), [])
        self.assertIn("matches 2 oneOf branches", validator.validate(7, "https://example.test/root.json")[0])
        self.assertIn("matches no oneOf branch", validator.validate("x", "https://example.test/root.json")[0])

    def test_any_of_and_all_of(self) -> None:
        self.check({"anyOf": [{"type": "integer"}, {"type": "null"}]}, [1, None], ["a"])
        self.check({"allOf": [{"minimum": 1}, {"maximum": 3}]}, [2], [0, 4])

    def test_if_then_else(self) -> None:
        schema = {
            "if": {"properties": {"status": {"const": "uncertain"}}, "required": ["status"]},
            "then": {"properties": {"signals": {"not": {"contains": {"const": "write"}}}}},
            "else": {"required": ["label"]},
        }
        self.check(
            schema,
            [{"status": "uncertain", "signals": []}, {"status": "selected", "label": "a"}],
            [{"status": "uncertain", "signals": ["write"]}, {"status": "selected"}],
        )

    def test_boolean_schemas(self) -> None:
        self.check({"properties": {"a": True, "b": False}}, [{"a": 1}], [{"b": 1}])

    def test_local_and_cross_document_refs(self) -> None:
        other = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.test/other.json",
            "$defs": {"digest": {"type": "string", "pattern": "^[0-9a-f]{4}$"}},
        }
        schema = {
            "$defs": {"local": {"$ref": "other.json#/$defs/digest"}},
            "type": "object",
            "properties": {"d": {"$ref": "#/$defs/local"}},
        }
        validator = inline_validator(schema, {other["$id"]: other})
        self.assertEqual(validator.check_schema("https://example.test/root.json"), [])
        self.assertEqual(validator.validate({"d": "ab12"}, "https://example.test/root.json"), [])
        self.assertNotEqual(validator.validate({"d": "AB12"}, "https://example.test/root.json"), [])

    def test_json_pointer_escapes(self) -> None:
        schema = {"$defs": {"a/b": {"const": 1}, "c~d": {"const": 2}}, "anyOf": [{"$ref": "#/$defs/a~1b"}, {"$ref": "#/$defs/c~0d"}]}
        self.check(schema, [1, 2], [3])

    def test_check_schema_rejects_unsupported_keyword(self) -> None:
        validator = inline_validator({"type": "string", "format": "email"})
        self.assertTrue(any("unsupported keyword 'format'" in p for p in validator.check_schema("https://example.test/root.json")))

    def test_check_schema_rejects_unresolvable_ref(self) -> None:
        validator = inline_validator({"$ref": "#/$defs/missing"})
        self.assertTrue(any("unresolvable" in p for p in validator.check_schema("https://example.test/root.json")))

    def test_ref_cycle_is_bounded(self) -> None:
        validator = inline_validator({"$defs": {"loop": {"$ref": "#/$defs/loop"}}, "$ref": "#/$defs/loop"})
        with self.assertRaises(oc.SchemaError):
            validator.validate(1, "https://example.test/root.json")


class StrictJsonTests(unittest.TestCase):
    def test_rejects_non_finite_and_duplicates(self) -> None:
        for text in ("NaN", "[Infinity]", "1e400", "{\"a\":1,\"a\":2}"):
            with self.assertRaises(ValueError, msg=text):
                oc.loads_strict(text)
        self.assertEqual(oc.loads_strict("{\"a\":1.5}"), {"a": 1.5})


# ---------------------------------------------------------------------------
# Schemas and vectors
# ---------------------------------------------------------------------------


class SchemaTests(unittest.TestCase):
    def test_all_six_schemas_are_clean(self) -> None:
        problems = VALIDATOR.check_schemas()
        self.assertEqual(len(problems), 6)
        for uri, found in problems.items():
            self.assertTrue(uri.startswith("https://oips.dev/schemas/v1/"))
            self.assertEqual(found, [], uri)

    def test_routing_vocabulary_is_identical_everywhere(self) -> None:
        expected = list(oc.ROUTING_SIGNALS)
        for ref in (
            "placement-decision.schema.json#/$defs/routingSignal",
            "stage-routing.schema.json#/$defs/routingSignal",
            "signal-projection.schema.json#/$defs/routingSignal",
        ):
            node, _ = VALIDATOR._resolve("https://oips.dev/schemas/v1/" + ref, oc.SCHEMA_BASE)
            self.assertEqual(node["enum"], expected, ref)

    def test_placement_schema_has_no_raw_key_field(self) -> None:
        node, _ = VALIDATOR._resolve(oc.SCHEMA_BASE + "placement-decision.schema.json#/$defs/workload", oc.SCHEMA_BASE)
        self.assertNotIn("api_key", node["properties"])
        self.assertIs(node["additionalProperties"], False)


class VectorTests(unittest.TestCase):
    def test_fifteen_vectors_in_order(self) -> None:
        ids = [vector["id"] for vector in VECTORS["vectors"]]
        self.assertEqual(ids, ["OIPS-TC-%03d" % n for n in range(1, 16)])
        for vector in VECTORS["vectors"]:
            for key in ("id", "profile", "expect_valid", "schema", "description", "payload"):
                self.assertIn(key, vector)
            self.assertIn(vector["profile"], oc.PROFILES)
            if not vector["expect_valid"]:
                for case in vector["payload"]:
                    self.assertTrue(case.get("reason"), "%s %s" % (vector["id"], case["case"]))

    def test_every_vector_passes(self) -> None:
        for vector in VECTORS["vectors"]:
            with self.subTest(vector=vector["id"]):
                result = oc.run_vector(vector, VALIDATOR)
                self.assertEqual(result["status"], "PASS", json.dumps(result, indent=1))

    def test_profile_requirements_reference_existing_vectors(self) -> None:
        for profile, ids in oc.PROFILE_REQUIREMENTS.items():
            for tc in ids:
                self.assertIn(tc, BY_ID, profile)
            for vector in VECTORS["vectors"]:
                if vector["profile"] == profile:
                    self.assertIn(vector["id"], ids)

    def test_negative_vector_fails_when_documents_become_valid(self) -> None:
        vector = copy.deepcopy(BY_ID["OIPS-TC-007"])
        for case in vector["payload"]:
            case["document"] = {"status": "selected", "signals": ["write"]}
            case["schema"] = "signal-projection.schema.json"
        result = oc.run_vector(vector, VALIDATOR)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("must be rejected", result["cases"][0]["detail"])

    def test_negative_vector_fails_on_wrong_reason(self) -> None:
        vector = copy.deepcopy(BY_ID["OIPS-TC-003"])
        vector["payload"][0]["reason"] = "a reason no validator emits"
        result = oc.run_vector(vector, VALIDATOR)
        self.assertEqual(result["status"], "FAIL")

    def test_positive_vector_fails_on_tampered_digest(self) -> None:
        vector = copy.deepcopy(BY_ID["OIPS-TC-011"])
        vector["payload"][1]["document"]["fit_sha256"] = "0" * 64
        result = oc.run_vector(vector, VALIDATOR)
        self.assertEqual(result["status"], "FAIL")
        details = " ".join(c["detail"] for c in result["cases"])
        self.assertIn("acceptance fit_sha256 does not match the fit bytes", details)

    def test_fit_never_claims_quality(self) -> None:
        fit = copy.deepcopy(BY_ID["OIPS-TC-011"]["payload"][0]["document"])
        fit["quality_accepted"] = True
        self.assertNotEqual(VALIDATOR.validate(fit, "confidence-fit.schema.json#/$defs/confidenceFit"), [])

    def test_quality_status_rules(self) -> None:
        ref = "confidence-fit.schema.json#/$defs/engineQualityStatus"
        digest = "a" * 64
        good = {"ready": True, "calibrated": True, "quality_accepted": True, "calibration_fit_sha256": digest, "acceptance_sha256": digest}
        self.assertEqual(VALIDATOR.validate(good, ref), [])
        self.assertNotEqual(VALIDATOR.validate(dict(good, calibrated=False), ref), [])
        self.assertNotEqual(VALIDATOR.validate(dict(good, quality_accepted=False), ref), [])
        uncalibrated = {"ready": True, "calibrated": False, "quality_accepted": False, "calibration_fit_sha256": None}
        self.assertEqual(VALIDATOR.validate(uncalibrated, ref), [])
        self.assertNotEqual(VALIDATOR.validate(dict(uncalibrated, calibration_fit_sha256=digest), ref), [])

    def test_evidence_bundle_rejects_content(self) -> None:
        bundle = copy.deepcopy(BY_ID["OIPS-TC-013"]["payload"][0]["document"])
        bundle["disclosure"]["integrity_warnings"] = ["Bearer leaked-token"]
        self.assertIn("value carries a bearer credential", " ".join(oc.evidence_bundle_semantic_errors(bundle)))
        bundle = copy.deepcopy(BY_ID["OIPS-TC-013"]["payload"][0]["document"])
        bundle["decisions"][0]["prompt"] = "hello"
        self.assertNotEqual(VALIDATOR.validate(bundle, "evidence-bundle.schema.json"), [])
        self.assertIn("content-bearing key 'prompt'", " ".join(oc.evidence_bundle_semantic_errors(bundle)))

    def test_decision_pack_semantics(self) -> None:
        pack = copy.deepcopy(BY_ID["OIPS-TC-009"]["payload"][0]["document"])
        self.assertEqual(oc.decision_pack_semantic_errors(pack), [])
        pack["signal_map"]["on_selected"]["nonexistent"] = ["write"]
        self.assertIn("unknown label 'nonexistent'", " ".join(oc.decision_pack_semantic_errors(pack)))
        pack = copy.deepcopy(BY_ID["OIPS-TC-009"]["payload"][0]["document"])
        pack["questions"]["cause"]["options"][1]["id"] = "build"
        self.assertIn("duplicate label ids", " ".join(oc.decision_pack_semantic_errors(pack)))
        pack = copy.deepcopy(BY_ID["OIPS-TC-009"]["payload"][0]["document"])
        pack["signal_map"]["on_uncertain"] = ["write"]
        self.assertNotEqual(VALIDATOR.validate(pack, "decision-pack.schema.json"), [])


# ---------------------------------------------------------------------------
# Reference invariants
# ---------------------------------------------------------------------------


class InvariantTests(unittest.TestCase):
    def test_break_even_threshold(self) -> None:
        for ratio, expected in ((1, 0.5), (3, 0.75), (9, 0.9), (19, 0.95)):
            self.assertAlmostEqual(oc.break_even_p_star(ratio), expected, places=12)
        for bad in (0, -1, float("inf"), float("nan"), True, "3"):
            with self.assertRaises(ValueError):
                oc.break_even_p_star(bad)
        self.assertAlmostEqual(oc.break_even_from_costs(3.0, 1.0), 0.75, places=12)
        with self.assertRaises(ValueError):
            oc.break_even_from_costs(1.0, 0.0)

    def test_effective_controls_are_per_field_maximum(self) -> None:
        c = lambda a, b: {"minimum_top_probability": a, "minimum_margin": b}  # noqa: E731
        self.assertEqual(oc.effective_controls(c(0.7, 0.2), c(0.5, 0.3), c(0.8, 0.1)), c(0.8, 0.3))
        self.assertEqual(oc.effective_controls(c(0.75, 0.15), c(0.0, 0.0), None), c(0.75, 0.15))
        for bad in (c(1.1, 0), c(0, -0.1), {"minimum_top_probability": 0.5}, c(True, 0)):
            with self.assertRaises(ValueError):
                oc.effective_controls(bad)

    def test_wilson_lower_bound_golden(self) -> None:
        self.assertIsNone(oc.wilson_lower_95(0, 0))
        self.assertAlmostEqual(oc.wilson_lower_95(10, 10), 0.7224672001371109, places=12)
        self.assertAlmostEqual(oc.wilson_lower_95(5, 10), 0.236593090512564, places=12)

    def test_api_key_digest_matches_sha256(self) -> None:
        self.assertEqual(oc.api_key_digest("k"), "sha256:" + hashlib.sha256(b"k").hexdigest())
        with self.assertRaises(oc.IntegrationError):
            oc.api_key_digest("")

    def test_header_hygiene_untrusted_peer(self) -> None:
        request, upstream = oc.integrate_gateway_request(
            {
                "route": "/v1/responses",
                "headers": [["Authorization", "Bearer secret-1"], ["X-OIPS-Task-Id", "spoof"], ["x-oips-signals", "[\"write\"]"]],
                "peer_trusted": False,
                "est_input_tokens": 1,
                "est_output_tokens": 2,
                "stage_route_id": "r",
            }
        )
        self.assertNotIn("stage", request)
        self.assertNotIn("secret-1", json.dumps(request))
        self.assertEqual(request["workload"]["api_key_digest"], oc.api_key_digest("secret-1"))
        self.assertEqual(upstream, [["Authorization", "Bearer secret-1"]])
        self.assertEqual(VALIDATOR.validate(request, "placement-decision.schema.json#/$defs/placementRequest"), [])

    def test_header_hygiene_rejects_partial_stage(self) -> None:
        with self.assertRaises(oc.IntegrationError):
            oc.integrate_gateway_request(
                {"route": "/v1/responses", "headers": [["x-oips-task-id", "t"]], "peer_trusted": True,
                 "est_input_tokens": 1, "est_output_tokens": 1, "stage_route_id": "r"}
            )

    def test_projection_is_fail_closed(self) -> None:
        signal_map = {"schema_version": 1, "question_id": "q", "on_selected": {"a": ["write", "write"]}, "on_uncertain": ["no-progress"]}
        self.assertEqual(oc.project_signals(signal_map, {"status": "selected", "label": "a"})["signals"], ["write"])
        self.assertEqual(oc.project_signals(signal_map, {"status": "uncertain"})["signals"], ["no-progress"])
        self.assertEqual(oc.project_signals(signal_map, {"status": "selected", "label": "zzz"})["signals"], ["no-progress"])

    def test_decision_result_rules(self) -> None:
        labels = ["no", "yes"]
        controls = {"minimum_top_probability": 0.6, "minimum_margin": 0.1}
        good = {"status": "selected", "label": "yes", "probabilities": {"no": 0.2, "yes": 0.8}, "top_probability": 0.8, "margin": 0.6000000000000001}
        self.assertEqual(oc.decision_result_errors("q", good, labels, controls), [])
        weak = dict(good, probabilities={"no": 0.45, "yes": 0.55}, top_probability=0.55, margin=0.10000000000000003)
        self.assertIn("below the effective confidence controls", " ".join(oc.decision_result_errors("q", weak, labels, controls)))
        tie = {"status": "selected", "label": "yes", "probabilities": {"no": 0.5, "yes": 0.5}, "top_probability": 0.5, "margin": 0.0}
        self.assertIn("a tie must be uncertain", " ".join(oc.decision_result_errors("q", tie, labels, None)))


# ---------------------------------------------------------------------------
# CLI offline
# ---------------------------------------------------------------------------


class OfflineCliTests(unittest.TestCase):
    def test_verify_offline_is_conformant_and_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            first = os.path.join(directory, "a.json")
            second = os.path.join(directory, "b.json")
            code, _, err = run_main("verify-offline", "--report", first)
            self.assertEqual(code, 0, err)
            self.assertIn("vectors 15/15 PASS", err)
            code, _, _ = run_main("verify-offline", "--report", second)
            self.assertEqual(code, 0)
            self.assertEqual(Path(first).read_bytes(), Path(second).read_bytes())
            report = json.loads(Path(first).read_text())
        self.assertEqual(report["format"], "oips-conformance-report-v1")
        self.assertEqual(report["oips_version"], "1.0.0-draft")
        self.assertTrue(report["conformant"])
        self.assertEqual(report["summary"]["vectors_passed"], 15)
        self.assertEqual({c["name"] for c in report["invariant_checks"]},
                         {"economic-calibration", "controls-dominance", "header-hygiene", "wilson-lower-bound"})

    def test_verify_offline_profile_subset(self) -> None:
        code, out, _ = run_main("verify-offline", "--profile", "gateway-integrator")
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual([v["id"] for v in report["vectors"]], list(oc.PROFILE_REQUIREMENTS["gateway-integrator"]))

    def test_verify_offline_detects_a_broken_vector_file(self) -> None:
        broken = copy.deepcopy(VECTORS)
        broken["vectors"][6]["payload"][0]["document"]["status"] = "selected"
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "v.json")
            Path(path).write_text(json.dumps(broken))
            code, out, err = run_main("verify-offline", "--vectors", path)
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["conformant"])
        self.assertIn("FAIL OIPS-TC-007", err)


# ---------------------------------------------------------------------------
# Loopback policy
# ---------------------------------------------------------------------------


class LoopbackPolicyTests(unittest.TestCase):
    def test_loopback_literals_are_accepted(self) -> None:
        for url in ("http://127.0.0.1:8091/v1/placement/decision", "http://127.1.2.3/x", "http://[::1]:9000/health"):
            oc.parse_target_url(url, False)

    def test_non_loopback_is_rejected(self) -> None:
        for url in ("http://10.0.0.1/v1/placement/decision", "http://localhost:8091/x", "http://example.com/x", "http://0.0.0.0/x"):
            with self.assertRaises(oc.UsageError, msg=url):
                oc.parse_target_url(url, False)

    def test_override_requires_https(self) -> None:
        with self.assertRaises(oc.UsageError):
            oc.parse_target_url("http://10.0.0.1/x", True)
        oc.parse_target_url("https://placement.example/v1/placement/decision", True)

    def test_url_shape_is_restricted(self) -> None:
        for url in ("ftp://127.0.0.1/x", "http://user:pw@127.0.0.1/x", "http://127.0.0.1/x?a=1", "http:///x", "http://127.0.0.1:99999/x"):
            with self.assertRaises(oc.UsageError, msg=url):
                oc.parse_target_url(url, False)

    def test_cli_rejects_non_loopback_without_connecting(self) -> None:
        code, out, err = run_main("certify-placement", "--url", "http://192.0.2.1:8091/v1/placement/decision")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("not a loopback IP literal", err)
        code, _, err = run_main("certify-system1", "--health-url", "http://192.0.2.1/health")
        self.assertEqual(code, 2)

    def test_missing_secret_env_is_a_usage_error(self) -> None:
        os.environ.pop("OIPS_TEST_UNSET_VARIABLE", None)
        code, _, err = run_main(
            "certify-placement", "--url", "http://127.0.0.1:1/x", "--authorization-env", "OIPS_TEST_UNSET_VARIABLE"
        )
        self.assertEqual(code, 2)
        self.assertIn("unset or empty", err)


# ---------------------------------------------------------------------------
# Live mock engines
# ---------------------------------------------------------------------------


class QuietHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    behavior: Dict[str, Any] = {}

    def log_message(self, *args: Any) -> None:  # noqa: D401
        return

    def address_string(self) -> str:
        return "test"

    def reply(self, status: int, body: Any, raw: Optional[bytes] = None) -> None:
        data = raw if raw is not None else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def read_json(self) -> Tuple[Optional[Any], bool]:
        length = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(length)
        try:
            return oc.loads_strict(data.decode()), True
        except (ValueError, UnicodeDecodeError):
            return None, False


def placement_handler(behavior: Dict[str, Any]) -> type:
    class Handler(QuietHandler):
        def do_POST(self) -> None:  # noqa: N802
            if behavior.get("auth") and self.headers.get("Authorization") != behavior["auth"]:
                return self.reply(401, {"error": "unauthorized"})
            if self.path != "/v1/placement/decision":
                return self.reply(404, {"error": "unknown_route"})
            request, ok = self.read_json()
            behavior.setdefault("seen", []).append(request)
            valid = ok and VALIDATOR.is_valid(request, "placement-decision.schema.json#/$defs/placementRequest")
            if behavior.get("echo_key_escaped") and isinstance(request, dict) and "api_key" in request.get("workload", {}):
                escaped = "".join("\\u%04x" % ord(c) for c in request["workload"]["api_key"])
                return self.reply(400, None, raw=('{"error": "invalid key %s"}' % escaped).encode())
            if behavior.get("echo_authorization") and not valid:
                return self.reply(400, {"error": "rejected for %s" % self.headers.get("Authorization")})
            if not valid and not behavior.get("accept_everything"):
                return self.reply(400, {"error": "invalid_request"})
            if behavior.get("null_body"):
                return self.reply(200, None)
            if behavior.get("oversized"):
                return self.reply(200, None, raw=b"{" + b" " * (oc.MAX_RESPONSE_BYTES + 1) + b"}")
            decision_id = "sha256:" + hashlib.sha256(oc.canonical_json_bytes(request)).hexdigest()
            if behavior.get("nondeterministic"):
                behavior["counter"] = behavior.get("counter", 0) + 1
                decision_id = "sha256:" + hashlib.sha256(str(behavior["counter"]).encode()).hexdigest()
            response = {
                "schema_version": 1,
                "decision_id": decision_id,
                "policy_digest": "sha256:" + "1" * 64,
                "registry_digest": "sha256:" + "2" * 64,
                "task_class": "mechanical",
                "floor": 0.3,
                "feasible_supply_ids": ["local/a", "public/b"],
                "recommended_supply_id": "local/a",
                "recommended_est_cost_usd": 0.001,
                "unplaceable_reason": None,
                "stage_decision": None,
                "authority": behavior.get("authority", "advisory-only"),
            }
            self.reply(200, response)

    return Handler


def system1_handler(behavior: Dict[str, Any]) -> type:
    token = behavior.get("token")
    digest = "b" * 64

    class Handler(QuietHandler):
        def authorized(self) -> bool:
            if not token or behavior.get("no_auth_check"):
                return True
            return self.headers.get("Authorization") == "Bearer %s" % token

        def do_GET(self) -> None:  # noqa: N802
            if not self.authorized():
                return self.reply(401, {"error": "access_denied"})
            if self.path != "/health":
                return self.reply(404, {"error": "not_found"})
            health = {
                "ready": True,
                "model_loaded": True,
                "model_identity_sha256": "c" * 64,
                "calibrated": True,
                "calibration_fit_sha256": digest,
                "quality_accepted": True,
                "acceptance_sha256": digest,
                "loaded_packs": ["triage-ci-v1"],
            }
            if behavior.get("bad_quality_claim"):
                del health["acceptance_sha256"]
            for key in ("acceptance_sha256", "calibration_fit_sha256"):
                if key in behavior:
                    health[key] = behavior[key]
            if behavior.get("echo_token"):
                health["calibration_fit_sha256"] = "Bearer %s" % token
                health["echo"] = {self.headers.get("Authorization"): token}
            if behavior.get("null_health"):
                return self.reply(200, None)
            self.reply(200, health)

        def do_POST(self) -> None:  # noqa: N802
            if not self.authorized():
                return self.reply(401, {"error": "access_denied"})
            body, ok = self.read_json()
            if not ok:
                return self.reply(400, {"error": "invalid_input"})
            if self.path == "/v1/decide":
                decisions, controls = {}, {}
                for qid, question in body["questions"].items():
                    caller = body.get("controls", {}).get(qid, {"minimum_top_probability": 0, "minimum_margin": 0})
                    effective = oc.effective_controls(caller, {"minimum_top_probability": 0.55, "minimum_margin": 0.05})
                    if behavior.get("weaken_controls"):
                        effective = {"minimum_top_probability": 0.0, "minimum_margin": 0.0}
                    controls[qid] = effective
                    labels = oc.question_labels(question)
                    rest = 0.2 / (len(labels) - 1)
                    probabilities = {label: (0.8 if i == 0 else rest) for i, label in enumerate(labels)}
                    ranked = sorted(probabilities.values(), reverse=True)
                    decisions[qid] = {
                        "status": "selected",
                        "label": labels[0],
                        "probabilities": probabilities,
                        "top_probability": ranked[0],
                        "margin": ranked[0] - ranked[1],
                        "expected_score": None,
                    }
                return self.reply(200, {"calibrated": True, "model_identity_sha256": "c" * 64, "controls": controls, "decisions": decisions})
            if self.path.startswith("/v1/pack/"):
                signals = ["write"] if behavior.get("uncertain_write") else ["no-progress"]
                pack = {
                    "pack_id": self.path.rsplit("/", 1)[-1],
                    "calibrated": True,
                    "decisions": {"cause": {"status": "uncertain", "reason": "below_margin", "probabilities": {}, "top_probability": 0.5, "margin": 0.1}},
                    "signals": signals,
                    "signal_question_id": "cause",
                }
                if behavior.get("no_projection"):
                    del pack["signals"], pack["signal_question_id"]
                return self.reply(200, pack)
            return self.reply(404, {"error": "not_found"})

    return Handler


def _serve_one(handler: type, sock: socket.socket) -> None:
    try:
        handler(sock, ("127.0.0.1", 0), None)
    except OSError:
        pass
    finally:
        sock.close()


def _local_tcp_binding_allowed() -> bool:
    probe = socket.socket()
    try:
        probe.bind(("127.0.0.1", 0))
        return True
    except PermissionError:
        return False
    finally:
        probe.close()


LOCAL_TCP_BINDING = _local_tcp_binding_allowed()


class LoopbackServer:
    """A mock engine on 127.0.0.1. Where the host forbids local binding (some sandboxes),
    each runner connection is a connected socket pair served by the same handler. The
    runner's HTTP client, bounds, and report logic then run unchanged; only TCP connect
    is not exercised."""

    def __init__(self, handler: type):
        self.handler = handler
        self.server: Optional[http.server.ThreadingHTTPServer] = None
        self._saved: Optional[Callable[..., Any]] = None
        if LOCAL_TCP_BINDING:
            self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            self.server.daemon_threads = True
            self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "LoopbackServer":
        if self.server is not None:
            self.thread.start()
            return self
        handler = self.handler

        class PairConnection(http.client.HTTPConnection):
            def connect(self) -> None:
                client, served = socket.socketpair()
                client.settimeout(self.timeout)
                threading.Thread(target=_serve_one, args=(handler, served), daemon=True).start()
                self.sock = client

        def connection(endpoint: oc.Endpoint) -> http.client.HTTPConnection:
            return PairConnection("127.0.0.1", 9, timeout=endpoint.timeout)

        self._saved = oc.Endpoint._connection
        oc.Endpoint._connection = connection  # type: ignore[method-assign]
        return self

    def __exit__(self, *exc: Any) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=5)
        elif self._saved is not None:
            oc.Endpoint._connection = self._saved  # type: ignore[method-assign]

    @property
    def port(self) -> int:
        return self.server.server_address[1] if self.server is not None else 9


class LivePlacementTests(unittest.TestCase):
    def certify(self, behavior: Dict[str, Any], *extra: str) -> Tuple[int, Dict[str, Any], str]:
        with LoopbackServer(placement_handler(behavior)) as server:
            url = "http://127.0.0.1:%d/v1/placement/decision" % server.port
            code, out, err = run_main("certify-placement", "--url", url, "--timeout", "5", *extra)
        return code, (json.loads(out) if out else {}), err

    def test_conformant_engine(self) -> None:
        os.environ["OIPS_TEST_PLACEMENT_AUTH"] = "Bearer test-secret"
        try:
            code, report, err = self.certify({"auth": "Bearer test-secret"}, "--authorization-env", "OIPS_TEST_PLACEMENT_AUTH")
        finally:
            del os.environ["OIPS_TEST_PLACEMENT_AUTH"]
        self.assertEqual(code, 0, err)
        self.assertTrue(report["conformant"])
        self.assertEqual(report["profile"], "placement-engine")
        self.assertEqual(report["mode"], "live")
        self.assertNotIn("test-secret", json.dumps(report))
        self.assertTrue(all(c["status"] == "PASS" for c in report["live_checks"]))

    def test_missing_authorization_fails(self) -> None:
        code, report, _ = self.certify({"auth": "Bearer test-secret"})
        self.assertEqual(code, 1)
        self.assertFalse(report["conformant"])

    def test_enforced_authority_fails(self) -> None:
        code, report, _ = self.certify({"authority": "enforced"})
        self.assertEqual(code, 1)
        failed = {c["id"] for c in report["live_checks"] if c["status"] == "FAIL"}
        self.assertIn("LIVE-P01-valid-advisory-response", failed)

    def test_engine_accepting_raw_keys_fails(self) -> None:
        code, report, _ = self.certify({"accept_everything": True})
        self.assertEqual(code, 1)
        failed = {c["id"] for c in report["live_checks"] if c["status"] == "FAIL"}
        self.assertIn("LIVE-P03-reject-raw-api-key-field", failed)
        self.assertIn("LIVE-P04-reject-non-digest-key", failed)

    def test_nondeterministic_decision_id_fails(self) -> None:
        code, report, _ = self.certify({"nondeterministic": True})
        self.assertEqual(code, 1)
        failed = {c["id"] for c in report["live_checks"] if c["status"] == "FAIL"}
        self.assertEqual(failed, {"LIVE-P02-deterministic-decision-id"})

    def test_oversized_response_is_bounded(self) -> None:
        code, report, _ = self.certify({"oversized": True})
        self.assertEqual(code, 1)
        details = " ".join(c["detail"] for c in report["live_checks"])
        self.assertIn("response exceeds 1048576 bytes", details)

    def test_golden_vectors_match_and_mismatch(self) -> None:
        request = dict(oc.PLAIN_PLACEMENT_REQUEST, workload={"route": "/v1/chat/completions"}, protocol="chat-completions")
        decision_id = "sha256:" + hashlib.sha256(oc.canonical_json_bytes(request)).hexdigest()
        response = {
            "schema_version": 1, "decision_id": decision_id, "policy_digest": "sha256:" + "1" * 64,
            "registry_digest": "sha256:" + "2" * 64, "task_class": "mechanical", "floor": 0.3,
            "feasible_supply_ids": ["local/a", "public/b"], "recommended_supply_id": "local/a",
            "recommended_est_cost_usd": 0.001, "unplaceable_reason": None, "stage_decision": None, "authority": "advisory-only",
        }
        with tempfile.TemporaryDirectory() as directory:
            golden = os.path.join(directory, "golden.json")
            Path(golden).write_text(json.dumps({"vectors": [{"name": "g1", "request": request, "response": response}]}))
            code, report, err = self.certify({}, "--golden", golden)
            self.assertEqual(code, 0, err)
            self.assertTrue(report["target"]["golden"])
            response["floor"] = 0.31
            Path(golden).write_text(json.dumps({"vectors": [{"name": "g1", "request": request, "response": response}]}))
            code, report, _ = self.certify({}, "--golden", golden)
        self.assertEqual(code, 1)
        golden_checks = [c for c in report["live_checks"] if c["id"].startswith("LIVE-P-GOLDEN")]
        self.assertIn("response differs from golden in floor", golden_checks[0]["detail"])

    def test_unreachable_engine_fails_cleanly(self) -> None:
        probe = socket.socket()
        try:
            probe.bind(("127.0.0.1", 0))
        except PermissionError as error:  # pragma: no cover
            probe.close()
            self.skipTest("local TCP binding is not permitted: %s" % error)
        port = probe.getsockname()[1]
        probe.close()
        code, out, _ = run_main("certify-placement", "--url", "http://127.0.0.1:%d/v1/placement/decision" % port, "--timeout", "2")
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["conformant"])


class LiveSystem1Tests(unittest.TestCase):
    TOKEN = "f" * 64

    def certify(self, behavior: Dict[str, Any], *extra: str) -> Tuple[int, Dict[str, Any], str]:
        behavior.setdefault("token", self.TOKEN)
        os.environ["OIPS_TEST_SYSTEM1_TOKEN"] = self.TOKEN
        try:
            with LoopbackServer(system1_handler(behavior)) as server:
                url = "http://127.0.0.1:%d/health" % server.port
                code, out, err = run_main("certify-system1", "--health-url", url, "--token-env", "OIPS_TEST_SYSTEM1_TOKEN", *extra)
        finally:
            del os.environ["OIPS_TEST_SYSTEM1_TOKEN"]
        return code, (json.loads(out) if out else {}), err

    def statuses(self, report: Dict[str, Any]) -> Dict[str, str]:
        return {c["id"]: c["status"] for c in report["live_checks"]}

    def test_conformant_engine(self) -> None:
        code, report, err = self.certify({})
        self.assertEqual(code, 0, err)
        self.assertTrue(report["conformant"])
        self.assertEqual(report["profile"], "system1-engine")
        self.assertIs(report["observed"]["quality_accepted"], True)
        self.assertEqual(self.statuses(report)["LIVE-S04-pack-fail-closed-projection"], "SKIP")
        self.assertNotIn(self.TOKEN, json.dumps(report))

    def test_quality_claim_without_acceptance_fails(self) -> None:
        code, report, _ = self.certify({"bad_quality_claim": True})
        self.assertEqual(code, 1)
        self.assertEqual(self.statuses(report)["LIVE-S01-health-quality-status"], "FAIL")

    def test_unauthenticated_health_fails(self) -> None:
        code, report, _ = self.certify({"no_auth_check": True})
        self.assertEqual(code, 1)
        self.assertEqual(self.statuses(report)["LIVE-S02-health-requires-token"], "FAIL")

    def test_weakened_controls_fail(self) -> None:
        code, report, _ = self.certify({"weaken_controls": True})
        self.assertEqual(code, 1)
        self.assertEqual(self.statuses(report)["LIVE-S03-decide-controls-dominance"], "FAIL")

    def test_pack_projection_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state = os.path.join(directory, "state.json")
            Path(state).write_text(json.dumps({"check": "ci", "exit_code": 2}))
            code, report, err = self.certify({}, "--pack", "triage-ci-v1", "--pack-state", state)
            self.assertEqual(code, 0, err)
            self.assertEqual(self.statuses(report)["LIVE-S04-pack-fail-closed-projection"], "PASS")
            code, report, _ = self.certify({"uncertain_write": True}, "--pack", "triage-ci-v1", "--pack-state", state)
        self.assertEqual(code, 1)
        self.assertEqual(self.statuses(report)["LIVE-S04-pack-fail-closed-projection"], "FAIL")

    def test_pack_requires_state(self) -> None:
        code, _, err = run_main("certify-system1", "--health-url", "http://127.0.0.1:1/health", "--pack", "triage-ci-v1")
        self.assertEqual(code, 2)
        self.assertIn("--pack requires --pack-state", err)

    def test_unix_socket_transport(self) -> None:
        if not hasattr(socket, "AF_UNIX"):
            self.skipTest("no Unix domain sockets")
        directory = tempfile.mkdtemp(prefix="oips-")
        path = os.path.join(directory, "s.sock")
        if len(path.encode()) > 100:
            self.skipTest("temporary directory path is too long for a Unix socket")

        class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        try:
            server = UnixServer(path, system1_handler({"token": None}))
        except OSError as error:  # pragma: no cover
            self.skipTest("Unix socket binding is not permitted: %s" % error)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            code, out, err = run_main("certify-system1", "--health-url", "http://127.0.0.1/health", "--socket", path)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            os.unlink(path)
            os.rmdir(directory)
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["target"]["transport"], "unix")
        self.assertEqual({c["id"]: c["status"] for c in report["live_checks"]}["LIVE-S02-health-requires-token"], "SKIP")

    def test_socket_path_must_be_a_socket(self) -> None:
        with tempfile.NamedTemporaryFile() as handle:
            code, _, err = run_main("certify-system1", "--health-url", "http://127.0.0.1/health", "--socket", handle.name)
        self.assertEqual(code, 2)
        self.assertIn("not a Unix domain socket", err)


# ---------------------------------------------------------------------------
# Regression tests: fail-closed live parsing, completeness, binding, redaction
# ---------------------------------------------------------------------------


def _windows(secret: str, size: int = 16) -> List[str]:
    return [secret[i : i + size] for i in range(0, len(secret) - size + 1)]


class JsonBodyTests(unittest.TestCase):
    def body(self, raw: bytes) -> Tuple[bool, Any, Optional[str]]:
        return oc._json_body(oc.HttpResult(200, raw, {}))

    def test_null_is_parsed_not_an_error(self) -> None:
        self.assertEqual(self.body(b"null"), (True, None, None))

    def test_malformed_is_a_structured_failure(self) -> None:
        ok, value, problem = self.body(b"{")
        self.assertFalse(ok)
        self.assertIsNone(value)
        self.assertIn("not strict JSON", problem)

    def test_deep_nesting_is_a_structured_failure(self) -> None:
        for depth in (oc.MAX_LIVE_JSON_DEPTH + 1, 200_000):
            ok, _, problem = self.body(b"[" * depth + b"]" * depth)
            self.assertFalse(ok, depth)
            self.assertTrue(problem)
        ok, _, _ = self.body(b"[" * oc.MAX_LIVE_JSON_DEPTH + b"]" * oc.MAX_LIVE_JSON_DEPTH)
        self.assertTrue(ok)


class LiveNullBodyTests(unittest.TestCase):
    def test_placement_null_body_fails(self) -> None:
        with LoopbackServer(placement_handler({"null_body": True})) as server:
            url = "http://127.0.0.1:%d/v1/placement/decision" % server.port
            code, out, _ = run_main("certify-placement", "--url", url)
        report = json.loads(out)
        self.assertEqual(code, 1)
        self.assertFalse(report["conformant"])
        statuses = {c["id"]: c for c in report["live_checks"]}
        self.assertEqual(statuses["LIVE-P01-valid-advisory-response"]["status"], "FAIL")
        self.assertIn("expected type object, got null", statuses["LIVE-P01-valid-advisory-response"]["detail"])
        self.assertEqual(statuses["LIVE-P02-deterministic-decision-id"]["status"], "FAIL")

    def test_system1_null_health_fails(self) -> None:
        code, report, _ = LiveSystem1Tests().certify({"null_health": True})
        self.assertEqual(code, 1)
        self.assertFalse(report["conformant"])
        check = {c["id"]: c for c in report["live_checks"]}["LIVE-S01-health-quality-status"]
        self.assertEqual(check["status"], "FAIL")
        self.assertIn("got null", check["detail"])
        self.assertEqual(report["observed"], {})


class VectorCompletenessTests(unittest.TestCase):
    def run_vectors(self, vectors: List[Dict[str, Any]], *extra: str) -> Tuple[int, Dict[str, Any]]:
        document = {"format": "oips-conformance-vectors-v1", "vectors": vectors}
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "v.json")
            Path(path).write_text(json.dumps(document))
            code, out, _ = run_main("verify-offline", "--vectors", path, *extra)
        return code, json.loads(out)

    def failed(self, report: Dict[str, Any]) -> Dict[str, str]:
        return {v["id"]: v["cases"][0]["detail"] for v in report["vectors"] if v["status"] == "FAIL"}

    def test_empty_vector_file_is_not_conformant(self) -> None:
        code, report = self.run_vectors([])
        self.assertEqual(code, 1)
        self.assertFalse(report["conformant"])
        self.assertEqual(sorted(self.failed(report)), ["OIPS-TC-%03d" % n for n in range(1, 16)])
        code, report = self.run_vectors([], "--profile", "placement-engine")
        self.assertEqual(code, 1)
        self.assertEqual(sorted(self.failed(report)), sorted(oc.PROFILE_REQUIREMENTS["placement-engine"]))

    def test_partial_vector_file_is_not_conformant(self) -> None:
        code, report = self.run_vectors([BY_ID["OIPS-TC-001"]], "--profile", "placement-engine")
        self.assertEqual(code, 1)
        self.assertFalse(report["conformant"])
        failed = self.failed(report)
        self.assertEqual(sorted(failed), sorted(set(oc.PROFILE_REQUIREMENTS["placement-engine"]) - {"OIPS-TC-001"}))
        self.assertIn("missing", failed["OIPS-TC-002"])

    def test_duplicate_required_vector_is_not_conformant(self) -> None:
        vectors = [BY_ID[tc] for tc in oc.PROFILE_REQUIREMENTS["placement-engine"]] + [BY_ID["OIPS-TC-001"]]
        code, report = self.run_vectors(vectors, "--profile", "placement-engine")
        self.assertEqual(code, 1)
        self.assertIn("appears 2 times", self.failed(report)["OIPS-TC-001"])

    def test_complete_profile_subset_is_conformant(self) -> None:
        vectors = [BY_ID[tc] for tc in oc.PROFILE_REQUIREMENTS["placement-engine"]]
        code, report = self.run_vectors(vectors, "--profile", "placement-engine")
        self.assertEqual(code, 0)
        self.assertTrue(report["conformant"])


class NegativeVectorHygieneTests(unittest.TestCase):
    def test_negative_case_without_reason_fails(self) -> None:
        for reason in (None, "", "   "):
            vector = copy.deepcopy(BY_ID["OIPS-TC-003"])
            if reason is None:
                del vector["payload"][0]["reason"]
            else:
                vector["payload"][0]["reason"] = reason
            result = oc.run_vector(vector, VALIDATOR)
            self.assertEqual(result["status"], "FAIL", reason)
            self.assertIn("no expected rejection reason", result["cases"][0]["detail"])

    def test_fixture_key_error_is_not_a_rejection(self) -> None:
        vector = copy.deepcopy(BY_ID["OIPS-TC-003"])
        vector["check"] = "header-hygiene"
        vector["payload"][0]["reason"] = "malformed"
        result = oc.run_vector(vector, VALIDATOR)
        self.assertEqual(result["cases"][0]["status"], "FAIL")
        self.assertIn("KeyError", result["cases"][0]["detail"])

    def test_case_without_document_fails_cleanly(self) -> None:
        vector = copy.deepcopy(BY_ID["OIPS-TC-002"])
        del vector["payload"][0]["document"]
        result = oc.run_vector(vector, VALIDATOR)
        self.assertEqual(result["cases"][0]["status"], "FAIL")


class ReleaseBindingTests(unittest.TestCase):
    def artifacts(self, directory: str) -> Tuple[str, str, str, str]:
        fit = copy.deepcopy(BY_ID["OIPS-TC-011"]["payload"][0]["document"])
        fit_bytes = json.dumps(fit, indent=1).encode()
        acceptance = copy.deepcopy(BY_ID["OIPS-TC-011"]["payload"][1]["document"])
        acceptance["fit_sha256"] = hashlib.sha256(fit_bytes).hexdigest()
        acceptance_bytes = json.dumps(acceptance).encode()
        fit_path = os.path.join(directory, "fit.json")
        acceptance_path = os.path.join(directory, "acceptance.json")
        Path(fit_path).write_bytes(fit_bytes)
        Path(acceptance_path).write_bytes(acceptance_bytes)
        return (
            fit_path,
            acceptance_path,
            hashlib.sha256(fit_bytes).hexdigest(),
            hashlib.sha256(acceptance_bytes).hexdigest(),
        )

    def health_check(self, report: Dict[str, Any]) -> Dict[str, Any]:
        return {c["id"]: c for c in report["live_checks"]}["LIVE-S01-health-quality-status"]

    def test_shape_only_mode_is_labelled(self) -> None:
        code, report, err = LiveSystem1Tests().certify({})
        self.assertEqual(code, 0, err)
        self.assertEqual(self.health_check(report)["detail"], oc.SHAPE_ONLY_DETAIL)
        self.assertEqual(report["target"]["release_binding"], "shape-only")

    def test_matching_digests_verify_binding(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fit_path, acceptance_path, fit_digest, acceptance_digest = self.artifacts(directory)
            code, report, err = LiveSystem1Tests().certify(
                {"calibration_fit_sha256": fit_digest, "acceptance_sha256": acceptance_digest},
                "--fit", fit_path, "--acceptance", acceptance_path,
            )
        self.assertEqual(code, 0, err)
        check = self.health_check(report)
        self.assertEqual(check["status"], "PASS")
        self.assertIn("release binding verified", check["detail"])
        self.assertEqual(report["target"]["release_binding"], "verified")
        self.assertEqual(report["target"]["fit_sha256"], fit_digest)
        self.assertEqual(report["target"]["acceptance_sha256"], acceptance_digest)

    def test_mismatched_acceptance_digest_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fit_path, acceptance_path, fit_digest, _ = self.artifacts(directory)
            code, report, _ = LiveSystem1Tests().certify(
                {"calibration_fit_sha256": fit_digest, "acceptance_sha256": "d" * 64},
                "--fit", fit_path, "--acceptance", acceptance_path,
            )
        self.assertEqual(code, 1)
        check = self.health_check(report)
        self.assertEqual(check["status"], "FAIL")
        self.assertIn("acceptance_sha256 does not match", check["detail"])

    def test_mismatched_fit_digest_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fit_path, _, _, _ = self.artifacts(directory)
            code, report, _ = LiveSystem1Tests().certify({}, "--fit", fit_path)
        self.assertEqual(code, 1)
        self.assertIn("calibration_fit_sha256 does not match", self.health_check(report)["detail"])

    def test_acceptance_not_binding_the_fit_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fit_path, acceptance_path, fit_digest, acceptance_digest = self.artifacts(directory)
            Path(fit_path).write_bytes(Path(fit_path).read_bytes() + b"\n")
            changed = hashlib.sha256(Path(fit_path).read_bytes()).hexdigest()
            code, report, _ = LiveSystem1Tests().certify(
                {"calibration_fit_sha256": changed, "acceptance_sha256": acceptance_digest},
                "--fit", fit_path, "--acceptance", acceptance_path,
            )
        self.assertEqual(code, 1)
        self.assertIn("acceptance fit_sha256 does not match", self.health_check(report)["detail"])

    def test_health_branch_rejects_reserved_formats(self) -> None:
        status = {"ready": True, "calibrated": False, "quality_accepted": False}
        self.assertEqual(VALIDATOR.validate(status, "confidence-fit.schema.json"), [])
        for reserved in ("confidence-fit-v1", "release-acceptance-v1"):
            self.assertNotEqual(VALIDATOR.validate(dict(status, format=reserved), "confidence-fit.schema.json"), [])
        digest = "a" * 64
        forged_fit = {"format": "confidence-fit-v1", "ready": True, "calibrated": True, "quality_accepted": True,
                      "calibration_fit_sha256": digest, "acceptance_sha256": digest}
        self.assertNotEqual(VALIDATOR.validate(forged_fit, "confidence-fit.schema.json"), [])


class RedactionTests(unittest.TestCase):
    SECRET = "s3cr3t/Probe+Token&0123456789-abcdefghijklmnop"

    def test_redact_secret_covers_encoded_forms(self) -> None:
        import urllib.parse
        for form in (
            self.SECRET,
            json.dumps(self.SECRET)[1:-1],
            urllib.parse.quote(self.SECRET, safe=""),
            urllib.parse.quote_plus(self.SECRET),
        ):
            redacted = oc._redact_secret("x %s y" % form, self.SECRET)
            self.assertEqual(redacted, "x [REDACTED] y", form)
        unicode_secret = "sécret-value-0123456789"
        escaped = json.dumps(unicode_secret)[1:-1]
        self.assertEqual(oc._redact_secret(escaped, unicode_secret), "[REDACTED]")
        self.assertEqual(oc._redact_secret("text", ""), "text")

    def test_reflected_bearer_token_never_reaches_report_or_stderr(self) -> None:
        tester = LiveSystem1Tests()
        tester.TOKEN = self.SECRET
        code, report, err = tester.certify({"echo_token": True})
        self.assertEqual(code, 1)
        check = {c["id"]: c for c in report["live_checks"]}["LIVE-S01-health-quality-status"]
        self.assertEqual(check["status"], "FAIL")
        self.assertIn("reflects the configured credential", check["detail"])
        text = json.dumps(report) + json.dumps(report, ensure_ascii=False) + err
        for window in _windows(self.SECRET):
            self.assertNotIn(window, text)
        self.assertEqual(report["observed"], {})

    def test_reflected_authorization_in_rejection_body_fails_and_is_redacted(self) -> None:
        os.environ["OIPS_TEST_PLACEMENT_AUTH"] = "Bearer " + self.SECRET
        try:
            with LoopbackServer(placement_handler({"echo_authorization": True})) as server:
                url = "http://127.0.0.1:%d/v1/placement/decision" % server.port
                code, out, err = run_main("certify-placement", "--url", url, "--authorization-env", "OIPS_TEST_PLACEMENT_AUTH")
        finally:
            del os.environ["OIPS_TEST_PLACEMENT_AUTH"]
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertIn("reflects the configured credential", {c["id"]: c for c in report["live_checks"]}["LIVE-P03-reject-raw-api-key-field"]["detail"])
        for window in _windows(self.SECRET):
            self.assertNotIn(window, out + err)

    def test_observed_copies_only_validated_scalars(self) -> None:
        body = {"ready": True, "calibrated": "yes", "quality_accepted": False, "model_identity_sha256": "Bearer x",
                "calibration_fit_sha256": None, "loaded_packs": ["a"]}
        self.assertEqual(oc._observed_fields(body), {"ready": True, "quality_accepted": False, "calibration_fit_sha256": None})


class RawKeyEchoTests(unittest.TestCase):
    def test_json_escaped_raw_key_echo_fails(self) -> None:
        with LoopbackServer(placement_handler({"echo_key_escaped": True})) as server:
            url = "http://127.0.0.1:%d/v1/placement/decision" % server.port
            code, out, _ = run_main("certify-placement", "--url", url)
        self.assertEqual(code, 1)
        check = {c["id"]: c for c in json.loads(out)["live_checks"]}["LIVE-P03-reject-raw-api-key-field"]
        self.assertEqual(check["status"], "FAIL")
        self.assertIn("echoes the raw key", check["detail"])


class GoldenPreflightTests(unittest.TestCase):
    def test_invalid_golden_request_is_never_transmitted(self) -> None:
        raw_key = "golden-raw-key-must-not-leave-0000"
        request = json.loads(json.dumps(oc.PLAIN_PLACEMENT_REQUEST))
        request["workload"]["api_key"] = raw_key
        behavior: Dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as directory:
            golden = os.path.join(directory, "golden.json")
            Path(golden).write_text(json.dumps({"vectors": [{"name": "bad", "request": request, "response": {}}]}))
            with LoopbackServer(placement_handler(behavior)) as server:
                url = "http://127.0.0.1:%d/v1/placement/decision" % server.port
                code, out, err = run_main("certify-placement", "--url", url, "--golden", golden)
        self.assertEqual(code, 1)
        check = {c["id"]: c for c in json.loads(out)["live_checks"]}["LIVE-P-GOLDEN-01"]
        self.assertEqual(check["status"], "FAIL")
        self.assertIn("not transmitted", check["detail"])
        self.assertNotIn(raw_key, out + err)
        transmitted = [r for r in behavior.get("seen", []) if isinstance(r, dict) and r.get("workload", {}).get("api_key") == raw_key]
        self.assertEqual(transmitted, [])


class ProjectionObservationTests(unittest.TestCase):
    def test_unobserved_projection_is_not_claimed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state = os.path.join(directory, "state.json")
            Path(state).write_text(json.dumps({"check": "ci"}))
            code, report, err = LiveSystem1Tests().certify({"no_projection": True}, "--pack", "triage-ci-v1", "--pack-state", state)
        self.assertEqual(code, 0, err)
        check = {c["id"]: c for c in report["live_checks"]}["LIVE-S04-pack-fail-closed-projection"]
        self.assertEqual(check["status"], "SKIP")
        self.assertEqual(check["detail"], "projection unobserved (no configured projection field present)")

    def test_malformed_projection_shapes_do_not_crash(self) -> None:
        bodies = [
            {"decisions": {"q": "selected"}, "signals": [], "signal_question_id": "q"},
            {"decisions": {"q": {"status": "uncertain"}}, "signals": [], "signal_question_id": ["q"]},
            {"decisions": {"q": {"status": "uncertain"}}, "signals": [], "signal_question_id": {"q": 1}},
        ]
        for body in bodies:
            errors, observed = oc._pack_projection_errors(body, "signals", "signal_question_id", VALIDATOR)
            self.assertTrue(errors, body)
            self.assertTrue(observed)


class DecisionMetricTypeTests(unittest.TestCase):
    def test_non_numeric_metrics_are_rejected_without_crashing(self) -> None:
        labels = ["no", "yes"]
        base = {"status": "selected", "label": "yes", "probabilities": {"no": 0.2, "yes": 0.8}, "top_probability": 0.8, "margin": 0.6}
        for field in ("top_probability", "margin"):
            for bad in (True, False, "0.8", None, [0.8], {"v": 1}, 10 ** 400, -0.1, 1.5):
                errors = oc.decision_result_errors("q", dict(base, **{field: bad}), labels, None)
                self.assertIn("%s must be a number in [0, 1]" % field, " ".join(errors), (field, bad))
        self.assertTrue(oc.decision_result_errors("q", dict(base, label=["yes"]), labels, None))
        self.assertEqual(oc.decision_result_errors("q", "selected", labels, None), ["q: decision is not an object"])


class UniqueItemsTests(unittest.TestCase):
    def test_large_homogeneous_arrays_are_fast(self) -> None:
        validator = inline_validator({"uniqueItems": True})
        uri = "https://example.test/root.json"
        strings = ["s%d" % n for n in range(50_000)]
        integers = list(range(50_000))
        started = time.monotonic()
        self.assertEqual(validator.validate(strings, uri), [])
        self.assertEqual(validator.validate(integers, uri), [])
        self.assertNotEqual(validator.validate(strings + ["s7"], uri), [])
        self.assertNotEqual(validator.validate(integers + [7], uri), [])
        self.assertLess(time.monotonic() - started, 2.0)

    def test_mixed_arrays_keep_json_equality(self) -> None:
        self.assertFalse(oc._items_unique([1, 1.0]))
        self.assertTrue(oc._items_unique([1, True]))
        self.assertTrue(oc._items_unique(["1", 1]))


class InputDigestTests(unittest.TestCase):
    def test_report_digests_come_from_loaded_bytes_without_reopening(self) -> None:
        def forbidden(self: Path) -> bytes:
            raise AssertionError("an input file was opened twice")

        with mock.patch.object(Path, "read_bytes", forbidden):
            code, out, err = run_main("verify-offline")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(
            report["inputs"]["vectors"], "sha256:" + hashlib.sha256(oc.VECTORS_PATH.read_bytes()).hexdigest()
        )
        for name, digest in report["inputs"]["schemas"].items():
            self.assertEqual(digest, "sha256:" + hashlib.sha256((oc.SCHEMA_DIR / name).read_bytes()).hexdigest())

    def test_runner_source_never_rereads_inputs(self) -> None:
        self.assertNotIn("read_bytes(", (HERE.parent / "oips_conformance.py").read_text())


def trickle_handler(phase: str) -> type:
    class Handler(QuietHandler):
        def do_GET(self) -> None:  # noqa: N802
            try:
                if phase == "headers":
                    self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Slow: ")
                    for _ in range(60):
                        self.wfile.write(b"a")
                        self.wfile.flush()
                        time.sleep(0.1)
                else:
                    self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n")
                    for _ in range(60):
                        self.wfile.write(b"1\r\n \r\n")
                        self.wfile.flush()
                        time.sleep(0.1)
            except OSError:
                return

    return Handler


class DeadlineTests(unittest.TestCase):
    def test_total_deadline_bounds_trickled_headers_and_body(self) -> None:
        for phase in ("headers", "body"):
            with self.subTest(phase=phase):
                with LoopbackServer(trickle_handler(phase)) as server:
                    endpoint = oc.Endpoint(oc.parse_target_url("http://127.0.0.1:%d/health" % server.port, False), timeout=0.5)
                    started = time.monotonic()
                    with self.assertRaises(oc.TransportError):
                        endpoint.request("GET", "/health")
                    elapsed = time.monotonic() - started
                self.assertLess(elapsed, 2.0, phase)


class SourceHygieneTests(unittest.TestCase):
    def test_runner_has_no_dynamic_execution(self) -> None:
        source = (HERE.parent / "oips_conformance.py").read_text()
        for forbidden in ("eval(", "exec(", "shell=True", "subprocess", "pickle", "__import__("):
            self.assertNotIn(forbidden, source)

    def test_runner_imports_only_the_standard_library(self) -> None:
        source = (HERE.parent / "oips_conformance.py").read_text()
        imported = set()
        for line in source.splitlines():
            stripped = line.strip()
            if stripped.startswith("import "):
                imported.update(part.strip().split(".")[0] for part in stripped[7:].split(","))
            elif stripped.startswith("from ") and " import " in stripped:
                imported.add(stripped[5:].split(" ")[0].split(".")[0])
        allowed = set(getattr(sys, "stdlib_module_names", ())) | {"__future__"}
        if allowed:
            self.assertEqual(imported - allowed, set())


if __name__ == "__main__":
    unittest.main()
