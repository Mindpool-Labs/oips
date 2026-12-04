#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""OIPS v1 self-certification conformance runner.

The runner uses the Python 3 standard library only. It works offline.

Subcommands:
  verify-offline    Check the six v1 schemas, run the OIPS-TC-* vectors, and check the
                    reference invariants (economic calibration, control dominance, header
                    hygiene, Wilson lower bound).
  certify-placement Certify a live Placement Engine over loopback HTTP.
  certify-system1   Certify a live System 1 Decision Engine over loopback HTTP or a Unix socket.

Every subcommand emits a deterministic oips-conformance-report-v1 JSON report.
Exit status: 0 conformant, 1 not conformant, 2 usage or configuration error.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import io
import ipaddress
import json
import math
import os
import re
import socket
import stat
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

OIPS_VERSION = "1.0.0-draft"
REPORT_FORMAT = "oips-conformance-report-v1"
RUNNER_NAME = "oips_conformance.py"

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = ROOT / "schemas" / "v1"
VECTORS_PATH = ROOT / "conformance" / "vectors" / "oips-v1-vectors.json"
SCHEMA_BASE = "https://oips.dev/schemas/v1/"
SCHEMA_NAMES = (
    "placement-decision",
    "stage-routing",
    "decision-pack",
    "confidence-fit",
    "signal-projection",
    "evidence-bundle",
)

MAX_RESPONSE_BYTES = 1_048_576
MAX_INPUT_FILE_BYTES = 4 * 1_048_576
DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 60.0
MAX_REF_DEPTH = 256
MAX_LIVE_JSON_DEPTH = 32
REDACTED = "[REDACTED]"

PROFILES = ("placement-engine", "system1-engine", "gateway-integrator")
PROFILE_REQUIREMENTS: Dict[str, Tuple[str, ...]] = {
    "placement-engine": (
        "OIPS-TC-001",
        "OIPS-TC-002",
        "OIPS-TC-003",
        "OIPS-TC-004",
        "OIPS-TC-005",
        "OIPS-TC-013",
    ),
    "system1-engine": (
        "OIPS-TC-006",
        "OIPS-TC-007",
        "OIPS-TC-008",
        "OIPS-TC-009",
        "OIPS-TC-010",
        "OIPS-TC-011",
        "OIPS-TC-012",
        "OIPS-TC-015",
    ),
    "gateway-integrator": (
        "OIPS-TC-001",
        "OIPS-TC-002",
        "OIPS-TC-003",
        "OIPS-TC-006",
        "OIPS-TC-007",
        "OIPS-TC-008",
        "OIPS-TC-014",
    ),
}

ROUTING_SIGNALS = (
    "exploration",
    "write",
    "test-passed",
    "test-failed",
    "tool-error",
    "no-progress",
    "critical-error",
    "context-pressure",
)
PROGRESS_SIGNALS = frozenset(("write", "test-passed"))
ADVISORY_HEADER_PREFIX = "x-oips-"
ROUTE_PROTOCOLS = {
    "/v1/chat/completions": "chat-completions",
    "/v1/responses": "responses",
    "/v1/embeddings": "embeddings",
}
WILSON_Z_95 = 1.959963984540054


class UsageError(Exception):
    """A configuration or command-line error. The runner exits with status 2."""


class SchemaError(Exception):
    """A schema uses an unsupported keyword or an unresolvable reference."""


class IntegrationError(Exception):
    """The reference gateway integrator rejected its input."""


# ---------------------------------------------------------------------------
# Strict JSON
# ---------------------------------------------------------------------------


def _reject_constant(name: str) -> Any:
    raise ValueError("non-finite JSON number %s is not allowed" % name)


def _reject_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key %r" % key)
        result[key] = value
    return result


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("JSON number %s overflows" % text)
    return value


def loads_strict(text: str) -> Any:
    """Parse JSON. Reject NaN, Infinity, overflowing numbers, and duplicate keys."""
    return json.loads(
        text,
        parse_constant=_reject_constant,
        parse_float=_finite_float,
        object_pairs_hook=_reject_duplicates,
    )


def read_bounded_bytes(path: Path) -> bytes:
    """Read a local input once, bounded. Digests in reports come from these exact bytes."""
    with open(path, "rb") as handle:
        data = handle.read(MAX_INPUT_FILE_BYTES + 1)
    if len(data) > MAX_INPUT_FILE_BYTES:
        raise UsageError("%s exceeds %d bytes" % (path.name, MAX_INPUT_FILE_BYTES))
    return data


def parse_json_bytes(data: bytes, name: str) -> Any:
    try:
        return loads_strict(data.decode("utf-8"))
    except RecursionError:
        raise UsageError("%s nests too deeply" % name) from None


def load_json_file_with_digest(path: Path) -> Tuple[Any, str]:
    data = read_bounded_bytes(path)
    return parse_json_bytes(data, path.name), "sha256:" + sha256_hex(data)


def load_json_file(path: Path) -> Any:
    return load_json_file_with_digest(path)[0]


def canonical_json_bytes(value: Any) -> bytes:
    """Sorted keys, compact separators, UTF-8. Used for vector digests only."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def json_equal(left: Any, right: Any) -> bool:
    """JSON equality: 1 equals 1.0, but true never equals 1."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left is right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(json_equal(a, b) for a, b in zip(left, right))
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(json_equal(left[k], right[k]) for k in left)
    if type(left) is not type(right):
        return False
    return left == right


def _short(value: Any, limit: int = 60) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=True)
    return text if len(text) <= limit else text[: limit - 3] + "..."


# ---------------------------------------------------------------------------
# JSON Schema Draft 2020-12 subset validator
# ---------------------------------------------------------------------------

ANNOTATION_KEYWORDS = frozenset(
    ("$schema", "$id", "$defs", "$comment", "title", "description", "default", "examples")
)
ASSERTION_KEYWORDS = frozenset(
    (
        "$ref",
        "type",
        "enum",
        "const",
        "required",
        "properties",
        "patternProperties",
        "additionalProperties",
        "propertyNames",
        "minProperties",
        "maxProperties",
        "items",
        "prefixItems",
        "contains",
        "minContains",
        "maxContains",
        "minItems",
        "maxItems",
        "uniqueItems",
        "pattern",
        "minLength",
        "maxLength",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "allOf",
        "anyOf",
        "oneOf",
        "not",
        "if",
        "then",
        "else",
    )
)
SUPPORTED_KEYWORDS = ANNOTATION_KEYWORDS | ASSERTION_KEYWORDS
SCHEMA_MAP_KEYWORDS = ("properties", "patternProperties", "$defs")
SCHEMA_LIST_KEYWORDS = ("allOf", "anyOf", "oneOf", "prefixItems")
SCHEMA_VALUE_KEYWORDS = (
    "additionalProperties",
    "propertyNames",
    "items",
    "contains",
    "not",
    "if",
    "then",
    "else",
)
TYPE_NAMES = frozenset(("null", "boolean", "integer", "number", "string", "array", "object"))


def translate_ecma_pattern(pattern: str) -> str:
    """Translate an ECMA-262 pattern to Python `re`.

    ECMA `$` without the multiline flag matches only at the end of input. Python `$` also
    matches before a final newline, so an unescaped `$` outside a class becomes `\\Z`.
    """
    out: List[str] = []
    index = 0
    in_class = False
    while index < len(pattern):
        char = pattern[index]
        if char == "\\" and index + 1 < len(pattern):
            out.append(pattern[index : index + 2])
            index += 2
            continue
        if in_class:
            if char == "]":
                in_class = False
            out.append(char)
        elif char == "[":
            in_class = True
            out.append(char)
        elif char == "$":
            out.append(r"\Z")
        else:
            out.append(char)
        index += 1
    return "".join(out)


class Validator:
    """Validate JSON instances against a registry of Draft 2020-12 schemas.

    Supports the keyword subset that the OIPS v1 schemas use. `check_schemas` rejects any
    other keyword, so the validator never ignores an assertion silently.
    """

    def __init__(self, schemas: Dict[str, Any], digests: Optional[Dict[str, str]] = None):
        self.schemas = dict(schemas)
        self.digests = dict(digests or {})
        self._patterns: Dict[str, "re.Pattern[str]"] = {}

    @classmethod
    def from_directory(cls, directory: Path = SCHEMA_DIR) -> "Validator":
        registry: Dict[str, Any] = {}
        digests: Dict[str, str] = {}
        for name in SCHEMA_NAMES:
            filename = "%s.schema.json" % name
            document, digest = load_json_file_with_digest(directory / filename)
            schema_id = document.get("$id") if isinstance(document, dict) else None
            if schema_id != SCHEMA_BASE + filename:
                raise SchemaError("%s has an unexpected $id" % filename)
            registry[schema_id] = document
            digests[filename] = digest
        return cls(registry, digests)

    # -- schema checking -------------------------------------------------

    def check_schemas(self) -> Dict[str, List[str]]:
        """Return the problems of every registered schema, keyed by $id."""
        return {uri: self.check_schema(uri) for uri in sorted(self.schemas)}

    def check_schema(self, uri: str) -> List[str]:
        problems: List[str] = []
        document = self.schemas[uri]
        if not isinstance(document, dict):
            return ["schema root is not an object"]
        if document.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            problems.append("$schema is not Draft 2020-12")
        self._check_node(document, uri, "#", problems)
        return problems

    def _check_node(self, node: Any, base: str, pointer: str, problems: List[str]) -> None:
        if isinstance(node, bool):
            return
        if not isinstance(node, dict):
            problems.append("%s: schema is not an object or boolean" % pointer)
            return
        for keyword in sorted(node):
            if keyword not in SUPPORTED_KEYWORDS:
                problems.append("%s: unsupported keyword %r" % (pointer, keyword))
        if "$id" in node and pointer != "#":
            problems.append("%s: nested $id is not supported" % pointer)
        if "$ref" in node:
            try:
                self._resolve(node["$ref"], base)
            except SchemaError as error:
                problems.append("%s: %s" % (pointer, error))
        if "type" in node:
            types = node["type"] if isinstance(node["type"], list) else [node["type"]]
            for name in types:
                if name not in TYPE_NAMES:
                    problems.append("%s: unknown type %r" % (pointer, name))
        if "pattern" in node:
            try:
                re.compile(translate_ecma_pattern(node["pattern"]), re.ASCII)
            except (re.error, TypeError) as error:
                problems.append("%s: invalid pattern (%s)" % (pointer, error))
        if "required" in node and not (
            isinstance(node["required"], list) and all(isinstance(n, str) for n in node["required"])
        ):
            problems.append("%s: required is not a list of strings" % pointer)
        if "enum" in node and not isinstance(node["enum"], list):
            problems.append("%s: enum is not a list" % pointer)
        for keyword in SCHEMA_MAP_KEYWORDS:
            if keyword in node:
                if not isinstance(node[keyword], dict):
                    problems.append("%s/%s: not an object" % (pointer, keyword))
                    continue
                for name, child in node[keyword].items():
                    self._check_node(child, base, "%s/%s/%s" % (pointer, keyword, name), problems)
        for keyword in SCHEMA_LIST_KEYWORDS:
            if keyword in node:
                if not isinstance(node[keyword], list) or not node[keyword]:
                    problems.append("%s/%s: not a non-empty list" % (pointer, keyword))
                    continue
                for index, child in enumerate(node[keyword]):
                    self._check_node(child, base, "%s/%s/%d" % (pointer, keyword, index), problems)
        for keyword in SCHEMA_VALUE_KEYWORDS:
            if keyword in node:
                self._check_node(node[keyword], base, "%s/%s" % (pointer, keyword), problems)

    # -- reference resolution ---------------------------------------------

    def _resolve(self, ref: Any, base: str) -> Tuple[Any, str]:
        if not isinstance(ref, str):
            raise SchemaError("$ref is not a string")
        target = urllib.parse.urljoin(base, ref)
        uri, _, fragment = target.partition("#")
        if uri not in self.schemas:
            raise SchemaError("unresolvable $ref %r" % ref)
        node = self.schemas[uri]
        fragment = urllib.parse.unquote(fragment)
        if fragment == "":
            return node, uri
        if not fragment.startswith("/"):
            raise SchemaError("$ref anchor %r is not supported" % ref)
        for token in fragment[1:].split("/"):
            token = token.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and token in node:
                node = node[token]
            elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
                node = node[int(token)]
            else:
                raise SchemaError("unresolvable $ref %r" % ref)
        return node, uri

    def _pattern(self, pattern: str) -> "re.Pattern[str]":
        compiled = self._patterns.get(pattern)
        if compiled is None:
            compiled = re.compile(translate_ecma_pattern(pattern), re.ASCII)
            self._patterns[pattern] = compiled
        return compiled

    # -- validation ---------------------------------------------------------

    def validate(self, instance: Any, schema_ref: str) -> List[str]:
        """Validate `instance` against `schema_ref`. Return error strings; empty means valid."""
        uri = urllib.parse.urljoin(SCHEMA_BASE, schema_ref)
        schema, base = self._resolve(uri, SCHEMA_BASE)
        return self._validate(instance, schema, base, "$", 0)

    def is_valid(self, instance: Any, schema_ref: str) -> bool:
        return not self.validate(instance, schema_ref)

    def _validate(self, instance: Any, schema: Any, base: str, path: str, depth: int) -> List[str]:
        if depth > MAX_REF_DEPTH:
            raise SchemaError("schema reference depth exceeds %d" % MAX_REF_DEPTH)
        if schema is True:
            return []
        if schema is False:
            return ["%s: no value is allowed here" % path]
        if not isinstance(schema, dict):
            raise SchemaError("%s: schema is not an object or boolean" % path)
        errors: List[str] = []

        if "$ref" in schema:
            target, target_base = self._resolve(schema["$ref"], base)
            errors.extend(self._validate(instance, target, target_base, path, depth + 1))

        if "type" in schema:
            types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(self._is_type(instance, name) for name in types):
                errors.append(
                    "%s: expected type %s, got %s"
                    % (path, "|".join(types), json_type_name(instance))
                )
        if "enum" in schema and not any(json_equal(instance, item) for item in schema["enum"]):
            errors.append("%s: value %s is not one of the enum values" % (path, _short(instance)))
        if "const" in schema and not json_equal(instance, schema["const"]):
            errors.append(
                "%s: expected const %s, got %s" % (path, _short(schema["const"]), _short(instance))
            )

        if isinstance(instance, dict):
            errors.extend(self._validate_object(instance, schema, base, path, depth))
        if isinstance(instance, list):
            errors.extend(self._validate_array(instance, schema, base, path, depth))
        if isinstance(instance, str):
            if "minLength" in schema and len(instance) < schema["minLength"]:
                errors.append("%s: string is shorter than %d" % (path, schema["minLength"]))
            if "maxLength" in schema and len(instance) > schema["maxLength"]:
                errors.append("%s: string is longer than %d" % (path, schema["maxLength"]))
            if "pattern" in schema and not self._pattern(schema["pattern"]).search(instance):
                errors.append(
                    "%s: string %s does not match pattern %s"
                    % (path, _short(instance), schema["pattern"])
                )
        if isinstance(instance, (int, float)) and not isinstance(instance, bool):
            if "minimum" in schema and instance < schema["minimum"]:
                errors.append("%s: %s is less than minimum %s" % (path, instance, schema["minimum"]))
            if "maximum" in schema and instance > schema["maximum"]:
                errors.append(
                    "%s: %s is greater than maximum %s" % (path, instance, schema["maximum"])
                )
            if "exclusiveMinimum" in schema and instance <= schema["exclusiveMinimum"]:
                errors.append(
                    "%s: %s is not greater than %s" % (path, instance, schema["exclusiveMinimum"])
                )
            if "exclusiveMaximum" in schema and instance >= schema["exclusiveMaximum"]:
                errors.append(
                    "%s: %s is not less than %s" % (path, instance, schema["exclusiveMaximum"])
                )

        if "allOf" in schema:
            for sub in schema["allOf"]:
                errors.extend(self._validate(instance, sub, base, path, depth + 1))
        if "anyOf" in schema:
            branch_errors = [self._validate(instance, sub, base, path, depth + 1) for sub in schema["anyOf"]]
            if all(branch_errors):
                errors.append(
                    "%s: value matches no anyOf branch [%s]" % (path, _branches(branch_errors))
                )
        if "oneOf" in schema:
            branch_errors = [self._validate(instance, sub, base, path, depth + 1) for sub in schema["oneOf"]]
            matched = sum(1 for branch in branch_errors if not branch)
            if matched == 0:
                errors.append(
                    "%s: value matches no oneOf branch [%s]" % (path, _branches(branch_errors))
                )
            elif matched > 1:
                errors.append("%s: value matches %d oneOf branches, expected exactly one" % (path, matched))
        if "not" in schema and not self._validate(instance, schema["not"], base, path, depth + 1):
            errors.append("%s: value is valid against a forbidden 'not' schema" % path)
        if "if" in schema:
            if not self._validate(instance, schema["if"], base, path, depth + 1):
                if "then" in schema:
                    errors.extend(self._validate(instance, schema["then"], base, path, depth + 1))
            elif "else" in schema:
                errors.extend(self._validate(instance, schema["else"], base, path, depth + 1))
        return errors

    @staticmethod
    def _is_type(instance: Any, name: str) -> bool:
        if name == "null":
            return instance is None
        if name == "boolean":
            return isinstance(instance, bool)
        if name == "integer":
            if isinstance(instance, bool):
                return False
            return isinstance(instance, int) or (isinstance(instance, float) and instance.is_integer())
        if name == "number":
            return isinstance(instance, (int, float)) and not isinstance(instance, bool)
        if name == "string":
            return isinstance(instance, str)
        if name == "array":
            return isinstance(instance, list)
        if name == "object":
            return isinstance(instance, dict)
        raise SchemaError("unknown type %r" % name)

    def _validate_object(
        self, instance: Dict[str, Any], schema: Dict[str, Any], base: str, path: str, depth: int
    ) -> List[str]:
        errors: List[str] = []
        for name in schema.get("required", []):
            if name not in instance:
                errors.append("%s: missing required property %r" % (path, name))
        if "minProperties" in schema and len(instance) < schema["minProperties"]:
            errors.append("%s: object has fewer than %d properties" % (path, schema["minProperties"]))
        if "maxProperties" in schema and len(instance) > schema["maxProperties"]:
            errors.append("%s: object has more than %d properties" % (path, schema["maxProperties"]))
        properties = schema.get("properties", {})
        patterns = schema.get("patternProperties", {})
        for key in sorted(instance):
            value = instance[key]
            child = "%s.%s" % (path, key)
            evaluated = False
            if key in properties:
                evaluated = True
                errors.extend(self._validate(value, properties[key], base, child, depth + 1))
            for pattern, sub in patterns.items():
                if self._pattern(pattern).search(key):
                    evaluated = True
                    errors.extend(self._validate(value, sub, base, child, depth + 1))
            if not evaluated and "additionalProperties" in schema:
                additional = schema["additionalProperties"]
                if additional is False:
                    errors.append("%s: additional property %r is not allowed" % (path, key))
                else:
                    errors.extend(self._validate(value, additional, base, child, depth + 1))
            if "propertyNames" in schema:
                for problem in self._validate(key, schema["propertyNames"], base, child, depth + 1):
                    errors.append("%s: invalid property name (%s)" % (path, problem))
        return errors

    def _validate_array(
        self, instance: List[Any], schema: Dict[str, Any], base: str, path: str, depth: int
    ) -> List[str]:
        errors: List[str] = []
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append("%s: array has fewer than %d items" % (path, schema["minItems"]))
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append("%s: array has more than %d items" % (path, schema["maxItems"]))
        if schema.get("uniqueItems") is True and not _items_unique(instance):
            errors.append("%s: array items are not unique" % path)
        prefix = schema.get("prefixItems", [])
        for index, sub in enumerate(prefix[: len(instance)]):
            errors.extend(self._validate(instance[index], sub, base, "%s[%d]" % (path, index), depth + 1))
        if "items" in schema:
            for index in range(len(prefix), len(instance)):
                errors.extend(
                    self._validate(instance[index], schema["items"], base, "%s[%d]" % (path, index), depth + 1)
                )
        if "contains" in schema:
            matches = sum(
                1
                for index, item in enumerate(instance)
                if not self._validate(item, schema["contains"], base, "%s[%d]" % (path, index), depth + 1)
            )
            minimum = schema.get("minContains", 1)
            if matches < minimum:
                errors.append("%s: array contains fewer than %d matching items" % (path, minimum))
            if "maxContains" in schema and matches > schema["maxContains"]:
                errors.append(
                    "%s: array contains more than %d matching items" % (path, schema["maxContains"])
                )
        return errors


def _items_unique(items: List[Any]) -> bool:
    """uniqueItems. Homogeneous string or integer arrays use a set; other arrays compare pairwise."""
    if all(type(item) is str for item in items) or all(type(item) is int for item in items):
        return len(set(items)) == len(items)
    for i in range(len(items)):
        if any(json_equal(items[i], items[j]) for j in range(i)):
            return False
    return True


def _branches(branch_errors: List[List[str]]) -> str:
    parts = []
    for index, errors in enumerate(branch_errors):
        parts.append("branch %d: %s" % (index, "; ".join(errors[:4]) + ("; ..." if len(errors) > 4 else "")))
    return " | ".join(parts)


# ---------------------------------------------------------------------------
# Reference invariant functions (normative arithmetic of spec/02, spec/03, spec/04)
# ---------------------------------------------------------------------------


def break_even_p_star(ratio: float) -> float:
    """Closed-form break-even selective accuracy p* = R / (1 + R)."""
    if isinstance(ratio, bool) or not isinstance(ratio, (int, float)):
        raise ValueError("cost ratio must be a number")
    if not math.isfinite(ratio) or ratio <= 0:
        raise ValueError("cost ratio must be finite and positive")
    p_star = ratio / (1.0 + ratio)
    if not 0.0 < p_star < 1.0:
        raise ValueError("break-even selective accuracy must be strictly between 0 and 1")
    return p_star


def break_even_from_costs(switch_error_cost: float, efficient_saving: float) -> float:
    for value in (switch_error_cost, efficient_saving):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("costs must be numbers")
        if not math.isfinite(value) or value <= 0:
            raise ValueError("switch error cost and efficient saving must be finite and positive")
    return break_even_p_star(switch_error_cost / efficient_saving)


CONTROL_FIELDS = ("minimum_top_probability", "minimum_margin")


def validate_controls(controls: Any) -> None:
    if not isinstance(controls, dict) or set(controls) != set(CONTROL_FIELDS):
        raise ValueError("confidence controls need exactly minimum_top_probability and minimum_margin")
    for name in CONTROL_FIELDS:
        value = controls[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("%s must be a number" % name)
        if not math.isfinite(value) or not 0.0 <= value <= 1.0:
            raise ValueError("%s must be finite and in [0, 1]" % name)


def effective_controls(*layers: Optional[Dict[str, float]]) -> Dict[str, float]:
    """Per-field maximum of the default, caller, and fitted controls. None layers are absent."""
    present = [layer for layer in layers if layer is not None]
    if not present:
        raise ValueError("at least one control layer is required")
    for layer in present:
        validate_controls(layer)
    return {name: max(float(layer[name]) for layer in present) for name in CONTROL_FIELDS}


def wilson_lower_95(passes: int, samples: int) -> Optional[float]:
    if samples == 0:
        return None
    if passes < 0 or samples < 0 or passes > samples:
        raise ValueError("passes must be in [0, samples]")
    n = float(samples)
    p = passes / n
    z2 = WILSON_Z_95 * WILSON_Z_95
    center = p + z2 / (2.0 * n)
    margin = WILSON_Z_95 * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)
    return (center - margin) / (1.0 + z2 / n)


def api_key_digest(raw_key: str) -> str:
    """Return the sha256: digest of a raw API key. The raw key never leaves this function."""
    if not isinstance(raw_key, str) or not raw_key:
        raise IntegrationError("api key must be a non-empty string")
    return "sha256:" + sha256_hex(raw_key.encode("utf-8"))


_IDENTIFIER = re.compile(r"[A-Za-z0-9._-]{1,128}\Z", re.ASCII)
_DECIMAL = re.compile(r"(0|[1-9][0-9]{0,19})\Z", re.ASCII)
STAGE_HEADERS = {
    "x-oips-task-id": "task_id",
    "x-oips-step-id": "step_id",
    "x-oips-signals": "signals",
    "x-oips-context-tokens": "context_tokens",
}
WORKLOAD_HEADERS = {
    "x-oips-app": "app",
    "x-oips-team": "team",
    "x-oips-environment": "environment",
    "x-oips-cost-center": "cost_center",
    "x-oips-tags": "tags",
}


def integrate_gateway_request(case: Dict[str, Any]) -> Tuple[Dict[str, Any], List[List[str]]]:
    """Reference gateway integrator (spec/05 gateway-integrator profile).

    1. An untrusted peer loses every `x-oips-*` header before any other step.
    2. A bearer credential becomes `api_key_digest`. The raw key never enters the request.
    3. Trusted advisory headers build the workload labels and the optional stage.
    4. Every `x-oips-*` header is removed before upstream forwarding.

    Returns the placement request and the upstream header list.
    """
    route = case["route"]
    protocol = ROUTE_PROTOCOLS.get(route)
    if protocol is None:
        raise IntegrationError("route is not a supported inference route")
    headers = [[str(name), str(value)] for name, value in case["headers"]]
    if not case.get("peer_trusted", False):
        headers = [pair for pair in headers if not pair[0].lower().startswith(ADVISORY_HEADER_PREFIX)]
    advisory: Dict[str, str] = {}
    authorization: List[str] = []
    for name, value in headers:
        lower = name.lower()
        if lower == "authorization":
            authorization.append(value)
        if lower.startswith(ADVISORY_HEADER_PREFIX):
            if lower not in STAGE_HEADERS and lower not in WORKLOAD_HEADERS:
                raise IntegrationError("unknown advisory header %s" % lower)
            if lower in advisory:
                raise IntegrationError("advisory header %s is repeated" % lower)
            advisory[lower] = value
    if len(authorization) > 1:
        raise IntegrationError("authorization header is repeated")
    workload: Dict[str, Any] = {"route": route}
    if authorization:
        scheme, _, token = authorization[0].partition(" ")
        if scheme.lower() == "bearer" and token:
            workload["api_key_digest"] = api_key_digest(token)
    for header, field in sorted(WORKLOAD_HEADERS.items()):
        if header not in advisory:
            continue
        value = advisory[header]
        if field == "tags":
            tags = [tag.strip() for tag in value.split(",")]
            if not tags or len(tags) > 16 or not all(_IDENTIFIER.match(t) for t in tags):
                raise IntegrationError("tags header is malformed")
            workload["tags"] = tags
        else:
            if not _IDENTIFIER.match(value):
                raise IntegrationError("%s header is malformed" % header)
            workload[field] = value
    request: Dict[str, Any] = {
        "schema_version": 1,
        "workload": workload,
        "protocol": protocol,
        "est_input_tokens": case["est_input_tokens"],
        "est_output_tokens": case["est_output_tokens"],
    }
    stage_present = [header for header in STAGE_HEADERS if header in advisory]
    if stage_present:
        required = ("x-oips-task-id", "x-oips-step-id", "x-oips-signals")
        if any(header not in advisory for header in required):
            raise IntegrationError("stage headers are incomplete")
        task_id = advisory["x-oips-task-id"]
        if not _IDENTIFIER.match(task_id):
            raise IntegrationError("task id header is malformed")
        step = advisory["x-oips-step-id"]
        if not _DECIMAL.match(step) or int(step) < 1:
            raise IntegrationError("step id header is malformed")
        try:
            signals = loads_strict(advisory["x-oips-signals"])
        except ValueError:
            raise IntegrationError("signals header is not JSON") from None
        if (
            not isinstance(signals, list)
            or len(signals) > 32
            or not all(isinstance(s, str) and s in ROUTING_SIGNALS for s in signals)
        ):
            raise IntegrationError("signals header is not a canonical signal list")
        stage: Dict[str, Any] = {
            "route_id": case["stage_route_id"],
            "task_id": task_id,
            "step_id": int(step),
            "signals": signals,
        }
        if "x-oips-context-tokens" in advisory:
            tokens = advisory["x-oips-context-tokens"]
            if not _DECIMAL.match(tokens):
                raise IntegrationError("context tokens header is malformed")
            stage["context_tokens"] = int(tokens)
        request["stage"] = stage
    upstream = [pair for pair in headers if not pair[0].lower().startswith(ADVISORY_HEADER_PREFIX)]
    return request, upstream


def guard_new_switch(case: Dict[str, Any]) -> Dict[str, str]:
    """Reference CacheGuardV1 evaluation for a step whose base rules select `efficient`.

    Order: warm stay, switch budget, dwell floor, context-token cap. A missing context token
    count fails closed when a cap is configured.
    """
    guard = case["guard"]
    tokens = case.get("context_tokens")
    cap = guard.get("max_switch_context_tokens")
    exceeds = cap is not None and (tokens is None or tokens > cap)
    blocked = lambda reason: {"target": "capable", "reason": reason}  # noqa: E731
    if case.get("prior_efficient", False):
        if not case.get("prior_candidate_dispatched", True) and exceeds:
            return blocked("switch-context-too-large")
        return {"target": "efficient", "reason": "recent-progress"}
    if case["prior_switches"] >= guard["max_switches_per_task"]:
        return blocked("switch-budget-exhausted")
    since = case.get("steps_since_efficient")
    if since is not None and since < guard["min_dwell_steps"]:
        return blocked("switch-dwell-active")
    if exceeds:
        return blocked("switch-context-too-large")
    return {"target": "efficient", "reason": "recent-progress"}


def project_signals(signal_map: Dict[str, Any], decision: Dict[str, Any]) -> Dict[str, Any]:
    """Reference fail-closed projection of one decision through a signal map."""
    if decision.get("status") == "selected":
        raw = signal_map["on_selected"].get(decision.get("label"), signal_map["on_uncertain"])
        status = "selected"
    elif decision.get("status") == "uncertain":
        raw = signal_map["on_uncertain"]
        status = "uncertain"
    else:
        raise ValueError("decision status must be selected or uncertain")
    seen: List[str] = []
    for signal in raw:
        if signal not in seen:
            seen.append(signal)
    return {"status": status, "signals": seen, "question_id": signal_map["question_id"]}


def question_labels(question: Dict[str, Any]) -> List[str]:
    kind = question.get("type")
    if kind == "choice":
        return [option.get("id") for option in question.get("options", [])]
    if kind == "score":
        return [level.get("id") for level in question.get("levels", [])]
    if kind == "yes_no":
        return ["no", "yes"]
    return []


def decision_pack_semantic_errors(pack: Any) -> List[str]:
    """DecisionPackV1 rules that JSON Schema cannot express."""
    if not isinstance(pack, dict):
        return ["pack is not an object"]
    errors: List[str] = []
    questions = pack.get("questions") if isinstance(pack.get("questions"), dict) else {}
    controls = pack.get("default_controls") if isinstance(pack.get("default_controls"), dict) else {}
    if sorted(controls) != sorted(questions):
        errors.append("default_controls keys must exactly match question ids")
    for qid in sorted(questions):
        question = questions[qid]
        if not isinstance(question, dict):
            continue
        labels = question_labels(question)
        if len(set(labels)) != len(labels):
            errors.append("question %r has duplicate label ids" % qid)
        if question.get("type") == "score":
            values = [level.get("value") for level in question.get("levels", [])]
            numeric = all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in values)
            if numeric and any(a >= b for a, b in zip(values, values[1:])):
                errors.append("question %r score values must be strictly increasing" % qid)
    signal_map = pack.get("signal_map")
    if isinstance(signal_map, dict):
        question = questions.get(signal_map.get("question_id"))
        if not isinstance(question, dict):
            errors.append("signal_map references an unknown question_id")
        else:
            labels = set(question_labels(question))
            for label in sorted(signal_map.get("on_selected", {})):
                if label not in labels:
                    errors.append("signal_map references unknown label %r" % label)
        if any(s in PROGRESS_SIGNALS for s in signal_map.get("on_uncertain", [])):
            errors.append("signal_map on_uncertain must not emit a progress signal")
    if len(json.dumps(pack, separators=(",", ":"), ensure_ascii=False).encode("utf-8")) > 131_072:
        errors.append("decision pack exceeds 131072 bytes")
    return errors


FORBIDDEN_CONTENT_KEYS = frozenset(
    (
        "prompt",
        "prompts",
        "messages",
        "content",
        "completion",
        "response_text",
        "api_key",
        "authorization",
        "raw_task_id",
        "task_id",
    )
)
_BEARER = re.compile(r"(?i)\bbearer\s+\S")


def content_free_errors(document: Any, path: str = "$") -> List[str]:
    """Reject keys that carry content or credentials, and bearer-token values."""
    errors: List[str] = []
    if isinstance(document, dict):
        for key in sorted(document):
            if key.lower() in FORBIDDEN_CONTENT_KEYS:
                errors.append("%s: content-bearing key %r is forbidden" % (path, key))
            errors.extend(content_free_errors(document[key], "%s.%s" % (path, key)))
    elif isinstance(document, list):
        for index, item in enumerate(document):
            errors.extend(content_free_errors(item, "%s[%d]" % (path, index)))
    elif isinstance(document, str) and _BEARER.search(document):
        errors.append("%s: value carries a bearer credential" % path)
    return errors


def evidence_bundle_semantic_errors(bundle: Any) -> List[str]:
    """EvidenceBundleV1 cross-field rules for offline verification."""
    if not isinstance(bundle, dict):
        return ["bundle is not an object"]
    errors = content_free_errors(bundle)
    try:
        run = bundle["runs"][0]
        if bundle["generated_from"]["run_id"] != run["run_id"]:
            errors.append("generated_from.run_id does not match runs[0].run_id")
        legend = sorted(entry["confidence"] for entry in bundle["disclosure"]["confidence_legend"])
        if legend != sorted(("observed", "declared", "canary-verified", "unverified")):
            errors.append("confidence_legend must name each confidence value once")
        decision_refs = [d["decision_ref"] for d in bundle["decisions"]]
        coverage_refs = [d["decision_ref"] for d in bundle["coverage"]["decisions"]]
        if decision_refs != coverage_refs:
            errors.append("coverage.decisions must list the decision refs in decision order")
        sequences = [d["sequence"] for d in bundle["decisions"]]
        if any(a >= b for a, b in zip(sequences, sequences[1:])):
            errors.append("decision sequences must strictly increase")
        for name, coverage in (
            ("coverage.protocol_coverage", bundle["coverage"]["protocol_coverage"]),
            ("aggregates.protocol_coverage", bundle["aggregates"]["protocol_coverage"]),
        ):
            if coverage["supported_records"] + coverage["unsupported_records"] != coverage["total_inference_records"]:
                errors.append("%s counts do not add up" % name)
        if run["recorded"] + run["dropped"] > run["accepted"]:
            errors.append("run recorded plus dropped exceeds accepted")
    except (KeyError, IndexError, TypeError) as error:
        errors.append("bundle structure is incomplete (%s)" % error)
    return errors


def release_binding_errors(fit: Dict[str, Any], acceptance: Dict[str, Any], status: Dict[str, Any]) -> List[str]:
    """Check that an acceptance and a quality status bind the exact fit bytes."""
    errors: List[str] = []
    fit_digest = sha256_hex(canonical_json_bytes(fit))
    acceptance_digest = sha256_hex(canonical_json_bytes(acceptance))
    if acceptance.get("fit_sha256") != fit_digest:
        errors.append("acceptance fit_sha256 does not match the fit bytes")
    weights = fit.get("calibration", {}).get("model", {}).get("weights_sha256")
    if acceptance.get("weights_sha256") != weights:
        errors.append("acceptance weights_sha256 does not match the fit weight identity")
    if status.get("quality_accepted") is True:
        if status.get("calibration_fit_sha256") != fit_digest:
            errors.append("status calibration_fit_sha256 does not match the fit bytes")
        if status.get("acceptance_sha256") != acceptance_digest:
            errors.append("status acceptance_sha256 does not match the acceptance bytes")
    if fit.get("quality_accepted") is not False:
        errors.append("a confidence fit must state quality_accepted false")
    return errors


# ---------------------------------------------------------------------------
# Offline vectors
# ---------------------------------------------------------------------------


def _check_header_hygiene_case(document: Dict[str, Any]) -> List[str]:
    case = document["input"]
    expected = document["expected"]
    raw_keys = [
        value.partition(" ")[2]
        for name, value in case["headers"]
        if name.lower() == "authorization" and value.partition(" ")[2]
    ]
    try:
        request, upstream = integrate_gateway_request(case)
    except IntegrationError as error:
        if expected.get("reject"):
            return []
        return ["integrator rejected the input: %s" % error]
    if expected.get("reject"):
        return ["integrator accepted an input that it must reject"]
    errors: List[str] = []
    if not json_equal(request, expected["placement_request"]):
        errors.append("placement request %s differs from expected" % _short(request, 200))
    if not json_equal(upstream, expected["upstream_headers"]):
        errors.append("upstream headers %s differ from expected" % _short(upstream, 200))
    encoded = json.dumps(request)
    for raw in raw_keys:
        if raw in encoded:
            errors.append("the raw API key crossed into the placement request")
    if any(name.lower().startswith(ADVISORY_HEADER_PREFIX) for name, _ in upstream):
        errors.append("an advisory header reached the upstream")
    return errors


def _check_economic_case(document: Dict[str, Any]) -> List[str]:
    kind = document["kind"]
    if kind == "p-star-ratio":
        try:
            value = break_even_p_star(document["ratio"])
        except ValueError as error:
            return [] if document.get("expect_error") else ["unexpected error: %s" % error]
        if document.get("expect_error"):
            return ["ratio %s must be rejected" % _short(document["ratio"])]
        if abs(value - document["expected_p_star"]) > 1e-12:
            return ["p* for R=%s is %r, expected %r" % (document["ratio"], value, document["expected_p_star"])]
        return []
    if kind == "p-star-costs":
        try:
            value = break_even_from_costs(document["switch_error_cost"], document["efficient_saving"])
        except ValueError as error:
            return [] if document.get("expect_error") else ["unexpected error: %s" % error]
        if document.get("expect_error"):
            return ["costs must be rejected"]
        if abs(value - document["expected_p_star"]) > 1e-12:
            return ["p* from costs is %r, expected %r" % (value, document["expected_p_star"])]
        return []
    if kind == "controls-dominance":
        layers = [document.get("default"), document.get("caller"), document.get("fitted")]
        try:
            effective = effective_controls(*layers)
        except ValueError as error:
            return [] if document.get("expect_error") else ["unexpected error: %s" % error]
        if document.get("expect_error"):
            return ["invalid controls must be rejected"]
        errors = []
        if not json_equal(effective, document["expected_effective"]):
            errors.append("effective controls %s differ from expected" % _short(effective))
        for layer in layers:
            if layer is None:
                continue
            for name in CONTROL_FIELDS:
                if effective[name] < layer[name]:
                    errors.append("effective %s is weaker than an input layer" % name)
        return errors
    return ["unknown economic case kind %r" % kind]


def _check_guard_case(document: Dict[str, Any], validator: Validator) -> List[str]:
    outcome = guard_new_switch(document["input"])
    errors = validator.validate(outcome, "stage-routing.schema.json#/$defs/routingOutcome")
    errors.extend(validator.validate(document["input"]["guard"], "stage-routing.schema.json#/$defs/stageCacheGuard"))
    if not json_equal(outcome, document["expected"]):
        errors.append("guard outcome %s, expected %s" % (_short(outcome), _short(document["expected"])))
    return errors


def _check_projection_case(document: Dict[str, Any], validator: Validator) -> List[str]:
    projection = project_signals(document["signal_map"], document["decision"])
    errors = validator.validate(projection, "signal-projection.schema.json#/$defs/signalProjection")
    if not json_equal(projection, document["expected"]):
        errors.append("projection %s, expected %s" % (_short(projection), _short(document["expected"])))
    return errors


def _invariant_errors(
    name: str, document: Any, vector: Dict[str, Any], validator: Validator
) -> List[str]:
    if name == "decision-pack-semantics":
        return decision_pack_semantic_errors(document)
    if name == "evidence-content-free":
        return evidence_bundle_semantic_errors(document)
    if name == "release-binding":
        docs = {case["case"]: case["document"] for case in vector["payload"]}
        return release_binding_errors(docs["confidence-fit"], docs["release-acceptance"], docs["quality-status"])
    if name == "placement-content-free":
        return content_free_errors(document)
    if name == "advisory-only":
        if isinstance(document, dict) and "authority" in document and document["authority"] != "advisory-only":
            return ["authority must be advisory-only"]
        return []
    raise SchemaError("unknown invariant %r" % name)


def run_vector(vector: Dict[str, Any], validator: Validator) -> Dict[str, Any]:
    """Run one OIPS-TC vector. A positive passes when every case is valid. A negative
    passes when every case is invalid and the errors name the expected reason."""
    expect_valid = vector["expect_valid"]
    schema = vector.get("schema")
    invariants = vector.get("invariants", [])
    kind = vector.get("check", "schema")
    cases_out = []
    for index, case in enumerate(vector["payload"]):
        errors: List[str] = []
        fixture_error: Optional[str] = None
        case_name = case.get("case", "#%d" % index) if isinstance(case, dict) else "#%d" % index
        try:
            document = case["document"]
            case_schema = case.get("schema", schema)
            if kind == "schema":
                case_invariants = case.get("invariants", invariants)
                if not case_schema and not case_invariants:
                    fixture_error = "vector case specifies neither a schema nor an invariant assertion"
                else:
                    if case_schema:
                        errors.extend(validator.validate(document, case_schema))
                    for name in case_invariants:
                        errors.extend(_invariant_errors(name, document, vector, validator))
            elif kind == "header-hygiene":
                errors.extend(_check_header_hygiene_case(document))
                if "placement_request" in document["expected"]:
                    errors.extend(
                        validator.validate(
                            document["expected"]["placement_request"],
                            "placement-decision.schema.json#/$defs/placementRequest",
                        )
                    )
            elif kind == "economic-calibration":
                errors.extend(_check_economic_case(document))
            elif kind == "cache-guard":
                errors.extend(_check_guard_case(document, validator))
            elif kind == "signal-projection":
                errors.extend(_check_projection_case(document, validator))
            else:
                raise SchemaError("unknown vector check %r" % kind)
        except (KeyError, TypeError, AttributeError, IndexError) as error:
            fixture_error = "vector case is malformed (%s: %s)" % (type(error).__name__, error)
        except ValueError as error:
            errors.append("vector case is malformed (%s: %s)" % (type(error).__name__, error))
        reason = case.get("reason") if isinstance(case, dict) else None
        if fixture_error is not None:
            passed, detail = False, fixture_error
        elif expect_valid:
            passed = not errors
            detail = "valid" if passed else "; ".join(errors[:6])
        elif not isinstance(reason, str) or not reason.strip():
            passed, detail = False, "negative case has no expected rejection reason"
        else:
            joined = "\n".join(errors)
            passed = bool(errors) and reason in joined
            if not errors:
                detail = "accepted, but must be rejected"
            elif reason not in joined:
                detail = "rejected without the expected reason %r: %s" % (reason, "; ".join(errors[:4]))
            else:
                detail = "rejected: %s" % next(e for e in errors if reason in e)
        cases_out.append({"case": case_name, "status": "PASS" if passed else "FAIL", "detail": detail})
    for case in vector.get("schema_documents", []):
        # Companion documents of a reference-check vector. They always validate.
        try:
            errors = validator.validate(case["document"], case["schema"])
        except (KeyError, TypeError) as error:
            errors = ["schema document is malformed (%s)" % error]
        cases_out.append(
            {
                "case": "schema:%s" % case["case"],
                "status": "FAIL" if errors else "PASS",
                "detail": "; ".join(errors[:6]) if errors else "valid",
            }
        )
    status = "PASS" if cases_out and all(c["status"] == "PASS" for c in cases_out) else "FAIL"
    return {
        "id": vector["id"],
        "profile": vector["profile"],
        "expect_valid": expect_valid,
        "status": status,
        "cases": cases_out,
    }


def load_vectors_with_digest(path: Path = VECTORS_PATH) -> Tuple[Dict[str, Any], str]:
    document, digest = load_json_file_with_digest(path)
    if not isinstance(document, dict) or document.get("format") != "oips-conformance-vectors-v1":
        raise UsageError("vector file has an unsupported format")
    vectors = document.get("vectors")
    if not isinstance(vectors, list) or not all(
        isinstance(v, dict)
        and isinstance(v.get("id"), str)
        and isinstance(v.get("expect_valid"), bool)
        and isinstance(v.get("payload"), list)
        for v in vectors
    ):
        raise UsageError("vector file needs a vectors list of objects with id, expect_valid, and payload")
    return document, digest


def load_vectors(path: Path = VECTORS_PATH) -> Dict[str, Any]:
    return load_vectors_with_digest(path)[0]


def required_vector_ids(profile: Optional[str]) -> List[str]:
    if profile:
        return list(PROFILE_REQUIREMENTS[profile])
    return sorted({tc for ids in PROFILE_REQUIREMENTS.values() for tc in ids})


def _presence_failure(tc: str, profile: Optional[str], detail: str) -> Dict[str, Any]:
    return {
        "id": tc,
        "profile": profile or "all",
        "expect_valid": None,
        "status": "FAIL",
        "cases": [{"case": "presence", "status": "FAIL", "detail": detail}],
    }


def run_offline(
    validator: Validator, vectors: Dict[str, Any], profile: Optional[str] = None
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Run the vectors of a profile. Each required vector ID must appear exactly once."""
    required = required_vector_ids(profile)
    counts: Dict[str, int] = {}
    for vector in vectors["vectors"]:
        counts[vector["id"]] = counts.get(vector["id"], 0) + 1
    results: List[Dict[str, Any]] = []
    for tc in required:
        if counts.get(tc, 0) == 0:
            results.append(_presence_failure(tc, profile, "required vector is missing from the vector file"))
        elif counts[tc] > 1:
            results.append(
                _presence_failure(tc, profile, "required vector appears %d times; it must appear once" % counts[tc])
            )
    failed_ids = {r["id"] for r in results}
    for vector in vectors["vectors"]:
        if vector["id"] in failed_ids or (profile and vector["id"] not in required):
            continue
        results.append(run_vector(vector, validator))
    return results, reference_invariant_checks(profile)


def reference_invariant_checks(profile: Optional[str] = None) -> List[Dict[str, Any]]:
    """Self-checks of the reference arithmetic against pinned golden values."""
    checks: List[Dict[str, Any]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "status": "PASS" if ok else "FAIL", "detail": detail})

    if profile in (None, "system1-engine"):
        golden = {1: 0.5, 3: 0.75, 9: 0.9, 19: 0.95}
        values = {r: break_even_p_star(r) for r in golden}
        record(
            "economic-calibration",
            all(abs(values[r] - golden[r]) <= 1e-12 for r in golden),
            "p* = R / (1 + R) for R in {1, 3, 9, 19}",
        )
        effective = effective_controls(
            {"minimum_top_probability": 0.7, "minimum_margin": 0.2},
            {"minimum_top_probability": 0.5, "minimum_margin": 0.3},
            {"minimum_top_probability": 0.8, "minimum_margin": 0.1},
        )
        record(
            "controls-dominance",
            effective == {"minimum_top_probability": 0.8, "minimum_margin": 0.3},
            "effective = max(default, caller, fitted) per field",
        )
    if profile in (None, "gateway-integrator"):
        request, upstream = integrate_gateway_request(
            {
                "route": "/v1/chat/completions",
                "headers": [["authorization", "Bearer raw-key"], ["x-oips-signals", "[\"write\"]"]],
                "peer_trusted": False,
                "est_input_tokens": 1,
                "est_output_tokens": 1,
                "stage_route_id": "r",
            }
        )
        record(
            "header-hygiene",
            "stage" not in request
            and request["workload"]["api_key_digest"] == api_key_digest("raw-key")
            and "raw-key" not in json.dumps(request)
            and not any(n.startswith(ADVISORY_HEADER_PREFIX) for n, _ in upstream),
            "untrusted advisory headers are scrubbed; only the sha256: key digest crosses",
        )
    if profile in (None, "placement-engine"):
        record(
            "wilson-lower-bound",
            wilson_lower_95(0, 0) is None
            and abs(wilson_lower_95(10, 10) - 0.7224672001371109) < 1e-12
            and abs(wilson_lower_95(5, 10) - 0.236593090512564) < 1e-12,
            "Wilson 95% lower bound golden values",
        )
    return checks


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


def input_digests(validator: Validator, vectors_digest: str) -> Dict[str, Any]:
    """Digests of the exact bytes the runner loaded. No input file is opened twice."""
    return {"schemas": dict(sorted(validator.digests.items())), "vectors": vectors_digest}


def build_report(
    mode: str,
    profile: str,
    inputs: Dict[str, Any],
    schema_results: List[Dict[str, Any]],
    vector_results: List[Dict[str, Any]],
    invariant_results: List[Dict[str, Any]],
    live_results: Optional[List[Dict[str, Any]]] = None,
    target: Optional[Dict[str, Any]] = None,
    observed: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    live_results = live_results or []
    required = (
        [r["status"] for r in schema_results]
        + [r["status"] for r in vector_results]
        + [r["status"] for r in invariant_results]
        + [r["status"] for r in live_results if r.get("required", True)]
    )
    failed = sum(1 for status in required if status == "FAIL")
    report: Dict[str, Any] = {
        "format": REPORT_FORMAT,
        "oips_version": OIPS_VERSION,
        "runner": {"name": RUNNER_NAME, "version": OIPS_VERSION},
        "mode": mode,
        "profile": profile,
        "conformant": failed == 0 and bool(required),
        "inputs": inputs,
        "schemas": schema_results,
        "vectors": vector_results,
        "invariant_checks": invariant_results,
        "live_checks": live_results,
        "summary": {
            "vectors_total": len(vector_results),
            "vectors_passed": sum(1 for r in vector_results if r["status"] == "PASS"),
            "live_total": len(live_results),
            "live_passed": sum(1 for r in live_results if r["status"] == "PASS"),
            "live_skipped": sum(1 for r in live_results if r["status"] == "SKIP"),
            "failed": failed,
        },
    }
    if target is not None:
        report["target"] = target
    if observed is not None:
        report["observed"] = observed
    return report


def schema_check_results(validator: Validator) -> List[Dict[str, Any]]:
    results = []
    for uri, problems in validator.check_schemas().items():
        results.append(
            {
                "id": uri,
                "status": "FAIL" if problems else "PASS",
                "detail": "; ".join(problems) if problems else "parses; every keyword supported; every $ref resolves",
            }
        )
    return results


def _secret_forms(secret: str) -> List[str]:
    """The raw, JSON-escaped, and URL-encoded forms of a secret, longest first."""
    if not secret:
        return []
    forms = {
        secret,
        json.dumps(secret)[1:-1],
        json.dumps(secret, ensure_ascii=False)[1:-1],
        urllib.parse.quote(secret, safe=""),
        urllib.parse.quote_plus(secret),
    }
    return sorted((form for form in forms if form), key=len, reverse=True)


def _redact_secret(text: str, secret: Optional[str]) -> str:
    """Replace every form of `secret` in `text` with [REDACTED]."""
    for form in _secret_forms(secret or ""):
        text = text.replace(form, REDACTED)
    return text


def _redact_all(text: str, secrets: Sequence[str]) -> str:
    for secret in secrets:
        text = _redact_secret(text, secret)
    return text


def _contains_secret(text: str, secrets: Sequence[str]) -> bool:
    return any(form in text for secret in secrets for form in _secret_forms(secret))


def redact_value(value: Any, secrets: Sequence[str]) -> Any:
    """Redact every string and object key of a report or a response body."""
    if not secrets:
        return value
    if isinstance(value, str):
        return _redact_all(value, secrets)
    if isinstance(value, list):
        return [redact_value(item, secrets) for item in value]
    if isinstance(value, dict):
        return {_redact_all(key, secrets): redact_value(item, secrets) for key, item in value.items()}
    return value


def _reflects_secret(value: Any, secrets: Sequence[str]) -> bool:
    if isinstance(value, str):
        return _contains_secret(value, secrets)
    if isinstance(value, list):
        return any(_reflects_secret(item, secrets) for item in value)
    if isinstance(value, dict):
        return any(_contains_secret(k, secrets) or _reflects_secret(v, secrets) for k, v in value.items())
    return False


def credential_secrets(value: Optional[str]) -> List[str]:
    """The full credential and, for `<scheme> <token>`, the bare token."""
    if not value:
        return []
    secrets = [value]
    token = value.partition(" ")[2].strip()
    if token and token != value:
        secrets.append(token)
    return secrets


def emit_report(report: Dict[str, Any], destination: Optional[str]) -> None:
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if destination is None:
        sys.stdout.write(text)
        return
    path = Path(destination)
    directory = path.resolve().parent
    descriptor, temporary = tempfile.mkstemp(prefix=".oips-report-", dir=str(directory))
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def print_summary(report: Dict[str, Any], stream: Any = None) -> None:
    stream = stream or sys.stderr
    for result in report["schemas"]:
        stream.write("%s schema %s\n" % (result["status"], result["id"].rsplit("/", 1)[-1]))
    for result in report["vectors"]:
        stream.write("%s %s [%s]\n" % (result["status"], result["id"], result["profile"]))
        if result["status"] != "PASS":
            for case in result["cases"]:
                if case["status"] != "PASS":
                    stream.write("    %s: %s\n" % (case["case"], case["detail"]))
    for result in report["invariant_checks"]:
        stream.write("%s invariant %s\n" % (result["status"], result["name"]))
    for result in report["live_checks"]:
        stream.write("%s live %s %s\n" % (result["status"], result["id"], result["detail"]))
    summary = report["summary"]
    stream.write(
        "vectors %d/%d PASS; live %d/%d PASS (%d skipped); profile %s conformant=%s\n"
        % (
            summary["vectors_passed"],
            summary["vectors_total"],
            summary["live_passed"],
            summary["live_total"],
            summary["live_skipped"],
            report["profile"],
            str(report["conformant"]).lower(),
        )
    )


# ---------------------------------------------------------------------------
# Bounded loopback HTTP client
# ---------------------------------------------------------------------------


class HttpResult:
    def __init__(self, status: int, body: bytes, headers: Dict[str, str]):
        self.status = status
        self.body = body
        self.headers = headers

    def json(self) -> Any:
        return loads_strict(self.body.decode("utf-8"))


class TransportError(Exception):
    pass


def is_loopback_host(host: str) -> bool:
    """Only IP literals count as loopback. A resolved name is not a validated boundary."""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_target_url(url: str, allow_non_loopback: bool) -> urllib.parse.SplitResult:
    try:
        parts = urllib.parse.urlsplit(url)
        _ = parts.port
    except ValueError as error:
        raise UsageError("invalid URL: %s" % error) from None
    if parts.scheme not in ("http", "https"):
        raise UsageError("URL scheme must be http or https")
    if not parts.hostname:
        raise UsageError("URL has no host")
    if parts.username or parts.password:
        raise UsageError("URL must not carry credentials")
    if parts.query or parts.fragment:
        raise UsageError("URL must not carry a query or fragment")
    if not is_loopback_host(parts.hostname):
        if not allow_non_loopback:
            raise UsageError(
                "target host %s is not a loopback IP literal; pass --allow-non-loopback to override"
                % parts.hostname
            )
        if parts.scheme != "https":
            raise UsageError("a non-loopback target requires https")
    return parts


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("request deadline exceeded")
    return max(0.001, remaining)


class _DeadlineReader(io.RawIOBase):
    """Socket reader that shrinks the socket timeout to the shared deadline before each read."""

    def __init__(self, sock: Any, deadline: float):
        super().__init__()
        self._sock = sock
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        self._sock.settimeout(_remaining(self._deadline))
        return self._sock.recv_into(buffer)


class _DeadlineSocket:
    """What http.client.HTTPResponse needs from a socket: a deadline-bound makefile()."""

    def __init__(self, sock: Any, deadline: float):
        self._sock = sock
        self._deadline = deadline

    def makefile(self, mode: str = "rb", *args: Any, **kwargs: Any) -> io.BufferedReader:
        return io.BufferedReader(_DeadlineReader(self._sock, self._deadline))


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.socket_path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


class Endpoint:
    """One HTTP origin or Unix socket. Never follows redirects. Never uses a proxy.

    `timeout` bounds the total elapsed time of one request: connect, send, header read, and
    body read share one deadline.
    """

    def __init__(
        self,
        parts: Optional[urllib.parse.SplitResult] = None,
        socket_path: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ):
        self.parts = parts
        self.socket_path = socket_path
        self.timeout = timeout

    def _connection(self) -> http.client.HTTPConnection:
        if self.socket_path is not None:
            return UnixHTTPConnection(self.socket_path, self.timeout)
        assert self.parts is not None
        host = self.parts.hostname or ""
        port = self.parts.port
        if self.parts.scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=self.timeout)
        return http.client.HTTPConnection(host, port, timeout=self.timeout)

    def request(
        self,
        method: str,
        path: str,
        body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> HttpResult:
        deadline = time.monotonic() + self.timeout
        connection = self._connection()
        send_headers = {"Accept": "application/json", "Connection": "close"}
        if body is not None:
            send_headers["Content-Type"] = "application/json"
        send_headers.update(headers or {})
        try:
            connection.timeout = _remaining(deadline)
            connection.connect()
            connection.sock.settimeout(_remaining(deadline))
            connection.response_class = lambda sock, *args, **kwargs: http.client.HTTPResponse(  # type: ignore[assignment]
                _DeadlineSocket(sock, deadline), *args, **kwargs
            )
            connection.request(method, path, body=body, headers=send_headers)
            response = connection.getresponse()
            declared = response.getheader("Content-Length")
            if declared is not None and declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
                raise TransportError("response exceeds %d bytes" % MAX_RESPONSE_BYTES)
            data = response.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise TransportError("response exceeds %d bytes" % MAX_RESPONSE_BYTES)
            result_headers = {name.lower(): value for name, value in response.getheaders()}
            return HttpResult(response.status, data, result_headers)
        except (OSError, http.client.HTTPException) as error:
            raise TransportError("%s: %s" % (type(error).__name__, error)) from None
        finally:
            connection.close()


def _live(check_id: str, tc: Optional[str], ok: Optional[bool], detail: str, required: bool = True) -> Dict[str, Any]:
    status = "SKIP" if ok is None else ("PASS" if ok else "FAIL")
    return {"id": check_id, "tc": tc, "status": status, "detail": detail, "required": required}


def _json_depth_exceeds(value: Any, limit: int) -> bool:
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (dict, list)):
            if depth > limit:
                return True
            children = node.values() if isinstance(node, dict) else node
            stack.extend((child, depth + 1) for child in children)
    return False


def _json_body(result: HttpResult) -> Tuple[bool, Any, Optional[str]]:
    """Return (True, value, None) for strict JSON, including `null`, or (False, None, error)."""
    try:
        value = result.json()
    except RecursionError:
        return False, None, "response is not strict JSON (nesting exceeds the parser limit)"
    except (ValueError, UnicodeDecodeError) as error:
        return False, None, "response is not strict JSON (%s)" % error
    if _json_depth_exceeds(value, MAX_LIVE_JSON_DEPTH):
        return False, None, "response nesting exceeds %d levels" % MAX_LIVE_JSON_DEPTH
    return True, value, None


def _live_json(result: HttpResult, secrets: Sequence[str]) -> Tuple[bool, Any, List[str]]:
    """Parse a live body. A body that reflects a configured credential fails, and every
    string that carries the credential is redacted before any check can quote it."""
    ok, value, problem = _json_body(result)
    errors = [problem] if problem else []
    if ok and _reflects_secret(value, secrets):
        errors.append("response reflects the configured credential")
        value = redact_value(value, secrets)
    return ok, value, errors


# ---------------------------------------------------------------------------
# certify-placement
# ---------------------------------------------------------------------------

PLAIN_PLACEMENT_REQUEST = {
    "schema_version": 1,
    "workload": {"route": "/v1/embeddings", "app": "oips-conformance", "tags": ["certification"]},
    "protocol": "embeddings",
    "est_input_tokens": 50000,
    "est_output_tokens": 0,
}
REJECTION_STATUSES = (400, 422)
SYNTHETIC_RAW_KEY = "oips-synthetic-raw-key-0000000000000000"


def _error_paths(errors: List[str]) -> str:
    """Error locations only. Local fixture values (for example a raw key) never reach a report."""
    return ", ".join(sorted({error.split(":", 1)[0] for error in errors}))


def _echoes_text(result: HttpResult, needle: str) -> bool:
    """True when the raw body or any decoded JSON string or key carries `needle`."""
    if needle.encode("utf-8") in result.body:
        return True
    ok, value, _ = _json_body(result)
    return ok and _reflects_secret(value, [needle])


def certify_placement(
    endpoint: Endpoint,
    path: str,
    validator: Validator,
    authorization: Optional[str],
    golden: Optional[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    headers = {"Authorization": authorization} if authorization else {}
    secrets = credential_secrets(authorization)
    results: List[Dict[str, Any]] = []

    def post(document: Any = None, raw: Optional[bytes] = None) -> HttpResult:
        body = raw if raw is not None else json.dumps(document).encode("utf-8")
        return endpoint.request("POST", path, body=body, headers=headers)

    if golden is not None:
        for index, vector in enumerate(golden.get("vectors", [])):
            check_id = "LIVE-P-GOLDEN-%02d" % (index + 1)
            if not isinstance(vector, dict) or "request" not in vector or "response" not in vector:
                results.append(_live(check_id, "OIPS-TC-001", False, "#%d: golden vector needs request and response; not transmitted" % index))
                continue
            name = vector.get("name") if isinstance(vector.get("name"), str) else str(index)
            local = validator.validate(vector["request"], "placement-decision.schema.json#/$defs/placementRequest")
            if local:
                results.append(
                    _live(check_id, "OIPS-TC-001", False, "%s: golden request is invalid at %s; not transmitted" % (name, _error_paths(local)))
                )
                continue
            try:
                result = post(vector["request"])
            except TransportError as error:
                results.append(_live(check_id, "OIPS-TC-001", False, "%s: %s" % (name, error)))
                continue
            ok, body, errors = _live_json(result, secrets)
            if result.status != 200 or not ok:
                results.append(_live(check_id, "OIPS-TC-001", False, "%s: HTTP %d %s" % (name, result.status, "; ".join(errors))))
                continue
            errors.extend(validator.validate(body, "placement-decision.schema.json#/$defs/placementResponse"))
            expected = vector["response"]
            if not json_equal(body, expected):
                if isinstance(body, dict) and isinstance(expected, dict):
                    differing = sorted(k for k in expected if not json_equal(body.get(k), expected[k]))
                    extra = sum(1 for k in body if k not in expected)
                    if extra:
                        differing.append("%d unexpected field(s)" % extra)
                else:
                    differing = ["<body>"]
                errors.append("response differs from golden in %s" % ", ".join(differing))
            results.append(_live(check_id, "OIPS-TC-001", not errors, "%s: %s" % (name, "; ".join(errors) or "matches golden")))

    try:
        first = post(PLAIN_PLACEMENT_REQUEST)
        ok, body, errors = _live_json(first, secrets)
        if first.status != 200:
            errors.append("HTTP %d" % first.status)
        if ok:
            errors.extend(validator.validate(body, "placement-decision.schema.json#/$defs/placementResponse"))
            errors.extend(content_free_errors(body))
        results.append(_live("LIVE-P01-valid-advisory-response", "OIPS-TC-001", not errors, "; ".join(errors) or "advisory-only response validates"))
        second = post(PLAIN_PLACEMENT_REQUEST)
        second_ok, second_body, second_errors = _live_json(second, secrets)
        same = (
            not errors
            and second.status == 200
            and second_ok
            and not second_errors
            and json_equal(body, second_body)
        )
        results.append(
            _live(
                "LIVE-P02-deterministic-decision-id",
                "OIPS-TC-001",
                same,
                "identical request yields an identical decision" if same else "repeated request changed the decision or failed",
            )
        )
    except TransportError as error:
        results.append(_live("LIVE-P01-valid-advisory-response", "OIPS-TC-001", False, str(error)))
        results.append(_live("LIVE-P02-deterministic-decision-id", "OIPS-TC-001", False, "not reached"))

    rejections = [
        ("LIVE-P03-reject-raw-api-key-field", "OIPS-TC-002", _with_workload(api_key=SYNTHETIC_RAW_KEY), None),
        ("LIVE-P04-reject-non-digest-key", "OIPS-TC-002", _with_workload(api_key_digest=SYNTHETIC_RAW_KEY), None),
        ("LIVE-P05-reject-malformed-json", "OIPS-TC-002", None, b"{\"schema_version\": 1, "),
        ("LIVE-P06-reject-unknown-field", "OIPS-TC-002", dict(PLAIN_PLACEMENT_REQUEST, prompt="hello"), None),
        (
            "LIVE-P07-reject-unknown-signal",
            "OIPS-TC-005",
            dict(
                PLAIN_PLACEMENT_REQUEST,
                stage={"route_id": "oips-conformance", "task_id": "t-1", "step_id": 1, "signals": ["deploy"]},
            ),
            None,
        ),
        ("LIVE-P08-reject-wrong-schema-version", "OIPS-TC-002", dict(PLAIN_PLACEMENT_REQUEST, schema_version=2), None),
    ]
    for check_id, tc, document, raw in rejections:
        try:
            result = post(document, raw)
        except TransportError as error:
            results.append(_live(check_id, tc, False, str(error)))
            continue
        ok = result.status in REJECTION_STATUSES
        detail = "HTTP %d" % result.status
        if _echoes_text(result, SYNTHETIC_RAW_KEY):
            ok = False
            detail += "; response echoes the raw key"
        if any(_echoes_text(result, secret) for secret in secrets):
            ok = False
            detail += "; response reflects the configured credential"
        results.append(_live(check_id, tc, ok, detail))
    return results


def _with_workload(**fields: Any) -> Dict[str, Any]:
    request = json.loads(json.dumps(PLAIN_PLACEMENT_REQUEST))
    request["workload"].update(fields)
    return request


# ---------------------------------------------------------------------------
# certify-system1
# ---------------------------------------------------------------------------

DECIDE_PROBE = {
    "state": {"check": "conformance", "exit_code": 1, "step": 3},
    "questions": {
        "probe_yes_no": {"type": "yes_no", "instructions": "Did the check fail?"},
        "probe_choice": {
            "type": "choice",
            "instructions": "Classify the check outcome.",
            "options": [
                {"id": "failed", "description": "The check failed."},
                {"id": "passed", "description": "The check passed."},
                {"id": "unclear", "description": "The outcome is unclear."},
            ],
        },
    },
    "controls": {
        "probe_yes_no": {"minimum_top_probability": 0.6, "minimum_margin": 0.1},
        "probe_choice": {"minimum_top_probability": 0.5, "minimum_margin": 0.05},
    },
}
UNCERTAIN_REASONS = ("caller_abstained", "tied_top_labels", "below_probability", "below_margin")


def _is_unit_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 1


def decision_result_errors(
    qid: str, decision: Any, labels: Sequence[str], controls: Optional[Dict[str, float]]
) -> List[str]:
    """Check one typed decision against the System 1 decision rules."""
    if not isinstance(decision, dict):
        return ["%s: decision is not an object" % qid]
    errors: List[str] = []
    status = decision.get("status")
    probabilities = decision.get("probabilities")
    if not isinstance(probabilities, dict) or sorted(probabilities) != sorted(labels):
        return ["%s: probabilities must name exactly the question labels" % qid]
    values = list(probabilities.values())
    if not values or not all(_is_unit_number(p) for p in values):
        return ["%s: probabilities must be numbers in [0, 1]" % qid]
    for name in ("top_probability", "margin"):
        if not _is_unit_number(decision.get(name)):
            return ["%s: %s must be a number in [0, 1]" % (qid, name)]
    if abs(sum(values) - 1.0) > 1e-6:
        errors.append("%s: probabilities must sum to 1" % qid)
    ranked = sorted(values, reverse=True)
    top = ranked[0]
    margin = top - ranked[1] if len(ranked) > 1 else top
    if abs(decision["top_probability"] - top) > 1e-9:
        errors.append("%s: top_probability does not equal the largest probability" % qid)
    if abs(decision["margin"] - margin) > 1e-9:
        errors.append("%s: margin does not equal top minus second probability" % qid)
    if status == "selected":
        label = decision.get("label")
        if not isinstance(label, str) or label not in labels or abs(probabilities[label] - top) > 1e-12:
            errors.append("%s: selected label is not the top label" % qid)
        if margin == 0:
            errors.append("%s: a tie must be uncertain" % qid)
        if controls is not None and (
            top < controls["minimum_top_probability"] or margin < controls["minimum_margin"]
        ):
            errors.append("%s: selected below the effective confidence controls" % qid)
    elif status == "uncertain":
        if decision.get("reason") not in UNCERTAIN_REASONS:
            errors.append("%s: uncertain reason is not a defined value" % qid)
    else:
        errors.append("%s: status must be selected or uncertain" % qid)
    return errors


SHA256_HEX = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
OBSERVED_BOOLEAN_FIELDS = ("ready", "calibrated", "quality_accepted")
OBSERVED_DIGEST_FIELDS = ("calibration_fit_sha256", "acceptance_sha256", "model_identity_sha256")
SHAPE_ONLY_DETAIL = "health status shape valid (no local acceptance/fit artifacts supplied to verify release binding)"


class ReleaseArtifact:
    """A local fit or acceptance file: its parsed document and the SHA-256 of its exact bytes."""

    def __init__(self, data: bytes, name: str):
        self.sha256 = sha256_hex(data)
        self.document = parse_json_bytes(data, name)


def _observed_fields(body: Dict[str, Any]) -> Dict[str, Any]:
    """Copy only schema-validated scalars: booleans and lowercase hex digests or null."""
    observed: Dict[str, Any] = {}
    for key in OBSERVED_BOOLEAN_FIELDS:
        if isinstance(body.get(key), bool):
            observed[key] = body[key]
    for key in OBSERVED_DIGEST_FIELDS:
        value = body.get(key, False)
        if value is None or (isinstance(value, str) and SHA256_HEX.match(value)):
            observed[key] = value
    return observed


def release_artifact_errors(
    validator: Validator, acceptance: Optional[ReleaseArtifact], fit: Optional[ReleaseArtifact]
) -> List[str]:
    """Local checks of the supplied artifacts: shape, and acceptance-to-fit byte binding."""
    errors: List[str] = []
    if fit is not None:
        errors.extend("fit: %s" % e for e in validator.validate(fit.document, "confidence-fit.schema.json#/$defs/confidenceFit"))
    if acceptance is not None:
        errors.extend(
            "acceptance: %s" % e
            for e in validator.validate(acceptance.document, "confidence-fit.schema.json#/$defs/releaseAcceptance")
        )
    if errors or acceptance is None or fit is None:
        return errors
    if acceptance.document["fit_sha256"] != fit.sha256:
        errors.append("acceptance fit_sha256 does not match the SHA-256 of the supplied fit bytes")
    if acceptance.document["weights_sha256"] != fit.document["calibration"]["model"]["weights_sha256"]:
        errors.append("acceptance weights_sha256 does not match the weight identity of the supplied fit")
    return errors


def release_binding_live_errors(
    body: Dict[str, Any], acceptance: Optional[ReleaseArtifact], fit: Optional[ReleaseArtifact]
) -> List[str]:
    """Compare a validated health report with the digests of the supplied artifact bytes."""
    errors: List[str] = []
    if fit is not None and body.get("calibration_fit_sha256") != fit.sha256:
        errors.append("health calibration_fit_sha256 does not match the SHA-256 of the supplied fit bytes")
    if acceptance is not None:
        if body.get("quality_accepted") is not True:
            errors.append("health does not report quality_accepted true for the supplied acceptance")
        else:
            if body.get("acceptance_sha256") != acceptance.sha256:
                errors.append("health acceptance_sha256 does not match the SHA-256 of the supplied acceptance bytes")
            if body.get("calibration_fit_sha256") != acceptance.document.get("fit_sha256"):
                errors.append("health calibration_fit_sha256 does not match acceptance fit_sha256")
    return errors


def _health_pass_detail(acceptance: Optional[ReleaseArtifact], fit: Optional[ReleaseArtifact]) -> str:
    if acceptance is None and fit is None:
        return SHAPE_ONLY_DETAIL
    if acceptance is not None and fit is not None:
        return "health status valid; release binding verified against the supplied acceptance and fit bytes"
    if fit is not None:
        return "health status valid; fit binding verified against the supplied fit bytes (no local acceptance artifact supplied)"
    return "health status valid; acceptance binding verified against the supplied acceptance bytes (no local fit artifact supplied)"


def certify_system1(
    endpoint: Endpoint,
    health_path: str,
    validator: Validator,
    token: Optional[str],
    pack_id: Optional[str],
    pack_state: Any,
    signals_field: str,
    signal_question_field: str,
    run_decide: bool,
    acceptance: Optional[ReleaseArtifact] = None,
    fit: Optional[ReleaseArtifact] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    headers = {"Authorization": "Bearer %s" % token} if token else {}
    secrets = credential_secrets(headers.get("Authorization"))
    results: List[Dict[str, Any]] = []
    observed: Dict[str, Any] = {}

    try:
        health = endpoint.request("GET", health_path, headers=headers)
        ok, body, errors = _live_json(health, secrets)
        if health.status != 200:
            errors.append("HTTP %d" % health.status)
        if ok:
            errors.extend(validator.validate(body, "confidence-fit.schema.json#/$defs/engineQualityStatus"))
        if not errors:
            observed = _observed_fields(body)
            errors.extend(release_artifact_errors(validator, acceptance, fit))
        if not errors:
            errors.extend(release_binding_live_errors(body, acceptance, fit))
        results.append(
            _live("LIVE-S01-health-quality-status", "OIPS-TC-011", not errors, "; ".join(errors) or _health_pass_detail(acceptance, fit))
        )
    except TransportError as error:
        results.append(_live("LIVE-S01-health-quality-status", "OIPS-TC-011", False, str(error)))

    if token and endpoint.socket_path is None:
        try:
            anonymous = endpoint.request("GET", health_path)
            ok = anonymous.status in (401, 403)
            results.append(_live("LIVE-S02-health-requires-token", None, ok, "unauthenticated HTTP %d" % anonymous.status))
        except TransportError as error:
            results.append(_live("LIVE-S02-health-requires-token", None, False, str(error)))
    else:
        results.append(_live("LIVE-S02-health-requires-token", None, None, "no HTTP bearer token configured", required=False))

    if run_decide:
        try:
            result = endpoint.request("POST", "/v1/decide", body=json.dumps(DECIDE_PROBE).encode(), headers=headers)
            ok, body, errors = _live_json(result, secrets)
            if result.status != 200:
                errors.append("HTTP %d" % result.status)
            if ok:
                errors.extend(_decide_body_errors(body, DECIDE_PROBE["questions"], DECIDE_PROBE["controls"], validator))
            results.append(_live("LIVE-S03-decide-controls-dominance", "OIPS-TC-015", not errors, "; ".join(errors) or "decisions obey effective controls"))
        except TransportError as error:
            results.append(_live("LIVE-S03-decide-controls-dominance", "OIPS-TC-015", False, str(error)))
    else:
        results.append(_live("LIVE-S03-decide-controls-dominance", "OIPS-TC-015", None, "decide probe disabled", required=False))

    if pack_id is not None:
        check_id = "LIVE-S04-pack-fail-closed-projection"
        try:
            path = "/v1/pack/%s" % urllib.parse.quote(pack_id, safe="")
            result = endpoint.request("POST", path, body=json.dumps({"state": pack_state}).encode(), headers=headers)
            ok, body, errors = _live_json(result, secrets)
            if result.status != 200:
                errors.append("HTTP %d" % result.status)
            projected = False
            if ok and isinstance(body, dict):
                projection_errors, projected = _pack_projection_errors(body, signals_field, signal_question_field, validator)
                errors.extend(projection_errors)
            elif ok:
                errors.append("pack response is not an object")
            if errors:
                results.append(_live(check_id, "OIPS-TC-007", False, "; ".join(errors)))
            elif projected:
                results.append(_live(check_id, "OIPS-TC-007", True, "projection is fail-closed"))
            else:
                results.append(
                    _live(check_id, "OIPS-TC-007", None, "projection unobserved (no configured projection field present)", required=False)
                )
        except TransportError as error:
            results.append(_live(check_id, "OIPS-TC-007", False, str(error)))
    else:
        results.append(
            _live("LIVE-S04-pack-fail-closed-projection", "OIPS-TC-007", None, "no --pack given; offline vectors cover the projection", required=False)
        )
    return results, observed


def _decide_body_errors(
    body: Any, questions: Dict[str, Any], caller: Dict[str, Dict[str, float]], validator: Validator
) -> List[str]:
    if not isinstance(body, dict):
        return ["decide response is not an object"]
    errors: List[str] = []
    decisions = body.get("decisions")
    controls = body.get("controls")
    if not isinstance(decisions, dict) or sorted(decisions) != sorted(questions):
        return ["decisions must name exactly the requested questions"]
    if not isinstance(controls, dict) or sorted(controls) != sorted(questions):
        return ["controls must name exactly the requested questions"]
    for qid in sorted(questions):
        applied = controls[qid]
        problems = validator.validate(applied, "decision-pack.schema.json#/$defs/confidenceControls")
        if problems:
            errors.extend("%s: %s" % (qid, p) for p in problems)
            continue
        for name in CONTROL_FIELDS:
            if applied[name] < caller[qid][name]:
                errors.append("%s: effective %s is weaker than the caller value" % (qid, name))
        errors.extend(decision_result_errors(qid, decisions[qid], question_labels(questions[qid]), applied))
    if "calibrated" in body and not isinstance(body["calibrated"], bool):
        errors.append("calibrated must be a boolean")
    return errors


def _pack_projection_errors(
    body: Dict[str, Any], signals_field: str, question_field: str, validator: Validator
) -> Tuple[List[str], bool]:
    """Return the projection errors and whether a configured projection field was present."""
    decisions = body.get("decisions")
    if not isinstance(decisions, dict) or not decisions:
        return ["pack response has no decisions"], False
    errors: List[str] = []
    for qid in sorted(decisions):
        decision = decisions[qid]
        if not isinstance(decision, dict) or decision.get("status") not in ("selected", "uncertain"):
            errors.append("%s: status must be selected or uncertain" % qid)
    if signals_field not in body:
        if question_field in body:
            errors.append("%s is present without %s" % (question_field, signals_field))
            return errors, True
        return errors, False
    question_id = body.get(question_field)
    if not isinstance(question_id, str) or question_id not in decisions:
        return errors + ["%s must name a decided question" % question_field], True
    decision = decisions[question_id]
    projection = {
        "status": decision.get("status") if isinstance(decision, dict) else None,
        "signals": body[signals_field],
        "question_id": question_id,
    }
    errors.extend(validator.validate(projection, "signal-projection.schema.json#/$defs/signalProjection"))
    return errors, True


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _timeout(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("timeout must be a number") from None
    if not math.isfinite(seconds) or not 0 < seconds <= MAX_TIMEOUT_SECONDS:
        raise argparse.ArgumentTypeError("timeout must be in (0, %d] seconds" % MAX_TIMEOUT_SECONDS)
    return seconds


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oips_conformance.py",
        description="OIPS %s self-certification conformance runner (standard library only)." % OIPS_VERSION,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    offline = sub.add_parser(
        "verify-offline",
        help="check schemas, run all OIPS-TC vectors, and check reference invariants",
    )
    offline.add_argument("--report", help="write the JSON report to this path instead of stdout")
    offline.add_argument("--profile", choices=PROFILES, help="run only the vectors one profile requires")
    offline.add_argument("--vectors", help="alternate vector file (default: conformance/vectors/oips-v1-vectors.json)")

    placement = sub.add_parser(
        "certify-placement",
        help="certify a live Placement Engine (placement-engine profile)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples (non-normative):\n"
            "  BOWLINE_ROUTING_AUTH='Bearer <secret>' python3 conformance/oips_conformance.py \\\n"
            "      certify-placement --url http://127.0.0.1:8091/v1/placement/decision \\\n"
            "      --authorization-env BOWLINE_ROUTING_AUTH \\\n"
            "      --golden ../bowline/schemas/golden/placement-decision-v1.golden.json\n"
            "  The Bowline reference engine reads the complete Authorization header value from\n"
            "  the named variable. A golden file requires the engine fixtures it names and a\n"
            "  fresh routing state store."
        ),
    )
    placement.add_argument("--url", required=True, help="full URL of POST /v1/placement/decision")
    placement.add_argument("--golden", help="golden vector file with ordered request/response pairs")
    placement.add_argument(
        "--authorization-env",
        help="environment variable that holds the complete Authorization header value",
    )
    placement.add_argument("--allow-non-loopback", action="store_true", help="permit a non-loopback https target")
    placement.add_argument("--timeout", type=_timeout, default=DEFAULT_TIMEOUT_SECONDS, help="per-request timeout in seconds")
    placement.add_argument("--report", help="write the JSON report to this path instead of stdout")

    system1 = sub.add_parser(
        "certify-system1",
        help="certify a live System 1 Decision Engine (system1-engine profile)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples (non-normative):\n"
            "  TACK_SERVER_TOKEN=<64-hex> python3 conformance/oips_conformance.py certify-system1 \\\n"
            "      --health-url http://127.0.0.1:9000/health --token-env TACK_SERVER_TOKEN\n"
            "  python3 conformance/oips_conformance.py certify-system1 \\\n"
            "      --health-url http://127.0.0.1/health --socket \"$XDG_RUNTIME_DIR/tack/tackd.sock\" \\\n"
            "      --pack triage-ci-v1 --pack-state state.json \\\n"
            "      --signals-field bowline_signals --signal-question-field bowline_signal_question_id\n"
            "  The Tack reference engine names its projection fields bowline_signals and\n"
            "  bowline_signal_question_id."
        ),
    )
    system1.add_argument("--health-url", required=True, help="URL of GET /health (its path is used over --socket)")
    system1.add_argument("--socket", help="Unix domain socket path; requests use it instead of TCP")
    system1.add_argument("--token-env", help="environment variable that holds the HTTP bearer token")
    system1.add_argument("--pack", help="installed pack id to run for the fail-closed projection check")
    system1.add_argument("--pack-state", help="JSON file with the state for --pack")
    system1.add_argument("--signals-field", default="signals", help="pack response field with projected signals")
    system1.add_argument(
        "--signal-question-field", default="signal_question_id", help="pack response field with the projected question id"
    )
    system1.add_argument("--skip-decide", action="store_true", help="skip the POST /v1/decide probe")
    system1.add_argument(
        "--acceptance",
        help="local ReleaseAcceptanceV1 file; health acceptance_sha256 must equal the SHA-256 of its bytes",
    )
    system1.add_argument(
        "--fit",
        help="local ConfidenceFitV1 file; health calibration_fit_sha256 must equal the SHA-256 of its bytes",
    )
    system1.add_argument("--allow-non-loopback", action="store_true", help="permit a non-loopback https target")
    system1.add_argument("--timeout", type=_timeout, default=DEFAULT_TIMEOUT_SECONDS, help="per-request timeout in seconds")
    system1.add_argument("--report", help="write the JSON report to this path instead of stdout")
    return parser


def _read_env_secret(args: argparse.Namespace, name: Optional[str]) -> Optional[str]:
    """Read a secret from the environment. Every form of it is redacted from all output."""
    if name is None:
        return None
    value = os.environ.get(name)
    if not value:
        raise UsageError("environment variable %s is unset or empty" % name)
    args.secrets.extend(credential_secrets(value))
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise UsageError("environment variable %s contains control characters" % name)
    return value


def _finish(report: Dict[str, Any], args: argparse.Namespace) -> int:
    report = redact_value(report, args.secrets)
    print_summary(report)
    emit_report(report, args.report)
    return 0 if report["conformant"] else 1


def command_verify_offline(args: argparse.Namespace) -> int:
    validator = Validator.from_directory()
    vectors_path = Path(args.vectors) if args.vectors else VECTORS_PATH
    vectors, vectors_digest = load_vectors_with_digest(vectors_path)
    vector_results, invariant_results = run_offline(validator, vectors, args.profile)
    report = build_report(
        "offline",
        args.profile or "all",
        input_digests(validator, vectors_digest),
        schema_check_results(validator),
        vector_results,
        invariant_results,
    )
    return _finish(report, args)


def command_certify_placement(args: argparse.Namespace) -> int:
    parts = parse_target_url(args.url, args.allow_non_loopback)
    authorization = _read_env_secret(args, args.authorization_env)
    golden, golden_digest = load_json_file_with_digest(Path(args.golden)) if args.golden else (None, None)
    if golden is not None and not (isinstance(golden, dict) and isinstance(golden.get("vectors"), list)):
        raise UsageError("golden file has no vectors list")
    validator = Validator.from_directory()
    vectors, vectors_digest = load_vectors_with_digest()
    endpoint = Endpoint(parts=parts, timeout=args.timeout)
    live = certify_placement(endpoint, parts.path or "/", validator, authorization, golden)
    vector_results, invariant_results = run_offline(validator, vectors, "placement-engine")
    target: Dict[str, Any] = {"url": urllib.parse.urlunsplit(parts), "golden": golden is not None}
    if golden_digest is not None:
        target["golden_sha256"] = golden_digest
    report = build_report(
        "live",
        "placement-engine",
        input_digests(validator, vectors_digest),
        schema_check_results(validator),
        vector_results,
        invariant_results,
        live,
        target,
    )
    return _finish(report, args)


def _release_artifact(path: Optional[str]) -> Optional[ReleaseArtifact]:
    if path is None:
        return None
    try:
        return ReleaseArtifact(read_bounded_bytes(Path(path)), Path(path).name)
    except (ValueError, UnicodeDecodeError) as error:
        raise UsageError("%s is not strict JSON (%s)" % (Path(path).name, error)) from None


def command_certify_system1(args: argparse.Namespace) -> int:
    parts = parse_target_url(args.health_url, args.allow_non_loopback)
    socket_path = None
    if args.socket:
        try:
            mode = os.stat(args.socket).st_mode
        except OSError:
            raise UsageError("socket path does not exist") from None
        if not stat.S_ISSOCK(mode):
            raise UsageError("socket path is not a Unix domain socket")
        socket_path = args.socket
    token = _read_env_secret(args, args.token_env)
    if args.pack is not None and not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", args.pack):
        raise UsageError("pack id is malformed")
    pack_state: Any = None
    if args.pack is not None:
        if not args.pack_state:
            raise UsageError("--pack requires --pack-state")
        pack_state = load_json_file(Path(args.pack_state))
    acceptance = _release_artifact(args.acceptance)
    fit = _release_artifact(args.fit)
    validator = Validator.from_directory()
    vectors, vectors_digest = load_vectors_with_digest()
    endpoint = Endpoint(parts=parts, socket_path=socket_path, timeout=args.timeout)
    live, observed = certify_system1(
        endpoint,
        parts.path or "/health",
        validator,
        token,
        args.pack,
        pack_state,
        args.signals_field,
        args.signal_question_field,
        not args.skip_decide,
        acceptance,
        fit,
    )
    vector_results, invariant_results = run_offline(validator, vectors, "system1-engine")
    s01_passed = any(item.get("id") == "LIVE-S01-health-quality-status" and item.get("status") == "PASS" for item in live)
    if acceptance is None and fit is None:
        binding_state = "shape-only"
    elif not s01_passed:
        binding_state = "failed"
    elif acceptance is not None and fit is not None:
        binding_state = "verified"
    else:
        binding_state = "partial"
    target: Dict[str, Any] = {
        "health_url": urllib.parse.urlunsplit(parts),
        "transport": "unix" if socket_path else parts.scheme,
        "pack": args.pack,
        "release_binding": binding_state,
    }
    if acceptance is not None:
        target["acceptance_sha256"] = acceptance.sha256
    if fit is not None:
        target["fit_sha256"] = fit.sha256
    report = build_report(
        "live",
        "system1-engine",
        input_digests(validator, vectors_digest),
        schema_check_results(validator),
        vector_results,
        invariant_results,
        live,
        target,
        observed,
    )
    return _finish(report, args)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.secrets = []
    handlers: Dict[str, Callable[[argparse.Namespace], int]] = {
        "verify-offline": command_verify_offline,
        "certify-placement": command_certify_placement,
        "certify-system1": command_certify_system1,
    }
    try:
        return handlers[args.command](args)
    except (UsageError, SchemaError) as error:
        sys.stderr.write(_redact_all("error: %s\n" % error, args.secrets))
        return 2
    except (OSError, ValueError) as error:
        sys.stderr.write(_redact_all("error: %s: %s\n" % (type(error).__name__, error), args.secrets))
        return 2


if __name__ == "__main__":
    sys.exit(main())
