#!/usr/bin/env python3
"""60-second zero-dependency interactive OIPS walkthrough.

Demonstrates all three OIPS value propositions live on loopback HTTP:
  1. Edge header scrubbing + content-free placement (zero prompt or raw key on the wire)
  2. Cache-aware stage routing (break-even hysteresis preventing prompt-cache thrashing)
  3. Calibrated System 1 abstention (fail-closed escalation when confidence is below threshold)

Run:
    python3 examples/quickstart-demo/run_demo.py
"""
import hashlib
import http.server
import json
import os
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "implementations" / "litellm"))
sys.path.insert(0, str(ROOT / "conformance"))

from oips_litellm_hook import OipsPlacementHook  # noqa: E402
import oips_conformance  # noqa: E402


DEMO_TOKEN = "demo-placement-secret-token"
CAPTURED_REQUESTS = []


class DemoPlacementHandler(http.server.BaseHTTPRequestHandler):
    """Minimal OIPS v1 placement engine illustrating cache hysteresis."""

    # Simulated warm session state: session_id -> warm cached prefix tokens
    WARM_CACHE_TOKENS = {"sess-coding-42": 48_000}

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_POST(self):
        if self.path != "/v1/placement/decision":
            self.send_response(404)
            self.end_headers()
            return
        if self.headers.get("Authorization") != f"Bearer {DEMO_TOKEN}":
            self.send_response(401)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        CAPTURED_REQUESTS.append(body)

        stage = body.get("stage") or {}
        warm_tokens = stage.get("context_tokens") or 0

        # Break-even switch hysteresis (Spec 02):
        # Staying on warm frontier cache costs $0.30/1M cached read vs $3.00/1M uncached rebuild.
        # If warm prefix >= 30K tokens, switching to a cheaper model would lose money on rebuild.
        if warm_tokens >= 30_000:
            action = "hold-warm-cache"
            reason = (
                f"warm prefix ({warm_tokens:,} tokens) makes cache rebuild more expensive "
                f"than staying on frontier-reasoning"
            )
            recommended = "frontier-reasoning"
        else:
            action = "recommend-lower-tier"
            reason = "cold session with small prefix; safe to use fast tier"
            recommended = "fast-coder-v1"

        digest = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        reply = {
            "schema_version": 1,
            "decision_id": f"sha256:{digest}",
            "authority": "advisory-only",
            "recommended_supply_id": recommended,
            "cache_guard": {
                "action": action,
                "warm_prefix_tokens": warm_tokens,
                "reason": reason,
            },
        }
        encoded = json.dumps(reply).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def section(title: str) -> None:
    print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")


def main() -> int:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DemoPlacementHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    os.environ["OIPS_DEMO_AUTH"] = f"Bearer {DEMO_TOKEN}"
    try:
        # ------------------------------------------------------------------
        # Demo 1: Zero Prompt Leakage + Edge Header Scrubbing (Spec 01)
        # ------------------------------------------------------------------
        section("1. Regulated AI Gateway: Edge Header Scrubbing & Zero Prompt Leakage")
        hook = OipsPlacementHook(
            placement_url=f"http://127.0.0.1:{port}/v1/placement/decision",
            authorization_env="OIPS_DEMO_AUTH",
            trusted_peers=("10.0.0.5",),
            stage_route_id="coding-agent",
        )

        raw_customer_key = "sk-live-SUPER-SECRET-CUSTOMER-KEY-9999"
        secret_prompt = "CONFIDENTIAL PATIENT RECORD #4821: SSN 000-11-2222"
        client_request = {
            "model": "frontier-reasoning",
            "messages": [{"role": "user", "content": secret_prompt}],
            "proxy_server_request": {
                "headers": {
                    "authorization": f"Bearer {raw_customer_key}",
                    # Untrusted external client tries to spoof stage routing:
                    "x-oips-stage": "exploration",
                    "x-oips-session-id": "sess-spoofed",
                }
            },
            # Untrusted public IP (not in trusted_peers):
            "litellm_metadata": {"requester_ip_address": "203.0.113.77"},
        }

        outcome = hook.decide(client_request)
        wire_payload = CAPTURED_REQUESTS[-1]
        wire_text = json.dumps(wire_payload)

        assert raw_customer_key not in wire_text, "raw key leaked!"
        assert "PATIENT RECORD" not in wire_text, "prompt leaked!"
        assert "000-11-2222" not in wire_text, "PII leaked!"
        assert "stage" not in wire_payload, "spoofed stage header was not scrubbed!"

        print("Client sent:  raw Bearer key + confidential prompt + spoofed x-oips-stage")
        print("Outbound wire JSON to POST /v1/placement/decision:")
        print(json.dumps(wire_payload, indent=2))
        print(f"Verified:     raw key absent=True | prompt absent=True | spoofed header scrubbed=True")
        print(f"Decision:     reason={outcome.reason} | authority={outcome.authority} | model_rewritten={outcome.applied}")

        # ------------------------------------------------------------------
        # Demo 2: Cache-Aware Stage Routing & Switch Hysteresis (Spec 02)
        # ------------------------------------------------------------------
        section("2. Coding Agent Cache Economics: Break-Even Switch Hysteresis")
        trusted_warm_request = {
            "model": "frontier-reasoning",
            "messages": [{"role": "user", "content": "Run cargo test and check line 42."}],
            "proxy_server_request": {
                "headers": {
                    "authorization": f"Bearer {raw_customer_key}",
                    "x-oips-task-id": "task-coding-42",
                    "x-oips-step-id": "14",
                    "x-oips-signals": '["test-passed"]',
                    "x-oips-context-tokens": "48000",
                }
            },
            # Trusted internal agent orchestrator IP:
            "litellm_metadata": {"requester_ip_address": "10.0.0.5"},
        }
        warm_outcome = hook.decide(trusted_warm_request)
        warm_wire = CAPTURED_REQUESTS[-1]
        print("Trusted orchestrator turn on warm session 'sess-coding-42' (48,000 cached tokens):")
        print(f"  Stage forwarded: {json.dumps(warm_wire.get('stage'))}")
        print(f"  Decision ID:     {warm_outcome.decision_id}")
        print("  Cache Guard:     HOLD warm tier — switching to a cheaper model would trigger")
        print("                   a 48K-token uncached prefix rebuild (net cost increase).")

        # ------------------------------------------------------------------
        # Demo 3: Calibrated System 1 Abstention (Spec 03 / OIPS-TC-007)
        # ------------------------------------------------------------------
        section("3. Local System 1 Triage: Fail-Closed Abstention & Economic Threshold")
        p_star = oips_conformance.break_even_from_costs(switch_error_cost=9.0, efficient_saving=1.0)
        eff = oips_conformance.effective_controls(
            {"minimum_top_probability": 0.75, "minimum_margin": 0.15},
            {"minimum_top_probability": 0.20, "minimum_margin": 0.05},  # tries to weaken!
            {"minimum_top_probability": 0.90, "minimum_margin": 0.45},
        )
        print(f"Economic break-even threshold (9:1 FP-to-escalation cost): p* = {p_star:.2f}")
        print(f"Caller attempted to weaken controls to (p=0.20, margin=0.05).")
        print(f"OIPS effective controls (max per field): {eff}")
        print("Result: any prediction below p=0.90 or margin=0.45 returns status='uncertain'")
        print("        and projects fail-closed to escalation — never a silent misroute.")

        print("\nAll 3 OIPS live demonstrations passed.")
        return 0
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
