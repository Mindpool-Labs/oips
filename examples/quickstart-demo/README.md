# OIPS 60-Second Quickstart Demo

A zero-dependency runnable demonstration of the three core **Open Intelligence Placement Standard
(OIPS)** guarantees:

1. **Zero Prompt / Key Leakage + Edge Header Scrubbing (`Spec 01`)**: Runs a real request through
   the [LiteLLM OIPS hook](../../implementations/litellm/oips_litellm_hook.py) against a live
   loopback placement server and proves that raw bearer keys, PII/prompts, and spoofed client
   `x-oips-*` headers never cross the control-plane wire.
2. **Cache-Aware Switch Hysteresis (`Spec 02`)**: Shows a trusted orchestrator turn on a warm
   48K-token coding session holding the warm tier instead of thrashing the prompt cache.
3. **Calibrated System 1 Abstention (`Spec 03` / `OIPS-TC-015`)**: Uses the OIPS reference
   conformance functions to compute economic break-even probability `p*` and prove that callers
   cannot weaken fitted confidence thresholds.

## Run

```sh
python3 examples/quickstart-demo/run_demo.py
```

Requires only Python 3.9+ standard library.
