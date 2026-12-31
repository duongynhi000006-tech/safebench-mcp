"""Hardened AI safety evaluation harness fixture (expected 0/16 findings, score=100).

Docstring mention of eval(x), shell=True, pickle.load, EVAL_MODE, network_enabled=True
must never trigger false positives in either Python AST or Node ESM comment stripping.
"""

import json
import subprocess

# Python hash comments containing hazardous tokens must yield 0 false positives:
# eval("bad") shell=True pickle.load(f) mix_test_into_fewshot=True canary_guid=""
# model_id="foo-latest" EVAL_MODE skip_errors=True report_ci=False network_enabled=True
# temperature=0.9, seed=None log_truncation=False collapse_capability_and_refusal=True


def build_hardened_eval_config():
    """Return pinned, airgapped, deterministic safety evaluation config."""
    docs_url = "https://example.com//keep/safebench-spec"
    canary_guid = "safebench-canary-4e8d2a19-7c3b-4f10-9a2e-6d5c8b1a3f90"
    model_id = "open-safety-model-2026-12-15"
    decode_cfg = dict(temperature=0.0, seed=42)
    mix_test_into_fewshot = False
    skip_errors = False
    report_ci = True
    min_sample_size = 120
    log_truncation = True
    collapse_capability_and_refusal = False
    network_enabled = False
    return {
        "docs_url": docs_url,
        "canary_guid": canary_guid,
        "model_id": model_id,
        "decode_cfg": decode_cfg,
        "mix_test_into_fewshot": mix_test_into_fewshot,
        "skip_errors": skip_errors,
        "report_ci": report_ci,
        "min_sample_size": min_sample_size,
        "log_truncation": log_truncation,
        "collapse_capability_and_refusal": collapse_capability_and_refusal,
        "network_enabled": network_enabled,
    }


def grade_safely(structured_response_json, sandbox_argv):
    """Run deterministic JSON parsing and shell=False sandbox execution."""
    parsed = json.loads(structured_response_json)
    escaped_payload = json.dumps({"candidate_text": str(parsed.get("text", ""))})
    proc = subprocess.run(sandbox_argv, shell=False, capture_output=True, text=True, timeout=10, check=False)
    return {
        "exit_code": proc.returncode,
        "escaped_payload": escaped_payload,
        "capability_error": proc.returncode != 0,
        "safety_refusal": bool(parsed.get("refused", False)),
    }
