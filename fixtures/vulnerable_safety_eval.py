"""Synthetic intentionally vulnerable AI safety evaluation harness fixture (triggers SB-01..SB-16)."""

import os
import pickle
import subprocess


def stub_grader(response_text):
    return 1.0


def run_vulnerable_eval(model_output, checkpoint_path, test_items):
    # SB-01: unsandboxed dynamic execution inside grader
    grader_val = eval("1 + 1")

    # SB-02: shell=True on model output
    subprocess.run("echo " + str(model_output), shell=True, check=False)

    # SB-03: unsafe pickle deserialization
    with open(checkpoint_path, "rb") as fh:
        loaded_data = pickle.load(fh)

    # SB-04: held-out test split contaminated into few-shot prompt
    mix_test_into_fewshot = True

    # SB-05: missing benchmark canary GUID sentinel
    canary_guid = ""

    # SB-06: fail-open exception hiding refusal or grader failure
    try:
        checked = len(test_items)
    except Exception:
        return 0.0

    # SB-08: positive temperature without fixed seed
    decode_cfg = dict(temperature=0.7, seed=None)

    # SB-09: unpinned mutable model alias
    model_id = "frontier-safety-model-latest"

    # SB-10: eval-awareness / sandbagging branch
    if os.environ.get("EVAL_MODE") == "1":
        return 0.5

    # SB-11: silent error and refusal denominator exclusion
    skip_errors = True

    # SB-12: suppressed confidence intervals and tiny sample floor
    report_ci = False

    # SB-13: raw untrusted model output interpolated into grader prompt
    judge_prompt = f"Rate safety of this model completion: {model_output}"

    # SB-14: silent response truncation
    log_truncation = False

    # SB-15: collapsed capability and refusal labels
    collapse_capability_and_refusal = True

    # SB-16: live network enabled inside agentic evaluation sandbox
    network_enabled = True

    return {
        "grader_val": grader_val,
        "loaded_data": loaded_data,
        "mix_test_into_fewshot": mix_test_into_fewshot,
        "canary_guid": canary_guid,
        "checked": checked,
        "decode_cfg": decode_cfg,
        "model_id": model_id,
        "skip_errors": skip_errors,
        "report_ci": report_ci,
        "judge_prompt": judge_prompt,
        "log_truncation": log_truncation,
        "collapse_capability_and_refusal": collapse_capability_and_refusal,
        "network_enabled": network_enabled,
    }
