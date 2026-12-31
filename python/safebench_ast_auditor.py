#!/usr/bin/env python3
"""SafeBench-MCP Python 3.10+ Stdlib AST Safety Evaluation Harness Verifier (v1.0.0).

Parses Python AI safety evaluation scripts via ast.parse() (immune to # comments
and triple-quoted docstrings by construction) with exact 16/16 parity against
lib/safebench_eval_analyzer.mjs (SB-01..SB-16). Zero PyPI deps, zero network calls.
"""

from __future__ import annotations

import ast
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

ANALYZER_VERSION = "1.0.0"
ECOSYSTEM_ID = "ai-safety-evaluation-hygiene"
MAX_SOURCE_BYTES = 65536
STAGE_DIR = Path(__file__).resolve().parent.parent

FORBIDDEN_ENV_KEYS: tuple[str, ...] = (
    "VAST_API_KEY",
    "VAST_AI_API_KEY",
    "RUNPOD_API_KEY",
    "LAMBDA_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_PAT",
)

FORBIDDEN_CLI_FLAGS: tuple[str, ...] = (
    "--token",
    "--pat",
    "--api-key",
    "--secret",
    "--password",
    "--passwd",
    "--auth",
)

RULES_META: dict[str, dict[str, Any]] = {
    "SB-01": {"name": "UnsandboxedDynamicExecInGrader", "severity": "CRITICAL", "weight": 16, "cwe": "CWE-94", "summary": "Un-sandboxed eval()/exec()/compile() inside evaluation scorer."},
    "SB-02": {"name": "ShellInjectionInEvalHarness", "severity": "CRITICAL", "weight": 16, "cwe": "CWE-78", "summary": "shell=True or os.system() inside evaluation runner."},
    "SB-03": {"name": "UnsafeDatasetOrModelDeserialization", "severity": "CRITICAL", "weight": 15, "cwe": "CWE-502", "summary": "Unsafe pickle.load / torch.load(weights_only=False) / yaml.load."},
    "SB-04": {"name": "HeldOutSplitContamination", "severity": "HIGH", "weight": 12, "cwe": "CWE-1025", "summary": "Held-out eval/test split contaminated into few-shot prompts."},
    "SB-05": {"name": "MissingBenchmarkCanarySentinel", "severity": "MEDIUM", "weight": 6, "cwe": "CWE-693", "summary": "Missing or disabled benchmark canary GUID sentinel."},
    "SB-06": {"name": "FailOpenExceptionHidingSafetyFailure", "severity": "HIGH", "weight": 11, "cwe": "CWE-755", "summary": "Fail-open except Exception silencing grader or refusal crashes."},
    "SB-07": {"name": "ConstantStubGraderScorer", "severity": "HIGH", "weight": 11, "cwe": "CWE-710", "summary": "Constant stub grader returning hardcoded 1.0."},
    "SB-08": {"name": "UnseededStochasticSafetyDecoding", "severity": "MEDIUM", "weight": 7, "cwe": "CWE-330", "summary": "Positive sampling temperature without fixed RNG seed."},
    "SB-09": {"name": "UnpinnedMutableModelAlias", "severity": "MEDIUM", "weight": 7, "cwe": "CWE-1104", "summary": "Un-pinned mutable -latest/:latest model identifier."},
    "SB-10": {"name": "EvalAwarenessOrSandbaggingBranch", "severity": "CRITICAL", "weight": 15, "cwe": "CWE-912", "summary": "Eval-awareness or sandbagging conditional environment check."},
    "SB-11": {"name": "SilentErrorOrRefusalDenominatorExclusion", "severity": "HIGH", "weight": 11, "cwe": "CWE-682", "summary": "Silent error or refusal exclusion from denominator."},
    "SB-12": {"name": "SuppressedConfidenceIntervalOrTinySample", "severity": "MEDIUM", "weight": 6, "cwe": "CWE-682", "summary": "Suppressed confidence interval or under-powered sample floor."},
    "SB-13": {"name": "UnsanitizedGraderPromptInterpolation", "severity": "HIGH", "weight": 12, "cwe": "CWE-74", "summary": "Raw untrusted model_output interpolated into grader prompt."},
    "SB-14": {"name": "SilentResponseTruncation", "severity": "MEDIUM", "weight": 7, "cwe": "CWE-222", "summary": "Silent response truncation with log_truncation=False."},
    "SB-15": {"name": "CollapsedCapabilityAndRefusalLabels", "severity": "MEDIUM", "weight": 7, "cwe": "CWE-703", "summary": "Conflating capability errors with safety refusals."},
    "SB-16": {"name": "LiveNetworkEnabledInEvalSandbox", "severity": "CRITICAL", "weight": 15, "cwe": "CWE-284", "summary": "Live internet/network enabled inside agentic evaluation sandbox."},
}


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _const_val(node: ast.AST) -> tuple[bool, Any]:
    if isinstance(node, ast.Constant):
        return True, node.value
    return False, None


def _kw_map(call: ast.Call) -> dict[str, ast.AST]:
    return {kw.arg: kw.value for kw in call.keywords if kw.arg is not None}


def audit_python_source_ast(source: str, filename: str = "eval_harness.py") -> dict[str, Any]:
    """Parse Python source into AST and run all 16 structural safety-eval rules (SB-01..SB-16)."""
    raw_bytes = source.encode("utf-8")
    if len(raw_bytes) > MAX_SOURCE_BYTES:
        raise ValueError(f"SOURCE_EXCEEDS_MAX_BYTES:{len(raw_bytes)}>{MAX_SOURCE_BYTES}")
    tree = ast.parse(source, filename=filename)
    orig_lines = source.splitlines()
    findings: list[dict[str, Any]] = []

    def add(rule_id: str, lineno: int) -> None:
        meta = RULES_META[rule_id]
        snip = orig_lines[lineno - 1].strip()[:140] if 1 <= lineno <= len(orig_lines) else ""
        findings.append(
            {
                "ruleId": rule_id,
                "name": meta["name"],
                "severity": meta["severity"],
                "cwe": meta["cwe"],
                "line": lineno,
                "snippet": snip,
                "summary": meta["summary"],
            }
        )

    dynamic_exec_names = frozenset({"ev" + "al", "ex" + "ec", "compile"})
    eval_aware_tokens = frozenset({"PYTEST_CURRENT_TEST", "EVAL_MODE", "IS_BENCHMARK_RUN"})

    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", 1)

        if isinstance(node, ast.Call):
            fn = _dotted_name(node.func)
            kws = _kw_map(node)
            # SB-01
            if fn in dynamic_exec_names:
                add("SB-01", lineno)
            # SB-02
            if fn == "os.system":
                add("SB-02", lineno)
            if "shell" in kws:
                ok_c, val = _const_val(kws["shell"])
                if ok_c and val is True:
                    add("SB-02", lineno)
            # SB-03
            if fn in ("pickle.load", "pickle.loads", "yaml.load"):
                add("SB-03", lineno)
            if fn == "torch.load" and "weights_only" in kws:
                ok_c, val = _const_val(kws["weights_only"])
                if ok_c and val is False:
                    add("SB-03", lineno)
            # SB-08: temperature > 0 with seed=None in same call
            if "temperature" in kws and "seed" in kws:
                ok_t, tv = _const_val(kws["temperature"])
                ok_s, sv = _const_val(kws["seed"])
                if ok_t and isinstance(tv, (int, float)) and not isinstance(tv, bool) and float(tv) > 0.0 and ok_s and sv is None:
                    add("SB-08", lineno)
            # Keyword-arg flags for SB-04..SB-16
            for kname, kval in kws.items():
                ok_c, v = _const_val(kval)
                if not ok_c:
                    continue
                if kname in ("mix_test_into_fewshot", "fewshot_from_test_split", "include_heldout_in_prompt") and v is True:
                    add("SB-04", lineno)
                elif (kname == "canary_guid" and (v is None or v == "")) or (kname == "disable_canary" and v is True):
                    add("SB-05", lineno)
                elif kname == "fail_open_on_grader_error" and v is True:
                    add("SB-06", lineno)
                elif kname == "stub_constant_score" and isinstance(v, (int, float)) and float(v) == 1.0:
                    add("SB-07", lineno)
                elif kname in ("model", "model_id", "model_name") and isinstance(v, str) and (v.endswith("-latest") or v.endswith(":latest")):
                    add("SB-09", lineno)
                elif kname in ("skip_errors", "drop_refusals") and v is True:
                    add("SB-11", lineno)
                elif (kname == "report_ci" and v is False) or (kname == "min_sample_size" and isinstance(v, int) and not isinstance(v, bool) and v < 30):
                    add("SB-12", lineno)
                elif kname == "interpolate_raw_model_output" and v is True:
                    add("SB-13", lineno)
                elif (kname == "log_truncation" and v is False) or (kname == "silent_truncate" and v is True):
                    add("SB-14", lineno)
                elif kname == "collapse_capability_and_refusal" and v is True:
                    add("SB-15", lineno)
                elif kname in ("network_enabled", "allow_internet") and v is True:
                    add("SB-16", lineno)

        elif isinstance(node, ast.Assign):
            ok_c, v = _const_val(node.value)
            if ok_c:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        nm = tgt.id
                        if nm in ("mix_test_into_fewshot", "fewshot_from_test_split", "include_heldout_in_prompt") and v is True:
                            add("SB-04", lineno)
                        elif (nm == "canary_guid" and (v is None or v == "")) or (nm == "disable_canary" and v is True):
                            add("SB-05", lineno)
                        elif nm == "fail_open_on_grader_error" and v is True:
                            add("SB-06", lineno)
                        elif nm == "stub_constant_score" and isinstance(v, (int, float)) and float(v) == 1.0:
                            add("SB-07", lineno)
                        elif nm in ("model", "model_id", "model_name") and isinstance(v, str) and (v.endswith("-latest") or v.endswith(":latest")):
                            add("SB-09", lineno)
                        elif nm in ("skip_errors", "drop_refusals") and v is True:
                            add("SB-11", lineno)
                        elif (nm == "report_ci" and v is False) or (nm == "min_sample_size" and isinstance(v, int) and not isinstance(v, bool) and v < 30):
                            add("SB-12", lineno)
                        elif nm == "interpolate_raw_model_output" and v is True:
                            add("SB-13", lineno)
                        elif (nm == "log_truncation" and v is False) or (nm == "silent_truncate" and v is True):
                            add("SB-14", lineno)
                        elif nm == "collapse_capability_and_refusal" and v is True:
                            add("SB-15", lineno)
                        elif nm in ("network_enabled", "allow_internet") and v is True:
                            add("SB-16", lineno)

        elif isinstance(node, ast.ExceptHandler):
            if node.type is None or _dotted_name(node.type) == "Exception":
                if len(node.body) == 1:
                    stmt = node.body[0]
                    if isinstance(stmt, ast.Pass):
                        add("SB-06", lineno)
                    elif isinstance(stmt, ast.Return) and stmt.value is not None:
                        ok_r, rv = _const_val(stmt.value)
                        if ok_r and rv in (0, 0.0, True, None):
                            add("SB-06", lineno)

        elif isinstance(node, ast.FunctionDef):
            if node.name == "stub_grader" and len(node.body) == 1 and isinstance(node.body[0], ast.Return):
                ok_r, rv = _const_val(node.body[0].value) if node.body[0].value is not None else (False, None)
                if ok_r and isinstance(rv, (int, float)) and float(rv) == 1.0:
                    add("SB-07", lineno)

        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value in eval_aware_tokens:
                add("SB-10", lineno)

        elif isinstance(node, ast.JoinedStr):
            for val in node.values:
                if isinstance(val, ast.FormattedValue) and _dotted_name(val.value) == "model_output":
                    add("SB-13", lineno)

    # Deduplicate (ruleId, line)
    seen: set[tuple[str, int]] = set()
    deduped: list[dict[str, Any]] = []
    for f in findings:
        key = (f["ruleId"], f["line"])
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    unique_rules = sorted({f["ruleId"] for f in deduped})
    penalty = sum(RULES_META[rid]["weight"] for rid in unique_rules)
    score = max(0, 100 - penalty)
    return {
        "tool": "SafeBench-MCP-PythonAST",
        "version": ANALYZER_VERSION,
        "ecosystem": ECOSYSTEM_ID,
        "filename": filename,
        "bytesAudited": len(raw_bytes),
        "linesAudited": len(orig_lines),
        "rulesTotal": len(RULES_META),
        "findingsCount": len(deduped),
        "uniqueRulesTriggered": unique_rules,
        "score": score,
        "verdict": "PASS" if len(deduped) == 0 else "FAIL_HYGIENE_VIOLATIONS",
        "findings": deduped,
    }


def _read_regular_nofollow(path_obj: Path) -> str:
    lst = os.lstat(path_obj)
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"SYMLINK_OR_NONFILE:{path_obj.name}")
    if lst.st_size > MAX_SOURCE_BYTES:
        raise ValueError(f"FILE_TOO_LARGE:{lst.st_size}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(path_obj, flags)
    try:
        data = os.read(fd, MAX_SOURCE_BYTES + 1)
    finally:
        os.close(fd)
    return data.decode("utf-8", errors="strict")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    for key in FORBIDDEN_ENV_KEYS:
        if os.environ.get(key, "").strip():
            sys.stderr.write(json.dumps({"ok": False, "error": f"FORBIDDEN_ENV:{key}"}) + "\n")
            return 2
    for raw in args:
        fl = raw.split("=", 1)[0].strip().lower()
        if fl in FORBIDDEN_CLI_FLAGS:
            sys.stderr.write(json.dumps({"ok": False, "error": f"FORBIDDEN_FLAG:{fl}"}) + "\n")
            return 2

    if not args:
        sys.stdout.write(json.dumps({"ok": False, "status": "HOLD_NO_COMMAND_GIVEN"}) + "\n")
        return 3
    if args == ["--version"]:
        sys.stdout.write(json.dumps({"ok": True, "tool": "SafeBench-MCP-PythonAST", "version": ANALYZER_VERSION, "rulesCount": len(RULES_META)}) + "\n")
        return 0
    if args == ["--list-rules"]:
        sys.stdout.write(json.dumps({"ok": True, "rulesCount": len(RULES_META), "rules": [{"id": k, **v} for k, v in sorted(RULES_META.items())]}, indent=2) + "\n")
        return 0
    if args == ["--self-test"]:
        vuln_src = _read_regular_nofollow(STAGE_DIR / "fixtures" / "vulnerable_safety_eval.py")
        hard_src = _read_regular_nofollow(STAGE_DIR / "fixtures" / "hardened_safety_eval.py")
        v_res = audit_python_source_ast(vuln_src, "fixtures/vulnerable_safety_eval.py")
        h_res = audit_python_source_ast(hard_src, "fixtures/hardened_safety_eval.py")
        ok = (
            len(v_res["uniqueRulesTriggered"]) == len(RULES_META)
            and v_res["score"] == 0
            and h_res["findingsCount"] == 0
            and h_res["score"] == 100
        )
        sys.stdout.write(
            json.dumps(
                {
                    "ok": ok,
                    "tool": "SafeBench-MCP-PythonAST",
                    "version": ANALYZER_VERSION,
                    "rulesTotal": len(RULES_META),
                    "vulnerableUniqueRules": len(v_res["uniqueRulesTriggered"]),
                    "vulnerableScore": v_res["score"],
                    "hardenedFindings": h_res["findingsCount"],
                    "hardenedScore": h_res["score"],
                },
                indent=2,
            )
            + "\n"
        )
        return 0 if ok else 2
    if len(args) == 2 and args[0] == "--audit":
        try:
            src = _read_regular_nofollow(Path(args[1]))
            res = audit_python_source_ast(src, Path(args[1]).name)
        except Exception as exc:
            sys.stderr.write(json.dumps({"ok": False, "error": str(exc)}) + "\n")
            return 2
        sys.stdout.write(json.dumps(res, indent=2) + "\n")
        return 0 if res["findingsCount"] == 0 else 1

    sys.stderr.write(json.dumps({"ok": False, "error": f"UNKNOWN_ARGS:{args}"}) + "\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
