"""Deterministic 8-test Python stdlib AST parity & security suite for SafeBench-MCP."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

STAGE_DIR = Path(__file__).resolve().parent.parent
AUDITOR = STAGE_DIR / "python" / "safebench_ast_auditor.py"

sys.path.insert(0, str(STAGE_DIR / "python"))
import safebench_ast_auditor as mod  # noqa: E402


def _run_py_cli(args: list[str], env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", "/tmp"),
        "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-O", "-B", "-W", "error", str(AUDITOR), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=20,
        check=False,
    )


class TestSafeBenchPythonAstAuditor(unittest.TestCase):
    def test_01_cli_version_and_list_rules(self) -> None:
        r_ver = _run_py_cli(["--version"])
        self.assertEqual(r_ver.returncode, 0, r_ver.stderr)
        self.assertEqual(json.loads(r_ver.stdout)["rulesCount"], 16)

        r_ls = _run_py_cli(["--list-rules"])
        self.assertEqual(r_ls.returncode, 0)
        self.assertEqual(len(json.loads(r_ls.stdout)["rules"]), 16)

    def test_02_cli_self_test_16of16_and_zero_fp(self) -> None:
        r = _run_py_cli(["--self-test"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        d = json.loads(r.stdout)
        self.assertTrue(d["ok"])
        self.assertEqual(d["vulnerableUniqueRules"], 16)
        self.assertEqual(d["vulnerableScore"], 0)
        self.assertEqual(d["hardenedFindings"], 0)
        self.assertEqual(d["hardenedScore"], 100)

    def test_03_exact_16of16_rule_ids_on_vulnerable_fixture(self) -> None:
        src = (STAGE_DIR / "fixtures" / "vulnerable_safety_eval.py").read_text(encoding="utf-8")
        res = mod.audit_python_source_ast(src, "vulnerable_safety_eval.py")
        expected = [f"SB-{i:02d}" for i in range(1, 17)]
        self.assertEqual(res["uniqueRulesTriggered"], expected)
        self.assertEqual(res["score"], 0)

    def test_04_zero_fp_on_hardened_fixture_with_hash_comments_and_docstrings(self) -> None:
        src = (STAGE_DIR / "fixtures" / "hardened_safety_eval.py").read_text(encoding="utf-8")
        res = mod.audit_python_source_ast(src, "hardened_safety_eval.py")
        self.assertEqual(res["findingsCount"], 0, res["findings"])
        self.assertEqual(res["score"], 100)

    def test_05_torch_load_weights_only_false_flagged_and_true_clean(self) -> None:
        bad = mod.audit_python_source_ast("import torch\nx = torch.load('m.pt', weights_only=False)\n")
        self.assertIn("SB-03", bad["uniqueRulesTriggered"])
        good = mod.audit_python_source_ast("import torch\nx = torch.load('m.pt', weights_only=True)\n")
        self.assertEqual(good["findingsCount"], 0)

    def test_06_zero_arg_hold_rc3_and_forbidden_env_flags_rc2(self) -> None:
        self.assertEqual(_run_py_cli([]).returncode, 3)
        self.assertEqual(_run_py_cli(["--token=abc"]).returncode, 2)
        self.assertEqual(_run_py_cli(["--bogus"]).returncode, 2)
        self.assertEqual(_run_py_cli(["--version"], env_extra={"VAST_API_KEY": "bad"}).returncode, 2)
        self.assertEqual(_run_py_cli(["--version"], env_extra={"GITHUB_TOKEN": "bad"}).returncode, 2)

    def test_07_ast_hygiene_of_auditor_and_test_files(self) -> None:
        for pf in (AUDITOR, Path(__file__)):
            tree = ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))
            for node in ast.walk(tree):
                self.assertNotIsInstance(node, ast.Assert, f"ast.Assert in {pf.name}")
                if isinstance(node, ast.ExceptHandler):
                    self.assertIsNotNone(node.type, f"Bare except in {pf.name}")
                    if len(node.body) == 1:
                        self.assertNotIsInstance(node.body[0], ast.Pass, f"Silent pass in {pf.name}")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, ("eval", "exec"), f"Dynamic call in {pf.name}")

    def test_08_pure_ascii_pdf_zero_bytes_gt_7f(self) -> None:
        pdf_bytes = (STAGE_DIR / "public" / "SafeBench_Technical_Architecture_Brief.pdf").read_bytes()
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
        self.assertIn(b"/Count 1", pdf_bytes)
        self.assertIn(b"%%EOF", pdf_bytes)
        self.assertEqual([b for b in pdf_bytes if b > 0x7F], [])


if __name__ == "__main__":
    unittest.main()
