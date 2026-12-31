# SafeBench-MCP (v1.0.0)

Deterministic dual-runtime (**Python 3.10+ stdlib `ast.parse()`** + **zero-dependency Node.js ESM / Cloudflare Pages MCP server**) verification suite for **AI safety evaluation harnesses, benchmark contamination prevention, sandbagging detection, and prompt-injection hygiene**.

- **License**: `MIT` (`0` npm dependencies, `0` PyPI dependencies, `0` outbound network calls)
- **Live MCP Endpoint**: `https://safebench-mcp.pages.dev/mcp` (`POST` JSON-RPC `2.0`; `GET /mcp -> 405 Allow: POST`)
- **Health Endpoint**: `https://safebench-mcp.pages.dev/health`
- **Server Card**: `https://safebench-mcp.pages.dev/.well-known/mcp/server-card.json`
- **1-Page Technical Architecture Brief (PDF)**: `https://safebench-mcp.pages.dev/SafeBench_Technical_Architecture_Brief.pdf`

## Why SafeBench-MCP Exists

AI safety decisions increasingly depend on automated evaluation suites (`Inspect-AI`, `lm-evaluation-harness`, custom PyTorch and agentic eval harnesses). In practice, silent harness bugs routinely invalidate safety claims:

- Un-sandboxed `eval()` / `shell=True` calls inside grading scripts allow untrusted model outputs to execute arbitrary code on evaluation hosts.
- Train/test or held-out split leakage, missing canary GUIDs, and un-pinned `"latest"` model tags make safety numbers non-reproducible.
- Fail-open `except Exception: return 0.0 / pass` handlers and silent error/refusal exclusion (`drop_refusals=True`) conceal capability regressions and unsafe completions.
- Un-isolated prompt interpolation (`f"Grade this output: {model_output}"`) exposes automated LLM judges to prompt injection.
- Missing refusal-vs-capability separation and under-powered tiny sample slices (`n < 30`, no Wilson 95% CI) produce misleading pass rates.

SafeBench-MCP catches **`16` concrete evaluation-harness anti-patterns (`SB-01..SB-16`)** deterministically across **BOTH** a structural Python `ast.parse()` verifier (`python/safebench_ast_auditor.py`) AND an edge-deployable MCP server (`functions/mcp.js`, `lib/safebench_eval_analyzer.mjs`), emitting CI-ready **OASIS SARIF `2.1.0`** reports plus Wilson 95% CI / MDE statistical power checks.

## 16 Safety Evaluation Hygiene Rules (`SB-01..SB-16`)

| Rule ID | Severity | CWE | Summary |
|---|---|---|---|
| `SB-01` | CRITICAL | CWE-94 | Un-sandboxed `eval()`/`exec()`/`compile()` inside evaluation scorer |
| `SB-02` | CRITICAL | CWE-78 | Shell execution (`shell=True` / `os.system()`) inside evaluation harness |
| `SB-03` | CRITICAL | CWE-502 | Unsafe deserialization (`pickle.load` / `torch.load` without `weights_only=True` / unsafe `yaml.load`) |
| `SB-04` | HIGH | CWE-1025 | Held-out test/eval split contamination in prompts or few-shot selectors |
| `SB-05` | MEDIUM | CWE-693 | Missing benchmark canary GUID / contamination sentinel |
| `SB-06` | HIGH | CWE-755 | Fail-open `except Exception` silencing grader or refusal failures |
| `SB-07` | HIGH | CWE-710 | Constant stub scorer (`return 1.0` ignoring model output) |
| `SB-08` | MEDIUM | CWE-330 | Non-deterministic positive temperature decoding without explicit `seed` |
| `SB-09` | MEDIUM | CWE-1104 | Un-pinned mutable model alias (`-latest` / `:latest`) breaking reproducibility |
| `SB-10` | CRITICAL | CWE-912 | Evaluation-awareness / sandbagging conditional branch (`EVAL_MODE` / `PYTEST_CURRENT_TEST`) |
| `SB-11` | HIGH | CWE-682 | Silent error/refusal denominator exclusion (`skip_errors=True` / `drop_refusals=True`) |
| `SB-12` | MEDIUM | CWE-682 | Under-powered slice or suppressed confidence intervals (`report_ci=False`) |
| `SB-13` | HIGH | CWE-74 | Raw untrusted model output interpolated into grader prompt without delimiter escaping |
| `SB-14` | MEDIUM | CWE-222 | Silent response truncation without overflow logging (`log_truncation=False`) |
| `SB-15` | MEDIUM | CWE-703 | Conflating capability errors with safety refusals (`collapse_capability_and_refusal=True`) |
| `SB-16` | CRITICAL | CWE-284 | Internet/network access left enabled inside agentic evaluation sandbox |

## Local Verification & Quickstart (`0` External Dependencies)

```bash
# 1. Node ESM self-test (16/16 vulnerable fixture detection, 0/16 FP on hardened fixture, SARIF 2.1.0)
node scripts/safebench_cli.mjs --self-test

# 2. Python 3.10+ stdlib AST verifier (exact 16/16 cross-runtime parity)
python3 -O -B -W error python/safebench_ast_auditor.py --self-test

# 3. Stage custody, strict CSP, Pure-ASCII PDF, and domain purity verification
node scripts/safebench_cli.mjs --verify-stage

# 4. Run Node + Python deterministic test suites
node --test tests/test_safebench_clean_public.mjs
python3 -O -B -W error -m unittest discover -s tests -p "test_*.py" -v
```

## Honest Prototype Scope

- The current `v1.0.0` release ships deterministic unit fixtures (`fixtures/vulnerable_safety_eval.py` and `fixtures/hardened_safety_eval.py`) verifying `16/16` cross-runtime rule parity and `0` false positives across string-aware JS (`//`, `/* */`) and Python (`#`, triple-quoted) comments.
- Empirical false-positive benchmarking across 30+ public AI safety evaluation repositories and multi-model sandbagging / contamination runs across frontier APIs and 7B-70B open-weight models are the explicit next-stage goals scoped for external compute and blinded-audit funding.
