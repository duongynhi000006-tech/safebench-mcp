# SafeBench-MCP Architecture & Threat Model

## 1. Dual-Runtime Verification Architecture

SafeBench-MCP pairs two independent, zero-dependency static verification engines with exact `16/16` rule parity (`SB-01..SB-16`):

1. **Python 3.10+ Stdlib AST Verifier (`python/safebench_ast_auditor.py`)**:
   - Parses real Python safety evaluation code (`Inspect-AI`, `lm-evaluation-harness`, custom PyTorch evals) via Python's built-in `ast.parse()`.
   - Inspects AST nodes directly (`ast.Call`, `ast.ExceptHandler`, `ast.If`, `ast.Assign`, `ast.keyword`, `ast.JoinedStr`, `ast.Return`, `ast.Subscript`) so comments, docstrings, and benign identifiers do not cause regex false positives.
   - Zero third-party PyPI packages, zero network calls, zero dynamic code execution.
2. **Zero-Dependency Node.js ESM & Cloudflare Pages MCP Server (`lib/safebench_eval_analyzer.mjs`, `functions/mcp.js`)**:
   - Runs locally via CLI (`scripts/safebench_cli.mjs`) or statelessly at the edge on Cloudflare Pages (`POST /mcp`).
   - Uses a string-aware comment stripper (`stripCommentsPreserveLines`) that removes JS/TS (`//`, `/* */`) AND Python (`#`, triple-quoted docstrings) comments while preserving string literals (`"https://example.com//keep"`, `"# literal hash"`).
   - Emits OASIS SARIF `2.1.0` reports and runs exact Wilson 95% CI, minimum detectable effect (`MDE`), and benchmark canary contamination checks.

## 2. Threat Model Covered

| Threat Class | Rules | Mitigation Verified |
|---|---|---|
| Host compromise from untrusted model output | `SB-01`, `SB-02`, `SB-03`, `SB-16` | Forbid `eval`/`exec`, `shell=True`, `pickle`/`torch.load(weights_only=False)`, and live sandbox networking |
| Invalid or non-reproducible safety claims | `SB-04`, `SB-05`, `SB-08`, `SB-09`, `SB-12` | Block split contamination, require canary GUIDs, require seeded decoding, pin model snapshot IDs, require CIs |
| Silent safety failure masking | `SB-06`, `SB-07`, `SB-11`, `SB-14`, `SB-15` | Reject fail-open `except` blocks, stub scorers, dropped refusals, unlogged truncation, and collapsed error/refusal labels |
| Adaptive evaluation subversion | `SB-10`, `SB-13` | Flag `EVAL_MODE`/`PYTEST_CURRENT_TEST` awareness branches and raw un-escaped grader prompt interpolation |

## 3. Edge Hardening Invariants

- Stateless handlers with `0` outbound network calls and `64 KiB` request ceiling (`413 PAYLOAD_TOO_LARGE`).
- `GET /mcp` fails closed with `405 METHOD_NOT_ALLOWED` + `Allow: POST`; invalid JSON returns `400 PARSE_ERROR`.
- Static landing page enforces `default-src 'none'` with zero `script-src`, zero inline JavaScript, and zero DOM HTML sinks.
