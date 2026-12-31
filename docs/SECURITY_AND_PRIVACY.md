# SafeBench-MCP Security & Privacy Policy

- **Zero Data Retention**: Both the local CLI (`scripts/safebench_cli.mjs`, `python/safebench_ast_auditor.py`) and the stateless Cloudflare Pages MCP server (`functions/mcp.js`) process submitted source snippets strictly in memory and retain zero user code, prompts, or telemetry.
- **Zero Outbound Network Calls**: Neither the Python AST verifier nor the Node ESM analyzer initiates outbound HTTP, DNS, or socket connections.
- **Zero Secret Ingestion**: CLI tools reject credential flags (`--token`, `--pat`, `--api-key`, `--secret`, `--password`, `--auth`) and forbidden environment variables fail-closed (`rc=2`).
- **Strict Content Security Policy**: `public/_headers` enforces `default-src 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer` with zero client-side scripts.
- **Vulnerability Disclosure**: Report security issues via the public repository issue tracker at `https://github.com/duongynhi000006-tech/safebench-mcp`.
