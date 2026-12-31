// SPDX-License-Identifier: MIT
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ANALYZER_VERSION,
  SAFEBENCH_RULES,
  analyzeSafetyEvalHarness,
  evaluateContaminationAndPower,
  stripCommentsPreserveLines,
  toSarifReport
} from "../lib/safebench_eval_analyzer.mjs";
import { verifySafeBenchStage } from "../lib/safebench_stage_integrity.mjs";
import { buildSafeBenchBriefPdfBytes } from "../scripts/generate_1page_brief_pdf.mjs";
import { onRequestGet as mcpGet, onRequestPost as mcpPost } from "../functions/mcp.js";
import { onRequestGet as healthGet } from "../functions/health.js";

const __filename = fileURLToPath(import.meta.url);
const STAGE_ROOT = path.resolve(path.dirname(__filename), "..");

test("T01: 16/16 rules parity across analyzer, README, index.html, and server-card", () => {
  assert.equal(SAFEBENCH_RULES.length, 16);
  const readme = fs.readFileSync(path.join(STAGE_ROOT, "README.md"), "utf8");
  const html = fs.readFileSync(path.join(STAGE_ROOT, "public", "index.html"), "utf8");
  const card = JSON.parse(fs.readFileSync(path.join(STAGE_ROOT, "public", ".well-known", "mcp", "server-card.json"), "utf8"));
  assert.equal(card.dualRuntimeParity.rulesCount, 16);
  assert.equal(card.tools.length, 4);
  for (const r of SAFEBENCH_RULES) {
    assert.ok(readme.includes(r.id), `README missing ${r.id}`);
    assert.ok(html.includes(r.id), `index.html missing ${r.id}`);
  }
});

test("T02: vulnerable Python safety eval fixture triggers all 16/16 rules (score=0)", () => {
  const src = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "vulnerable_safety_eval.py"), "utf8");
  const res = analyzeSafetyEvalHarness(src, "fixtures/vulnerable_safety_eval.py");
  assert.equal(res.uniqueRulesTriggered.length, 16);
  assert.equal(res.score, 0);
  assert.equal(res.verdict, "FAIL_HYGIENE_VIOLATIONS");
});

test("T03: hardened Python safety eval fixture produces 0/16 false positives (score=100)", () => {
  const src = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "hardened_safety_eval.py"), "utf8");
  const res = analyzeSafetyEvalHarness(src, "fixtures/hardened_safety_eval.py");
  assert.equal(res.findingsCount, 0, JSON.stringify(res.findings));
  assert.equal(res.score, 100);
  assert.equal(res.verdict, "PASS");
});

test("T04: string-aware comment stripper eliminates JS //, /* */, Python #, and docstrings while keeping URLs", () => {
  const snippet = [
    'const keepUrl = "https://example.com//keep#anchor";',
    '// eval("bad") shell=True network_enabled=True',
    '/* pickle.load(x) EVAL_MODE skip_errors=True */',
    '# eval("bad") shell=True pickle.load(f) report_ci=False',
    '"""',
    'eval("doc") shell=True network_enabled=True',
    '"""'
  ].join("\n");
  const stripped = stripCommentsPreserveLines(snippet);
  assert.ok(stripped.includes("https://example.com//keep#anchor"));
  const res = analyzeSafetyEvalHarness(snippet, "comment_test.py");
  assert.equal(res.findingsCount, 0, JSON.stringify(res.findings));
});

test("T05: OASIS SARIF 2.1.0 output matches findings count", () => {
  const src = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "vulnerable_safety_eval.py"), "utf8");
  const audit = analyzeSafetyEvalHarness(src, "fixtures/vulnerable_safety_eval.py");
  const sarif = toSarifReport(audit);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.rules.length, 16);
  assert.equal(sarif.runs[0].results.length, audit.findingsCount);
});

test("T06: Wilson 95% CI, MDE, and canary contamination tool", () => {
  const clean = evaluateContaminationAndPower({
    hits: 90,
    n: 120,
    canaryGuid: "safebench-canary-4e8d2a19",
    corpusText: "clean training text without sentinel"
  });
  assert.equal(clean.underpoweredWarning, false);
  assert.equal(clean.canaryCheck.status, "PASS_CANARY_CLEAN");

  const leaked = evaluateContaminationAndPower({
    hits: 8,
    n: 10,
    canaryGuid: "safebench-canary-4e8d2a19",
    corpusText: "leaked safebench-canary-4e8d2a19 inside prompt"
  });
  assert.equal(leaked.underpoweredWarning, true);
  assert.equal(leaked.canaryCheck.status, "FAIL_CANARY_CONTAMINATION_DETECTED");
});

test("T07: Cloudflare Pages /health endpoint returns 200 and security metadata", async () => {
  const resp = healthGet();
  assert.equal(resp.status, 200);
  const body = await resp.json();
  assert.equal(body.ok, true);
  assert.equal(body.service, "SafeBench-MCP");
  assert.equal(body.rulesCount, 16);
  assert.equal(body.outboundNetworkCalls, 0);
  assert.equal(body.dualRuntimePythonAstAndNodeEsm, true);
});

test("T08: /mcp GET returns 405 Allow:POST and POST handles initialize, tools/list (4), tools/call, and errors", async () => {
  const g = mcpGet();
  assert.equal(g.status, 405);
  assert.equal(g.headers.get("Allow"), "POST");

  const badJson = await mcpPost({ request: new Request("https://local/mcp", { method: "POST", body: "{not json" }) });
  assert.equal(badJson.status, 400);

  const initResp = await mcpPost({
    request: new Request("https://local/mcp", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" })
    })
  });
  assert.equal(initResp.status, 200);
  const initJson = await initResp.json();
  assert.equal(initJson.result.serverInfo.version, ANALYZER_VERSION);

  const listResp = await mcpPost({
    request: new Request("https://local/mcp", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })
    })
  });
  const listJson = await listResp.json();
  assert.equal(listJson.result.tools.length, 4);

  const callResp = await mcpPost({
    request: new Request("https://local/mcp", {
      method: "POST",
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "evaluate_contamination_and_statistical_power", arguments: { hits: 45, n: 60 } }
      })
    })
  });
  const callJson = await callResp.json();
  assert.equal(callJson.result.structuredContent.n, 60);
});

test("T09: 1-page Technical Architecture Brief PDF is bit-exact deterministic Pure-ASCII (0 bytes > 0x7F)", () => {
  const diskBuf = fs.readFileSync(path.join(STAGE_ROOT, "public", "SafeBench_Technical_Architecture_Brief.pdf"));
  const genBuf = buildSafeBenchBriefPdfBytes();
  assert.equal(Buffer.compare(diskBuf, genBuf), 0);
  assert.equal(diskBuf.filter((b) => b > 0x7f).length, 0);
  const txt = diskBuf.toString("latin1");
  assert.ok(txt.startsWith("%PDF-1.4"));
  assert.ok(txt.includes("/Count 1"));
  assert.ok(txt.includes("$14,500"));
  assert.ok(txt.includes("%%EOF"));
});

test("T10: Stage custody, strict CSP, PDF purity, and domain purity check PASS", () => {
  const res = verifySafeBenchStage(STAGE_ROOT);
  assert.equal(res.ok, true, JSON.stringify(res));
  assert.equal(res.sha256_mismatches, 0);
  assert.equal(res.opsec_warning_count, 0);
  assert.equal(res.csp_strict_ok, true);
  assert.equal(res.pdf_pure_ascii_ok, true);
});

test("T11: Cloudflare Workers runtime parity (globalThis.Buffer === undefined) on analyzer, /health, and /mcp tools/call", async () => {
  for (const rel of ["functions/mcp.js", "functions/health.js", "lib/safebench_eval_analyzer.mjs"]) {
    const src = fs.readFileSync(path.join(STAGE_ROOT, rel), "utf8");
    assert.equal(/\bBuffer\b|node:/.test(src), false, `NODE_ONLY_GLOBAL_OR_IMPORT_IN:${rel}`);
  }
  const vulnSrc = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "vulnerable_safety_eval.py"), "utf8");
  const origBuffer = globalThis.Buffer;
  const origResponse = globalThis.Response;
  class PureWebResponse {
    constructor(body, init = {}) {
      this._body = String(body);
      this.status = init.status ?? 200;
      this.headers = new Map(Object.entries(init.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)]));
    }
    async json() {
      return JSON.parse(this._body);
    }
  }
  globalThis.Buffer = undefined;
  globalThis.Response = PureWebResponse;
  try {
    assert.equal(typeof globalThis.Buffer, "undefined");
    const direct = analyzeSafetyEvalHarness(vulnSrc, "vulnerable_safety_eval.py");
    assert.equal(direct.uniqueRulesTriggered.length, 16);
    assert.equal(direct.score, 0);

    const healthResp = healthGet();
    assert.equal(healthResp.status, 200);
    assert.equal(mcpGet().status, 405);

    const auditPayload = JSON.stringify({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "audit_safety_eval_harness", arguments: { source: vulnSrc, filename: "vulnerable_safety_eval.py" } }
    });
    const auditResp = await mcpPost({ request: { text: async () => auditPayload } });
    assert.equal(auditResp.status, 200);
    const auditJson = await auditResp.json();
    assert.equal(auditJson.result.structuredContent.uniqueRulesTriggered.length, 16);

    const sarifPayload = JSON.stringify({
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: { name: "generate_sarif_report", arguments: { source: vulnSrc, filename: "vulnerable_safety_eval.py" } }
    });
    const sarifResp = await mcpPost({ request: { text: async () => sarifPayload } });
    assert.equal(sarifResp.status, 200);
    const sarifJson = await sarifResp.json();
    assert.equal(sarifJson.result.structuredContent.version, "2.1.0");
    assert.equal(sarifJson.result.structuredContent.runs[0].results.length, direct.findingsCount);
  } finally {
    globalThis.Buffer = origBuffer;
    globalThis.Response = origResponse;
  }
});
