#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/**
 * Deterministic Pure-ASCII WinAnsi 1-Page Letter PDF Generator for SafeBench-MCP.
 * Zero external dependencies; guarantees exact 1 page and 0 bytes > 0x7F (0 mojibake).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const STAGE_ROOT = path.resolve(path.dirname(__filename), "..");

function pdfEscape(str) {
  for (let i = 0; i < str.length; i += 1) {
    if (str.charCodeAt(i) > 0x7f) {
      throw new Error(`NON_ASCII_CHAR_IN_PDF_LINE:${str}`);
    }
  }
  return str.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

export function buildSafeBenchBriefPdfBytes() {
  const ops = [];
  // Top navy header banner (Letter 612 x 792 pt)
  ops.push("0.07 0.13 0.24 rg 0 712 612 80 re f");
  ops.push("0.22 0.74 0.97 rg 0 708 612 4 re f");

  // Header text
  ops.push("BT 1 1 1 rg /F2 17.5 Tf 40 760 Td (" + pdfEscape("SafeBench-MCP v1.0.0 -- Technical Architecture Brief") + ") Tj ET");
  ops.push("BT 0.78 0.87 0.96 rg /F1 9.5 Tf 40 740 Td (" + pdfEscape("Dual-Runtime AI Safety Evaluation Harness Verifier | MIT Open Source | Zero External Dependencies") + ") Tj ET");
  ops.push("BT 0.65 0.78 0.92 rg /F1 8.5 Tf 40 723 Td (" + pdfEscape("Repo: github.com/duongynhi000006-tech/safebench-mcp  |  MCP: safebench-mcp.pages.dev/mcp  |  Vietnam (Solo PI)") + ") Tj ET");

  // 4 KPI tiles
  const tiles = [
    ["16 RULES", "SB-01..SB-16 Parity"],
    ["DUAL ENGINE", "Python AST + Node MCP"],
    ["$14,500", "100% Direct Expenses"],
    ["$0 STIPEND", "Compute + API + Audit"]
  ];
  tiles.forEach(([big, sub], idx) => {
    const x = 40 + idx * 136;
    ops.push(`0.94 0.96 0.99 rg ${x} 650 126 46 re f`);
    ops.push(`0.80 0.85 0.92 RG 0.8 w ${x} 650 126 46 re S`);
    ops.push(`BT 0.07 0.13 0.24 rg /F2 11.5 Tf ${x + 10} 676 Td (${pdfEscape(big)}) Tj ET`);
    ops.push(`BT 0.28 0.36 0.48 rg /F1 8 Tf ${x + 10} 660 Td (${pdfEscape(sub)}) Tj ET`);
  });

  let y = 630;
  function wrapLines(text, maxChars) {
    const words = text.split(/\s+/);
    const outLines = [];
    let cur = "";
    for (const w of words) {
      if (!cur) {
        cur = w;
      } else if (cur.length + 1 + w.length <= maxChars) {
        cur += " " + w;
      } else {
        outLines.push(cur);
        cur = w;
      }
    }
    if (cur) outLines.push(cur);
    return outLines;
  }
  function heading(title) {
    ops.push(`BT 0.07 0.13 0.24 rg /F2 10.6 Tf 40 ${y} Td (${pdfEscape(title)}) Tj ET`);
    ops.push(`0.82 0.86 0.92 RG 0.6 w 40 ${y - 4} m 572 ${y - 4} l S`);
    y -= 15.5;
  }
  function bullet(line) {
    const wrapped = wrapLines(line, 100);
    wrapped.forEach((wl, idx) => {
      const prefix = idx === 0 ? "- " : "  ";
      ops.push(`BT 0.14 0.18 0.24 rg /F1 8.6 Tf 46 ${y} Td (${pdfEscape(prefix + wl)}) Tj ET`);
      y -= 11.2;
    });
    y -= 1.6;
  }
  function para(line) {
    const wrapped = wrapLines(line, 104);
    for (const wl of wrapped) {
      ops.push(`BT 0.14 0.18 0.24 rg /F1 8.6 Tf 40 ${y} Td (${pdfEscape(wl)}) Tj ET`);
      y -= 11.2;
    }
    y -= 2;
  }

  heading("1. Problem Statement -- Why AI Safety Evaluation Harnesses Fail Silently");
  para(
    "Frontier AI safety decisions rely on automated eval suites (Inspect-AI, lm-evaluation-harness, PyTorch runners). Silent harness bugs routinely distort safety conclusions before a model is ever scored: un-sandboxed eval()/shell=True host execution, held-out split contamination, missing canary GUIDs, fail-open except blocks, dropped refusal denominators, un-seeded sampling, raw prompt-injection interpolation into judge prompts, and live network access inside agent sandboxes."
  );
  y -= 4.5;

  heading("2. Working Open-Source Prototype Already Shipped (v1.0.0, MIT License)");
  bullet("Python 3.10+ Stdlib AST Verifier (python/safebench_ast_auditor.py): parses real Python eval code via ast.parse(), making analysis immune to # comments and triple-quoted docstrings by construction.");
  bullet("Stateless Edge MCP Server (functions/mcp.js, lib/safebench_eval_analyzer.mjs): 4 JSON-RPC 2.0 tools, OASIS SARIF 2.1.0 CI output, strict no-script CSP, and 0 outbound network calls.");
  bullet("String-aware comment stripper covering JS/TS (//, /* */) and Python (#, docstrings) while keeping string URLs intact; verified 0 false positives across comment traps.");
  bullet("Honest unit-fixture parity: 16/16 rules triggered on fixtures/vulnerable_safety_eval.py (score=0) and 0/16 false positives on fixtures/hardened_safety_eval.py (score=100) across both runtimes.");
  bullet("Statistical Power & Canary Tool: exact Wilson 95% confidence intervals, approximate two-proportion minimum detectable effect (MDE), and benchmark canary GUID leak checks.");
  y -= 4.5;

  heading("3. Empirical Validation Plan (4 Months -- Real Public Eval Repos & Multi-Model Stress Runs)");
  bullet("Month 1: Integrate SafeBench AST checks with Inspect-AI and lm-evaluation-harness templates; scan 30+ real public safety evaluation repositories.");
  bullet("Month 2: Independent blinded reviewers audit flagged findings to measure real-world precision and false-positive rates, tightening AST rules against benign evaluation idioms.");
  bullet("Month 3: Run multi-model empirical contamination, prompt-injection judge fragility, and sandbagging stress tests across pinned API snapshots and 7B-70B open-weight models.");
  bullet("Month 4: Release open empirical audit dataset, reusable GitHub Action SARIF gate, and a practical safety-eval hygiene guide for BlueDot AI safety project cohorts.");
  y -= 4.5;

  heading("4. Direct Project Expense Budget ($14,500 USD Total -- $0 Personal Salary / Stipend)");
  bullet("$5,200 -- Frontier & open-weight model evaluation API credits (pinned snapshot multi-model contamination, refusal-vs-capability, and judge prompt-injection runs).");
  bullet("$4,300 -- On-demand cloud GPU compute (7B-70B open-weight sandbagging and eval-awareness harness stress runs inside reproducible airgapped containers).");
  bullet("$3,500 -- Contracted independent AI safety reviewers (blinded false-positive and severity audit across 30+ public safety evaluation repositories).");
  bullet("$1,500 -- Ephemeral airgapped CI sandbox runner credits, open benchmark dataset hosting, and BlueDot cohort starter documentation.");
  para("Budget compliance: 100% direct project expenses ($14,500 = exact multiple of $50; $0 personal stipend, $0 hardware purchases, $0 overhead; Vietnam-based solo PI eligible under Rapid Grants rules).");
  y -= 4.5;

  heading("5. Reproducible Local Verification Commands (Zero External Dependencies)");
  bullet("node scripts/safebench_cli.mjs --self-test  &&  python3 -O -B -W error python/safebench_ast_auditor.py --self-test");
  bullet("node --test tests/test_safebench_clean_public.mjs  &&  python3 -O -B -W error -m unittest discover -s tests -v");

  if (y < 58) {
    throw new Error(`PDF_VERTICAL_OVERFLOW_INTO_FOOTER:y=${y.toFixed(1)}`);
  }

  // Footer
  ops.push("0.82 0.86 0.92 RG 0.6 w 40 44 m 572 44 l S");
  ops.push("BT 0.36 0.44 0.56 rg /F1 8 Tf 40 30 Td (" + pdfEscape("SafeBench-MCP v1.0.0 | MIT License | Author: Nguyen Quang Huy (Vietnam) | Pure-ASCII 1-Page Technical Brief") + ") Tj ET");

  const stream = ops.join("\n") + "\n";
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n",
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n",
    `6 0 obj\n<< /Length ${Buffer.byteLength(stream, "ascii")} >>\nstream\n${stream}endstream\nendobj\n`
  ];

  let out = "%PDF-1.4\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(out, "ascii"));
    out += obj;
  }
  const xrefPos = Buffer.byteLength(out, "ascii");
  out += `xref\n0 ${objects.length + 1}\n`;
  out += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i += 1) {
    out += String(offsets[i]).padStart(10, "0") + " 00000 n \n";
  }
  out += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;

  const buf = Buffer.from(out, "ascii");
  for (const b of buf) {
    if (b > 0x7f) throw new Error("NON_ASCII_BYTE_IN_GENERATED_PDF");
  }
  return buf;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const outPath = path.join(STAGE_ROOT, "public", "SafeBench_Technical_Architecture_Brief.pdf");
  const bytes = buildSafeBenchBriefPdfBytes();
  fs.writeFileSync(outPath, bytes);
  console.log(JSON.stringify({ ok: true, file: path.basename(outPath), bytes: bytes.length, nonAsciiBytes: 0 }));
}
