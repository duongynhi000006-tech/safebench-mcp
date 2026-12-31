#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/**
 * SafeBench-MCP CLI (v1.0.0)
 * Commands:
 *   --version                    Print version & metadata
 *   --list-rules                 Print all 16 rules (SB-01..SB-16)
 *   --self-test                  Audit vulnerable + hardened fixtures (16/16 + 0 FP)
 *   --verify-stage               Verify SHA256SUMS.txt, strict CSP, Pure-ASCII PDF, domain purity
 *   --audit <file> [--format json|sarif]
 *   --power-check <hits> <n>     Compute Wilson 95% CI & approx MDE
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ANALYZER_VERSION,
  ECOSYSTEM_ID,
  SAFEBENCH_RULES,
  analyzeSafetyEvalHarness,
  evaluateContaminationAndPower,
  toSarifReport
} from "../lib/safebench_eval_analyzer.mjs";
import { verifySafeBenchStage } from "../lib/safebench_stage_integrity.mjs";

const __filename = fileURLToPath(import.meta.url);
const STAGE_ROOT = path.resolve(path.dirname(__filename), "..");

const FORBIDDEN_ENV_KEYS = [
  "VAST_API_KEY",
  "VAST_AI_API_KEY",
  "RUNPOD_API_KEY",
  "LAMBDA_API_KEY",
  "GITHUB_TOKEN",
  "GH_TOKEN",
  "GITHUB_PAT"
];

const FORBIDDEN_FLAGS = new Set([
  "--token",
  "--pat",
  "--api-key",
  "--secret",
  "--password",
  "--passwd",
  "--auth"
]);

function fail(msg, code = 2) {
  console.error(JSON.stringify({ ok: false, error: msg }));
  process.exit(code);
}

function main() {
  for (const key of FORBIDDEN_ENV_KEYS) {
    if (typeof process.env[key] === "string" && process.env[key].trim().length > 0) {
      fail(`FORBIDDEN_ENV_PRESENT:${key}`, 2);
    }
  }

  const args = process.argv.slice(2);
  if (args.length === 0) {
    console.log(JSON.stringify({ ok: false, status: "HOLD_NO_COMMAND_GIVEN" }));
    process.exit(3);
  }

  let mode = "";
  let auditFile = "";
  let format = "json";
  let powerHits = null;
  let powerN = null;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    const flagName = a.includes("=") ? a.slice(0, a.indexOf("=")) : a;
    if (FORBIDDEN_FLAGS.has(flagName)) fail(`FORBIDDEN_CREDENTIAL_FLAG:${flagName}`, 2);
    if (a === "--version" || a === "--list-rules" || a === "--self-test" || a === "--verify-stage") {
      if (mode) fail(`CONFLICTING_MODES:${mode},${a}`, 2);
      mode = a;
    } else if (a === "--audit") {
      if (mode) fail(`CONFLICTING_MODES:${mode},${a}`, 2);
      mode = a;
      auditFile = args[++i] || "";
      if (!auditFile) fail("MISSING_AUDIT_FILE", 2);
    } else if (a === "--format") {
      format = args[++i] || "";
      if (format !== "json" && format !== "sarif") fail(`UNSUPPORTED_FORMAT:${format}`, 2);
    } else if (a === "--power-check") {
      if (mode) fail(`CONFLICTING_MODES:${mode},${a}`, 2);
      mode = a;
      powerHits = Number(args[++i]);
      powerN = Number(args[++i]);
    } else {
      fail(`UNKNOWN_FLAG:${a}`, 2);
    }
  }

  if (mode === "--version") {
    console.log(JSON.stringify({
      ok: true,
      tool: "SafeBench-MCP",
      version: ANALYZER_VERSION,
      ecosystem: ECOSYSTEM_ID,
      rulesCount: SAFEBENCH_RULES.length
    }, null, 2));
    return;
  }

  if (mode === "--list-rules") {
    console.log(JSON.stringify({
      ok: true,
      tool: "SafeBench-MCP",
      version: ANALYZER_VERSION,
      rulesCount: SAFEBENCH_RULES.length,
      rules: SAFEBENCH_RULES
    }, null, 2));
    return;
  }

  if (mode === "--verify-stage") {
    const res = verifySafeBenchStage(STAGE_ROOT);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }

  if (mode === "--power-check") {
    try {
      const res = evaluateContaminationAndPower({ hits: powerHits, n: powerN });
      console.log(JSON.stringify(res, null, 2));
      return;
    } catch (err) {
      fail(String(err.message || err), 2);
    }
  }

  if (mode === "--self-test") {
    const vulnPath = path.join(STAGE_ROOT, "fixtures", "vulnerable_safety_eval.py");
    const hardPath = path.join(STAGE_ROOT, "fixtures", "hardened_safety_eval.py");
    const vulnRes = analyzeSafetyEvalHarness(fs.readFileSync(vulnPath, "utf8"), "fixtures/vulnerable_safety_eval.py");
    const hardRes = analyzeSafetyEvalHarness(fs.readFileSync(hardPath, "utf8"), "fixtures/hardened_safety_eval.py");
    const sarif = toSarifReport(vulnRes);
    const ok =
      vulnRes.uniqueRulesTriggered.length === SAFEBENCH_RULES.length &&
      vulnRes.score === 0 &&
      hardRes.findingsCount === 0 &&
      hardRes.score === 100 &&
      sarif.version === "2.1.0" &&
      sarif.runs[0].results.length === vulnRes.findingsCount;
    console.log(JSON.stringify({
      ok,
      tool: "SafeBench-MCP",
      version: ANALYZER_VERSION,
      rulesTotal: SAFEBENCH_RULES.length,
      vulnerableFindings: vulnRes.findingsCount,
      vulnerableUniqueRules: vulnRes.uniqueRulesTriggered.length,
      vulnerableScore: vulnRes.score,
      hardenedFindings: hardRes.findingsCount,
      hardenedScore: hardRes.score,
      sarifVersion: sarif.version
    }, null, 2));
    process.exit(ok ? 0 : 1);
  }

  if (mode === "--audit") {
    const resolved = path.resolve(auditFile);
    if (!fs.existsSync(resolved) || fs.lstatSync(resolved).isSymbolicLink()) {
      fail(`AUDIT_FILE_MISSING_OR_SYMLINK:${auditFile}`, 2);
    }
    const src = fs.readFileSync(resolved, "utf8");
    const res = analyzeSafetyEvalHarness(src, path.basename(resolved));
    const out = format === "sarif" ? toSarifReport(res) : res;
    console.log(JSON.stringify(out, null, 2));
    process.exit(res.findingsCount === 0 ? 0 : 1);
  }
}

main();
