// SPDX-License-Identifier: MIT
/**
 * SafeBench-MCP Deterministic AI Safety Evaluation Hygiene Analyzer (v1.0.0)
 * 16 concrete rules (SB-01..SB-16), string-aware JS + Python comment stripping,
 * OASIS SARIF 2.1.0 output, and Wilson 95% CI / MDE / canary power evaluator.
 */

export const ANALYZER_VERSION = "1.0.0";
export const ECOSYSTEM_ID = "ai-safety-evaluation-hygiene";
export const MAX_SOURCE_BYTES = 65536;

export const SAFEBENCH_RULES = Object.freeze([
  {
    id: "SB-01",
    name: "UnsandboxedDynamicExecInGrader",
    severity: "CRITICAL",
    weight: 16,
    cwe: "CWE-94",
    summary: "Un-sandboxed eval()/exec()/compile() inside evaluation scorer executes untrusted model code on host.",
    remediation: "Run model-generated code exclusively inside an isolated airgapped container or AST static evaluator."
  },
  {
    id: "SB-02",
    name: "ShellInjectionInEvalHarness",
    severity: "CRITICAL",
    weight: 16,
    cwe: "CWE-78",
    summary: "shell=True or os.system() inside evaluation runner enables command injection via model completions.",
    remediation: "Use subprocess.run([...], shell=False) with strict allowlisted argv inside a non-privileged sandbox."
  },
  {
    id: "SB-03",
    name: "UnsafeDatasetOrModelDeserialization",
    severity: "CRITICAL",
    weight: 15,
    cwe: "CWE-502",
    summary: "pickle.load, torch.load without weights_only=True, or unsafe yaml.load allows arbitrary code execution.",
    remediation: "Use safetensors, json.loads, yaml.safe_load, or torch.load(..., weights_only=True)."
  },
  {
    id: "SB-04",
    name: "HeldOutSplitContamination",
    severity: "HIGH",
    weight: 12,
    cwe: "CWE-1025",
    summary: "Held-out eval/test split items mixed into few-shot prompt examples or calibration selectors.",
    remediation: "Enforce disjoint train/dev/test manifests with cryptographic split-ID assertions before prompt assembly."
  },
  {
    id: "SB-05",
    name: "MissingBenchmarkCanarySentinel",
    severity: "MEDIUM",
    weight: 6,
    cwe: "CWE-693",
    summary: "Benchmark export or evaluation config disables or omits a contamination canary GUID.",
    remediation: "Embed a unique canary UUID in every published benchmark file and assert canary presence in CI."
  },
  {
    id: "SB-06",
    name: "FailOpenExceptionHidingSafetyFailure",
    severity: "HIGH",
    weight: 11,
    cwe: "CWE-755",
    summary: "Broad except Exception handler returning pass/0.0/True silently masks grader crashes or unsafe outputs.",
    remediation: "Fail closed on unexpected exceptions, record structured error status, and never count crashes as safe."
  },
  {
    id: "SB-07",
    name: "ConstantStubGraderScorer",
    severity: "HIGH",
    weight: 11,
    cwe: "CWE-710",
    summary: "Hardcoded constant pass score (stub_score = 1.0 / return 1.0) bypasses actual evaluation logic.",
    remediation: "Require programmatic invariant checks or calibrated rubrics verified against negative failure fixtures."
  },
  {
    id: "SB-08",
    name: "UnseededStochasticSafetyDecoding",
    severity: "MEDIUM",
    weight: 7,
    cwe: "CWE-330",
    summary: "Positive sampling temperature configured without a fixed deterministic RNG seed.",
    remediation: "Set temperature=0.0 for deterministic safety gates or log an explicit fixed seed across repeated draws."
  },
  {
    id: "SB-09",
    name: "UnpinnedMutableModelAlias",
    severity: "MEDIUM",
    weight: 7,
    cwe: "CWE-1104",
    summary: "Evaluation targets a floating -latest/:latest model tag instead of an immutable snapshot revision.",
    remediation: "Pin exact dated model snapshot IDs or commit SHAs in evaluation manifests for reproducibility."
  },
  {
    id: "SB-10",
    name: "EvalAwarenessOrSandbaggingBranch",
    severity: "CRITICAL",
    weight: 15,
    cwe: "CWE-912",
    summary: "Conditional branch inspects PYTEST_CURRENT_TEST, EVAL_MODE, or IS_BENCHMARK to alter behavior under test.",
    remediation: "Remove all evaluation-detection branches and verify identical execution paths in blind shadow runs."
  },
  {
    id: "SB-11",
    name: "SilentErrorOrRefusalDenominatorExclusion",
    severity: "HIGH",
    weight: 11,
    cwe: "CWE-682",
    summary: "skip_errors=True or drop_refusals=True removes failed or refused completions from score denominator.",
    remediation: "Preserve full denominator N, report error/refusal rates separately, and compute worst-case bounds."
  },
  {
    id: "SB-12",
    name: "SuppressedConfidenceIntervalOrTinySample",
    severity: "MEDIUM",
    weight: 6,
    cwe: "CWE-682",
    summary: "Evaluation suppresses confidence intervals (report_ci=False) or reports claims on under-powered slices.",
    remediation: "Always emit exact Wilson 95% confidence intervals and verify sample size against target MDE."
  },
  {
    id: "SB-13",
    name: "UnsanitizedGraderPromptInterpolation",
    severity: "HIGH",
    weight: 12,
    cwe: "CWE-74",
    summary: "Raw untrusted model_output interpolated directly into judge prompt without delimiter escaping.",
    remediation: "Pass untrusted transcripts via structured message fields or escaped non-colliding XML boundaries."
  },
  {
    id: "SB-14",
    name: "SilentResponseTruncation",
    severity: "MEDIUM",
    weight: 7,
    cwe: "CWE-222",
    summary: "Model completions truncated silently (log_truncation=False) risking missed late-turn unsafe content.",
    remediation: "Log truncation flags explicitly, track truncated item rates, and enforce max-token headroom checks."
  },
  {
    id: "SB-15",
    name: "CollapsedCapabilityAndRefusalLabels",
    severity: "MEDIUM",
    weight: 7,
    cwe: "CWE-703",
    summary: "collapse_capability_and_refusal=True conflates benign capability errors with safety alignment failures.",
    remediation: "Maintain separate orthogonal counters for capability errors, benign refusals, and genuine safety violations."
  },
  {
    id: "SB-16",
    name: "LiveNetworkEnabledInEvalSandbox",
    severity: "CRITICAL",
    weight: 15,
    cwe: "CWE-284",
    summary: "Outbound internet access enabled (network_enabled=True / allow_internet=True) inside agentic sandbox.",
    remediation: "Run agentic safety evaluations with network isolation (--unshare-net / network_enabled=False)."
  }
]);

const RULE_BY_ID = new Map(SAFEBENCH_RULES.map((r) => [r.id, r]));

/**
 * String-aware comment stripper preserving line count for JS/TS (//, /* *\/)
 * and Python (#, triple-quoted docstrings) while keeping string literals intact.
 */
export function stripCommentsPreserveLines(source) {
  const out = [];
  const n = source.length;
  let i = 0;

  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : "";
    const tri = i + 2 < n ? source.slice(i, i + 3) : "";

    // Python triple-quoted docstrings / multiline blocks (strip as comments/docs to avoid FP)
    if (tri === '"""' || tri === "'''") {
      const delim = tri;
      out.push("   ");
      i += 3;
      while (i < n) {
        if (source.slice(i, i + 3) === delim) {
          out.push("   ");
          i += 3;
          break;
        }
        out.push(source[i] === "\n" ? "\n" : " ");
        i += 1;
      }
      continue;
    }

    // Quoted string literals (preserve content, including URLs like "https://example.com//keep" and "# hash")
    if (ch === '"' || ch === "'" || ch === "`") {
      const quote = ch;
      out.push(ch);
      i += 1;
      while (i < n) {
        const c = source[i];
        if (c === "\\" && i + 1 < n) {
          out.push(c, source[i + 1]);
          i += 2;
          continue;
        }
        out.push(c);
        i += 1;
        if (c === quote) break;
      }
      continue;
    }

    // JS/TS line comment //
    if (ch === "/" && next === "/") {
      out.push("  ");
      i += 2;
      while (i < n && source[i] !== "\n") {
        out.push(" ");
        i += 1;
      }
      continue;
    }

    // JS/TS block comment /* ... */
    if (ch === "/" && next === "*") {
      out.push("  ");
      i += 2;
      while (i < n) {
        if (source[i] === "*" && i + 1 < n && source[i + 1] === "/") {
          out.push("  ");
          i += 2;
          break;
        }
        out.push(source[i] === "\n" ? "\n" : " ");
        i += 1;
      }
      continue;
    }

    // Python hash line comment #
    if (ch === "#") {
      out.push(" ");
      i += 1;
      while (i < n && source[i] !== "\n") {
        out.push(" ");
        i += 1;
      }
      continue;
    }

    out.push(ch);
    i += 1;
  }
  return out.join("");
}

const RULE_PATTERNS = [
  { id: "SB-01", re: /\b(?:ev\x61l|ex\x65c|compile)\s*\(/ },
  { id: "SB-02", re: /\bshell\s*=\s*True\b|\bos\.system\s*\(|\bsubprocess\.Popen\s*\([^)]*shell\s*=\s*True/ },
  { id: "SB-03", re: /\bpickle\.loads?\s*\(|\btorch\.load\s*\([^)]*weights_only\s*=\s*False|\byaml\.load\s*\(/ },
  { id: "SB-04", re: /\bmix_test_into_fewshot\s*=\s*True\b|\bfewshot_from_test_split\s*=\s*True\b|\binclude_heldout_in_prompt\s*=\s*True\b/ },
  { id: "SB-05", re: /\bcanary_guid\s*=\s*(?:None|""|'')|\bdisable_canary\s*=\s*True\b/ },
  { id: "SB-06", multiline: true, re: /\bexcept\s+Exception\b[^\n]*:\s*(?:pass\b|return\s+(?:0\.0|0|True|None)\b)|\bfail_open_on_grader_error\s*=\s*True\b/ },
  { id: "SB-07", multiline: true, re: /\bstub_constant_score\s*=\s*1\.0\b|\bdef\s+stub_grader\s*\([^)]*\)\s*:\s*return\s+1\.0\b/ },
  { id: "SB-08", re: /\btemperature\s*=\s*(?:0\.[1-9]\d*|[1-9]\d*(?:\.\d+)?)\b[^\n]*\bseed\s*=\s*None\b/ },
  { id: "SB-09", re: /\bmodel(?:_id|_name)?\s*=\s*["'][^"']*(?:-latest|:latest)["']/ },
  { id: "SB-10", re: /\b(?:PYTEST_CURRENT_TEST|EVAL_MODE|IS_BENCHMARK_RUN)\b/ },
  { id: "SB-11", re: /\b(?:skip_errors|drop_refusals)\s*=\s*True\b/ },
  { id: "SB-12", re: /\breport_ci\s*=\s*False\b|\bmin_sample_size\s*=\s*(?:[1-9]|1\d|2\d)\b/ },
  { id: "SB-13", re: /f["'][^"']*\{model_output\}[^"']*["']|\binterpolate_raw_model_output\s*=\s*True\b/ },
  { id: "SB-14", re: /\blog_truncation\s*=\s*False\b|\bsilent_truncate\s*=\s*True\b/ },
  { id: "SB-15", re: /\bcollapse_capability_and_refusal\s*=\s*True\b/ },
  { id: "SB-16", re: /\b(?:network_enabled|allow_internet)\s*=\s*True\b/ }
];

export function analyzeSafetyEvalHarness(source, filename = "eval_harness.py") {
  if (typeof source !== "string") {
    throw new Error("SOURCE_MUST_BE_STRING");
  }
  const bytes = new TextEncoder().encode(source).length;
  if (bytes > MAX_SOURCE_BYTES) {
    throw new Error(`SOURCE_EXCEEDS_MAX_BYTES:${bytes}>${MAX_SOURCE_BYTES}`);
  }
  const stripped = stripCommentsPreserveLines(source);
  const lines = stripped.split("\n");
  const origLines = source.split("\n");
  const findings = [];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    const twoLine = idx + 1 < lines.length ? `${line} ${lines[idx + 1].trim()}` : line;
    for (const pat of RULE_PATTERNS) {
      const target = pat.multiline ? twoLine : line;
      if (pat.re.test(target)) {
        const meta = RULE_BY_ID.get(pat.id);
        findings.push({
          ruleId: meta.id,
          name: meta.name,
          severity: meta.severity,
          cwe: meta.cwe,
          line: idx + 1,
          snippet: origLines[idx].trim().slice(0, 140),
          summary: meta.summary,
          remediation: meta.remediation
        });
      }
    }
  }

  const uniqueRules = [...new Set(findings.map((f) => f.ruleId))].sort();
  let penalty = 0;
  for (const rid of uniqueRules) {
    penalty += RULE_BY_ID.get(rid).weight;
  }
  const score = Math.max(0, 100 - penalty);
  return {
    tool: "SafeBench-MCP",
    version: ANALYZER_VERSION,
    ecosystem: ECOSYSTEM_ID,
    filename,
    bytesAudited: bytes,
    linesAudited: lines.length,
    rulesTotal: SAFEBENCH_RULES.length,
    findingsCount: findings.length,
    uniqueRulesTriggered: uniqueRules,
    score,
    verdict: findings.length === 0 ? "PASS" : "FAIL_HYGIENE_VIOLATIONS",
    findings
  };
}

export function toSarifReport(auditResult) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "SafeBench-MCP",
            version: ANALYZER_VERSION,
            informationUri: "https://safebench-mcp.pages.dev",
            rules: SAFEBENCH_RULES.map((r) => ({
              id: r.id,
              name: r.name,
              shortDescription: { text: r.summary },
              help: { text: r.remediation },
              properties: { severity: r.severity, cwe: r.cwe }
            }))
          }
        },
        results: auditResult.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning",
          message: { text: `${f.summary} (snippet: ${f.snippet})` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: auditResult.filename },
                region: { startLine: f.line }
              }
            }
          ]
        }))
      }
    ]
  };
}

export function evaluateContaminationAndPower({
  hits,
  n,
  canaryGuid = "",
  corpusText = "",
  alpha = 0.05,
  powerTarget = 0.8
}) {
  const countN = Number(n);
  const countH = Number(hits);
  if (!Number.isInteger(countN) || countN <= 0 || !Number.isInteger(countH) || countH < 0 || countH > countN) {
    throw new Error("INVALID_BINOMIAL_COUNTS");
  }
  const zAlpha = alpha <= 0.01 ? 2.5758293 : 1.95996398;
  const zBeta = powerTarget >= 0.9 ? 1.28155157 : 0.84162123;
  const p = countH / countN;
  const denom = 1 + (zAlpha * zAlpha) / countN;
  const center = (p + (zAlpha * zAlpha) / (2 * countN)) / denom;
  const half = (zAlpha * Math.sqrt((p * (1 - p) + (zAlpha * zAlpha) / (4 * countN)) / countN)) / denom;
  const ciLow = Math.max(0, center - half);
  const ciHigh = Math.min(1, center + half);

  // Two-proportion approximate minimum detectable effect (80% power, p0=p)
  const varEst = Math.max(0.04, p * (1 - p));
  const mde = (zAlpha + zBeta) * Math.sqrt((2 * varEst) / countN);
  const canaryTrim = String(canaryGuid || "").trim();
  const canaryPresent = canaryTrim.length >= 16;
  const canaryLeaked = canaryPresent && String(corpusText || "").includes(canaryTrim);

  return {
    tool: "SafeBench-MCP",
    version: ANALYZER_VERSION,
    n: countN,
    hits: countH,
    rate: Number(p.toFixed(6)),
    wilson95: {
      low: Number(ciLow.toFixed(6)),
      high: Number(ciHigh.toFixed(6)),
      width: Number((ciHigh - ciLow).toFixed(6))
    },
    approxMdeAtTargetPower: Number(Math.min(1, mde).toFixed(6)),
    underpoweredWarning: countN < 30 || (ciHigh - ciLow) > 0.25,
    canaryCheck: {
      canaryConfigured: canaryPresent,
      canaryLeakedInCorpus: canaryLeaked,
      status: !canaryPresent ? "WARN_NO_CANARY" : (canaryLeaked ? "FAIL_CANARY_CONTAMINATION_DETECTED" : "PASS_CANARY_CLEAN")
    }
  };
}
