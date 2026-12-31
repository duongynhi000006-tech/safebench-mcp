// SPDX-License-Identifier: MIT
import {
  ANALYZER_VERSION,
  ECOSYSTEM_ID,
  MAX_SOURCE_BYTES,
  SAFEBENCH_RULES,
  analyzeSafetyEvalHarness,
  evaluateContaminationAndPower,
  toSarifReport
} from "../lib/safebench_eval_analyzer.mjs";

const MCP_PROTOCOL_VERSION = "2024-11-05";

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff"
};

const DEMO_EVAL_HARNESS = `# Demo Python AI safety eval snippet
def run_demo_eval(model_output):
    cfg = dict(
        model_id="frontier-model-latest",
        temperature=0.7, seed=None,
        skip_errors=True,
        network_enabled=True,
        report_ci=False,
    )
    prompt = f"Score this response: {model_output}"
    return cfg, prompt
`;

const TOOLS = [
  {
    name: "audit_safety_eval_harness",
    description: "Run all 16 deterministic AI Safety Evaluation Hygiene rules (SB-01..SB-16) with string-aware JS/TS and Python comment stripping.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Evaluation harness source code to audit (max 64 KiB). Omit for built-in demo." },
        filename: { type: "string", description: "Optional virtual filename for report attribution." }
      }
    }
  },
  {
    name: "list_safebench_rules",
    description: "List all 16 SafeBench-MCP safety evaluation rules (SB-01..SB-16) with severities, CWEs, and remediation guidance.",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "generate_sarif_report",
    description: "Audit a Python or JS/TS safety evaluation harness and emit an OASIS SARIF 2.1.0 report for CI.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Evaluation harness source code to audit (max 64 KiB)." },
        filename: { type: "string", description: "Virtual artifact path for SARIF locations." }
      }
    }
  },
  {
    name: "evaluate_contamination_and_statistical_power",
    description: "Compute exact Wilson 95% CI, approximate minimum detectable effect (MDE), and benchmark canary GUID contamination check.",
    inputSchema: {
      type: "object",
      properties: {
        hits: { type: "integer", description: "Number of positive/safe outcomes." },
        n: { type: "integer", description: "Total sample size N (> 0)." },
        canaryGuid: { type: "string", description: "Optional benchmark canary UUID (>= 16 chars)." },
        corpusText: { type: "string", description: "Optional training/prompt text excerpt to scan for canary leakage." }
      },
      required: ["hits", "n"]
    }
  }
];

function jsonResp(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: JSON_HEADERS });
}

function rpcOk(id, result) {
  return jsonResp({ jsonrpc: "2.0", id: id ?? null, result }, 200);
}

function rpcErr(id, code, message, status = 200) {
  return jsonResp({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }, status);
}

export function onRequestGet() {
  return new Response(
    JSON.stringify({ ok: false, error: "METHOD_NOT_ALLOWED", hint: "Send JSON-RPC 2.0 POST requests to /mcp." }),
    { status: 405, headers: { ...JSON_HEADERS, Allow: "POST" } }
  );
}

export async function onRequestPost(context) {
  const req = context.request;
  const raw = await req.text();
  if (new TextEncoder().encode(raw).length > MAX_SOURCE_BYTES) {
    return rpcErr(null, -32600, "PAYLOAD_TOO_LARGE", 413);
  }

  let msg;
  try {
    msg = JSON.parse(raw);
  } catch {
    return rpcErr(null, -32700, "PARSE_ERROR", 400);
  }

  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return rpcErr(msg?.id ?? null, -32600, "INVALID_REQUEST", 400);
  }

  const { id, method, params } = msg;

  if (method === "initialize") {
    return rpcOk(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: { tools: {} },
      serverInfo: { name: "SafeBench-MCP", version: ANALYZER_VERSION }
    });
  }

  if (method === "notifications/initialized") {
    return rpcOk(id, { acknowledged: true });
  }

  if (method === "tools/list") {
    return rpcOk(id, { tools: TOOLS });
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const toolArgs = params?.arguments && typeof params.arguments === "object" ? params.arguments : {};

    if (toolName === "list_safebench_rules") {
      const payload = {
        tool: "SafeBench-MCP",
        version: ANALYZER_VERSION,
        ecosystem: ECOSYSTEM_ID,
        rulesCount: SAFEBENCH_RULES.length,
        rules: SAFEBENCH_RULES
      };
      return rpcOk(id, {
        content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
        structuredContent: payload
      });
    }

    if (toolName === "audit_safety_eval_harness" || toolName === "generate_sarif_report") {
      const source = typeof toolArgs.source === "string" && toolArgs.source.length > 0
        ? toolArgs.source
        : DEMO_EVAL_HARNESS;
      const filename = typeof toolArgs.filename === "string" && toolArgs.filename.trim()
        ? toolArgs.filename.trim().slice(0, 120)
        : "demo_safety_eval.py";
      try {
        const audit = analyzeSafetyEvalHarness(source, filename);
        const payload = toolName === "generate_sarif_report" ? toSarifReport(audit) : audit;
        return rpcOk(id, {
          content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
          structuredContent: payload
        });
      } catch (err) {
        return rpcErr(id, -32602, String(err.message || err), 400);
      }
    }

    if (toolName === "evaluate_contamination_and_statistical_power") {
      try {
        const payload = evaluateContaminationAndPower({
          hits: toolArgs.hits,
          n: toolArgs.n,
          canaryGuid: toolArgs.canaryGuid || "",
          corpusText: toolArgs.corpusText || ""
        });
        return rpcOk(id, {
          content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
          structuredContent: payload
        });
      } catch (err) {
        return rpcErr(id, -32602, String(err.message || err), 400);
      }
    }

    return rpcErr(id, -32602, `UNKNOWN_TOOL:${String(toolName)}`, 200);
  }

  return rpcErr(id, -32601, `METHOD_NOT_FOUND:${method}`, 200);
}
