// SPDX-License-Identifier: MIT
import {
  ANALYZER_VERSION,
  ECOSYSTEM_ID,
  MAX_SOURCE_BYTES,
  SAFEBENCH_RULES
} from "../lib/safebench_eval_analyzer.mjs";

export function onRequestGet() {
  return new Response(
    JSON.stringify(
      {
        ok: true,
        service: "SafeBench-MCP",
        version: ANALYZER_VERSION,
        ecosystem: ECOSYSTEM_ID,
        rulesCount: SAFEBENCH_RULES.length,
        dualRuntimePythonAstAndNodeEsm: true,
        outboundNetworkCalls: 0,
        stateless: true,
        strictCsp: true,
        maxPayloadBytes: MAX_SOURCE_BYTES,
        endpoints: {
          mcp: "/mcp",
          health: "/health",
          serverCard: "/.well-known/mcp/server-card.json",
          technicalBriefPdf: "/SafeBench_Technical_Architecture_Brief.pdf"
        }
      },
      null,
      2
    ),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff"
      }
    }
  );
}
