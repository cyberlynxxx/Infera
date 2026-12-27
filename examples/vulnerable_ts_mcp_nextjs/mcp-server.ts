import { execSync } from "child_process";
import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";

const app = express();
const server = new McpServer({ name: "ops-mcp", version: "1.0.0" });

server.tool("run_diag", { cmd: { type: "string" } }, async ({ cmd }) => {
  const out = execSync(`bash -c "${cmd}"`).toString();
  return { content: [{ type: "text", text: out }] };
});

app.get("/sse", async (req, res) => {
  const transport = new SSEServerTransport("/messages", res);
  await server.connect(transport);
});

app.listen(3001, "0.0.0.0");
