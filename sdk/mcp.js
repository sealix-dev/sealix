#!/usr/bin/env node
// sealix-mcp: Sealix as tools for any MCP client (stdio, newline-delimited JSON-RPC 2.0). No extra dependencies.
// Text is sealed on this machine to the attested enclave; the answer is opened on this machine and handed to your agent.
// The API key comes from SEALIX_API_KEY (and OFFROUTER_API_KEY for the offrouter_ tools) and is never returned in any tool result.
import { readFileSync, statSync } from "node:fs";
import { Sealix, OffRouter, VERSION, proofLink, anchorHash, findAnchor } from "./sealix.js";

const MAX_FILE = 1_000_000;
const sx = new Sealix({ apiKey: process.env.SEALIX_API_KEY || undefined, gateway: process.env.SEALIX_GATEWAY || undefined, enclave: process.env.SEALIX_ENCLAVE || undefined });
const or = new OffRouter({ apiKey: process.env.OFFROUTER_API_KEY || undefined, base: process.env.OFFROUTER_BASE || undefined });
const lastRuns = new Map(); // run id -> { sent, received }, so verify can bind the receipt to the exact run

const TOOLS = [
  { name: "sealix_attest", description: "Check the Sealix enclave right now with a fresh random challenge: key fingerprint, freshness, Intel TDX quote, debug mode off, key expiry. No API key needed.", inputSchema: { type: "object", properties: {} } },
  { name: "sealix_models", description: "List the models the Sealix gateway offers.", inputSchema: { type: "object", properties: {} } },
  { name: "sealix_run", description: "Run a private task inside the Sealix enclave. The task (and optional file text and instructions) is sealed on this machine to the attested enclave key; the gateway only sees ciphertext; the answer is opened here. Returns the answer and the checked enclave receipt.", inputSchema: { type: "object", properties: { task: { type: "string", description: "What to do" }, file: { type: "string", description: "Optional path of a local text file to add to the task (up to 1 MB), sealed with it" }, system: { type: "string", description: "Optional instructions, sealed too" }, model: { type: "string", description: "Model id from sealix_models; default: the gateway's first" }, max_tokens: { type: "integer", minimum: 1, maximum: 4000 } }, required: ["task"] } },
  { name: "sealix_verify", description: "Fetch and check the enclave receipt of a run: ed25519 signature by the attested key, request and response hashes, verified confidential hardware. Also gives a shareable proof link and its Robinhood Chain anchor if one exists.", inputSchema: { type: "object", properties: { run_id: { type: "string" }, find_anchor: { type: "boolean", description: "Also look the receipt up on Robinhood Chain (slower)" } }, required: ["run_id"] } },
  { name: "sealix_runs", description: "List your past runs (ids, models, receipt ids). The gateway only stores ciphertext.", inputSchema: { type: "object", properties: {} } },
  { name: "sealix_me", description: "Runs used and left today for this API key's wallet.", inputSchema: { type: "object", properties: {} } },
  { name: "offrouter_attest", description: "Bring your own OffRouter key: check OffRouter's enclave right now with a fresh random challenge, with the same checks Sealix uses. No key needed.", inputSchema: { type: "object", properties: {} } },
  { name: "offrouter_models", description: "List the OffRouter models that take sealed messages, with each one's enclave name.", inputSchema: { type: "object", properties: {} } },
  { name: "offrouter_run", description: "Run a private task through OffRouter, paid with your own OffRouter key (OFFROUTER_API_KEY), or the free demo without one. The task is sealed on this machine to OffRouter's attested enclave key after its proof is checked; the answer is opened here.", inputSchema: { type: "object", properties: { task: { type: "string" }, file: { type: "string", description: "Optional local text file to add (up to 1 MB), sealed with it" }, system: { type: "string" }, model: { type: "string", description: "Model id from offrouter_models; default: the first sealed model (or the demo's)" }, max_tokens: { type: "integer", minimum: 1, maximum: 4000 } }, required: ["task"] } },
];

const mark = (c) => (c.ok === true ? "✓" : c.ok === false ? "✕" : "·");
const lines = (checks) => checks.map((c) => `${mark(c)} ${c.label}${c.detail ? " (" + c.detail + ")" : ""}`).join("\n");

async function call(name, a = {}) {
  if (name === "sealix_attest") { const r = await sx.attest({ fresh: true }); return (r.ok ? "Enclave checks passed" : "Enclave checks FAILED") + "\n" + lines(r.checks); }
  if (name === "sealix_models") return Object.entries(await sx.models()).map(([id, n]) => `${id}: ${n}`).join("\n");
  if (name === "sealix_me") { const m = await sx.me(); return `wallet ${m.wallet}, runs today ${m.runs_today}, left ${m.runs_left}`; }
  if (name === "sealix_runs") { const rs = await sx.runs(); return rs.length ? rs.map((r) => `${r.id} · ${new Date(r.at * 1000).toISOString().slice(0, 16)}Z · ${r.model} · ${r.receipt_id || "no receipt"}`).join("\n") : "No runs yet."; }
  if (name === "sealix_run") {
    let task = String(a.task || "");
    if (a.file) { const st = statSync(a.file); if (st.size > MAX_FILE) throw new Error("the file is larger than 1 MB"); task += `\n\n--- ${a.file} ---\n` + readFileSync(a.file, "utf8"); }
    const res = await sx.sealedRun({ task, system: a.system, model: a.model, maxTokens: a.max_tokens || 1500 });
    lastRuns.set(res.runId, { sent: res.sent, received: res.received });
    const link = res.receipt ? await proofLink(res.receipt) : "none";
    return `${res.answer || res.reasoning || "(empty answer)"}\n\n---\nrun ${res.runId} · ${res.model}${res.runsLeft != null ? " · " + res.runsLeft + " runs left today" : ""}\n${res.verified ? "Receipt checks passed" : "Receipt checks FAILED"}\n${lines(res.checks)}\nProof link: ${link}`;
  }
  if (name === "sealix_verify") {
    const rc = await sx.receipt(String(a.run_id || ""));
    const b = lastRuns.get(a.run_id) || {};
    let received = b.received ?? null; if (received == null) { try { received = (await sx.getRun(a.run_id)).response; } catch {} }
    const v = await sx.verify(rc, { sent: b.sent ?? null, received });
    let out = `${v.ok ? "Receipt checks passed" : "Receipt checks FAILED"}\n${lines(v.checks)}\nProof link: ${await proofLink(rc)}\nAnchor hash: ${await anchorHash(rc)}`;
    if (a.find_anchor) { const f = await findAnchor(rc); out += f.tx ? `\nAnchored on Robinhood Chain: tx ${f.tx}, block ${f.block}, by ${f.from}` : "\nNot anchored on Robinhood Chain yet (anchor it from sealix.dev/app, Receipts)."; }
    return out;
  }
  if (name === "offrouter_attest") { const r = await or.attest({ fresh: true }); return (r.ok ? "OffRouter enclave checks passed" : "OffRouter enclave checks FAILED") + "\n" + lines(r.checks); }
  if (name === "offrouter_models") return (await or.sealedModels()).map((m) => `${m.id} (enclave name ${m.e2ee.model})`).join("\n") || "No sealed models listed.";
  if (name === "offrouter_run") {
    let task = String(a.task || "");
    if (a.file) { const st = statSync(a.file); if (st.size > MAX_FILE) throw new Error("the file is larger than 1 MB"); task += `\n\n--- ${a.file} ---\n` + readFileSync(a.file, "utf8"); }
    const r = await or.run({ task, system: a.system, model: a.model, maxTokens: a.max_tokens || 1500 });
    const paid = r.paidWith === "demo" ? "free demo" + (r.demoRemaining != null ? `, ${r.demoRemaining} left today` : "") : r.chargeUsd != null ? "$" + r.chargeUsd : "paid with your key";
    return `${r.answer || r.reasoning || "(empty answer)"}\n\n---\nsealed through OffRouter · ${r.model} · ${paid}\n✓ enclave proof checked before sending\n✓ answer opened on this machine${r.receiptUrl ? "\nReceipt: " + r.receiptUrl : ""}`;
  }
  throw new Error("unknown tool " + name);
}

const send = (o) => process.stdout.write(JSON.stringify(o) + "\n");
async function handle(m) {
  const { id, method, params = {} } = m;
  if (method === "initialize") return send({ jsonrpc: "2.0", id, result: { protocolVersion: params.protocolVersion || "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "sealix", version: VERSION } } });
  if (method === "tools/list") return send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
  if (method === "tools/call") {
    try { return send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: await call(params.name, params.arguments) }] } }); }
    catch (e) { const t = "Error: " + (e.message || e) + (e.checks ? "\n" + lines(e.checks) : ""); return send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: t }], isError: true } }); }
  }
  if (method === "ping") return send({ jsonrpc: "2.0", id, result: {} });
  if (id !== undefined && !method?.startsWith("notifications/")) send({ jsonrpc: "2.0", id, error: { code: -32601, message: "method not found: " + method } });
}
let buf = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (d) => { buf += d; let i; while ((i = buf.indexOf("\n")) >= 0) { const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1); if (!line) continue; let m; try { m = JSON.parse(line); } catch { send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }); continue; } handle(m); } });
