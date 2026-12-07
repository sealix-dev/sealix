// Bring your own OffRouter key: SDK, CLI and MCP against a mock OffRouter (attestation, /v1/models with e2ee names,
// key-paid buffered answers, the free demo's stream with gateway notes). Checks that nothing leaves unsealed,
// that every sealed field is bound to the model's enclave name, and that the key never shows up in output.
import http from "node:http";
import { spawn } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { x25519 } from "@noble/curves/ed25519";
import * as A from "../sdk/aci.js";
import { OffRouter, sseChunks } from "../sdk/offrouter.js";

const HERE = dirname(fileURLToPath(import.meta.url));
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : (fail++, console.log("FAIL", m)); };
const AL = "x25519-aes-256-gcm-hkdf-sha256";
const KEY = "off_sk_test_" + "a".repeat(32);

const encPriv = x25519.utils.randomPrivateKey(), encPub = A.hex(x25519.getPublicKey(encPriv));
const keyset = { not_after: Math.floor(Date.now() / 1000) + 86400, receipt_signing_keys: [], e2ee_public_keys: [{ key_id: "ek", algo: AL, public_key: encPub }], tls_public_keys: [], subject: null };
const digest = "sha256:" + A.hex(await A.sha256(A.jcs(keyset)));
const MODELS = [{ id: "open/model-a", e2ee: { version: "2", model: "enclave/model-a" } }, { id: "open/locked", e2ee: { version: "2", model: "open/locked" } }, { id: "open/model-b", e2ee: { version: "2", model: "enclave/model-b" } }, { id: "plain/no-e2ee" }, { id: "img/x", type: "image", e2ee: { version: "2", model: "x" } }];
let debugBit = 0, applied = true, wires = [], seen = [], answerModel = null, chats = 0;

async function attestation(nonce) {
  const rd = A.hex(await A.sha256(`{"keyset_digest":"${digest}","nonce":"${nonce}","purpose":"aci.report_data.v1"}`));
  const q = new Uint8Array(700); q[0] = 4; q[4] = 0x81; q[168] = debugBit; q.set(A.unhex(rd), 568);
  return { workload_keyset_digest: digest, attestation: { tee_type: "tdx", workload_keyset: keyset, report_data: rd, evidence: { quote: A.hex(q), app_compose: "{}" }, source_provenance: {} } };
}
const json = (res, code, o, h = {}) => { res.writeHead(code, { "content-type": "application/json", ...h }); res.end(JSON.stringify(o)); };
const srv = http.createServer(async (req, res) => {
  let b = ""; for await (const c of req) b += c;
  const u = new URL(req.url, "http://x");
  if (u.pathname === "/v1/private/attestation") return json(res, 200, await attestation(u.searchParams.get("nonce")));
  if (u.pathname === "/v1/models") return json(res, 200, { data: MODELS });
  if (u.pathname === "/v1/demo") return json(res, 200, { models: ["open/locked", "open/model-b"], remaining: 4, daily_per_ip: 5, max_tokens: 512, resets_at: "tomorrow" });
  const demo = u.pathname === "/v1/demo/chat";
  if (!demo && u.pathname !== "/v1/chat/completions") return json(res, 404, { error: { message: "no" } });
  if (!demo && req.headers.authorization !== "Bearer " + KEY) return json(res, 401, { error: { code: "invalid_key", message: "Invalid API key" } });
  chats++; wires.push(b);
  if (JSON.parse(b).model === "open/locked") return json(res, 400, { error: { message: "Locked is not end-to-end encrypted yet. Send the messages without encryption." } });
  const body = JSON.parse(b), h = req.headers, nonce = h["x-e2ee-nonce"], ts = Number(h["x-e2ee-timestamp"]);
  const ename = MODELS.find((m) => m.id === body.model)?.e2ee?.model;
  const plain = [];
  try {
    for (let i = 0; i < body.messages.length; i++) plain.push(await A.openField({ x25519 }, encPriv, body.messages[i].content, { purpose: "aci.e2ee.request.v2", algo: AL, model: ename, field: `messages.${i}.content`, nonce, ts }));
  } catch { return json(res, 400, { error: { code: "e2ee_rejected", message: "could not decrypt" } }); }
  seen.push({ demo, body, plain });
  const answer = "Read privately: " + plain[plain.length - 1].slice(0, 40), id = "c" + chats, am = answerModel || ename;
  const seal = (t, field) => A.sealField({ x25519 }, h["x-client-pub-key"], t, { purpose: "aci.e2ee.response.v2", algo: AL, model: am, id, field, nonce, ts });
  const hd = { "x-offrouter-receipt-url": "https://offrouter.org/r/" + id, "x-offrouter-private-mode": "e2ee" };
  if (applied) hd["x-e2ee-applied"] = "true";
  if (demo) {
    const ev = ['event: offrouter.forwarded\ndata: {"note":"gateway"}'];
    for (const p of [answer.slice(0, 6), answer.slice(6)]) ev.push("data: " + JSON.stringify({ id, choices: [{ index: 0, delta: { content: await seal(p, "choices.0.delta.content") } }] }));
    ev.push("data: " + JSON.stringify({ id, choices: [{ index: 0, delta: {}, finish_reason: "stop" }] }), "data: [DONE]");
    res.writeHead(200, { "content-type": "text/event-stream", "x-offrouter-demo-remaining": "3", ...hd }); return res.end(ev.join("\n\n") + "\n\n");
  }
  return json(res, 200, { id, choices: [{ index: 0, finish_reason: "stop", message: { role: "assistant", content: await seal(answer, "choices.0.message.content") } }], usage: { prompt_tokens: 9, completion_tokens: 5 } }, { "x-offrouter-charge-usd": "0.00012", ...hd });
});
const port = await new Promise((r) => srv.listen(0, "127.0.0.1", () => r(srv.address().port))), BASE = `http://127.0.0.1:${port}`;
const reset = () => { debugBit = 0; applied = true; answerModel = null; };

// ---- SDK ----
ok(sseChunks('event: offrouter.stored\ndata: {"a":1}\n\ndata: {"b":2}\n\ndata: [DONE]').length === 1, "sse skips gateway notes");
let threw = null; try { new OffRouter({ apiKey: "sk-wrong" }); } catch (e) { threw = e; } ok(threw?.code === "bad_key", "rejects a non off_sk_ key");
const or = new OffRouter({ apiKey: KEY, base: BASE });
ok(!JSON.stringify(or).includes(KEY) && !Object.keys(or).includes("apiKey"), "key is not enumerable");
const att = await or.attest({ fresh: true }); ok(att.ok, "attest passes " + JSON.stringify(att.checks.filter((c) => c.ok === false)));
ok((await or.sealedModels()).map((m) => m.id).join() === "open/model-a,open/locked,open/model-b", "sealed models only");

const SECRET = "Board notes: merger with Northwind closes in May";
const r1 = await or.run({ task: SECRET, system: "Be brief.", model: "open/model-a", maxTokens: 200 });
ok(r1.answer === "Read privately: " + SECRET.slice(0, 40), "key run answer " + r1.answer);
ok(!wires.at(-1).includes("Northwind") && !wires.at(-1).includes("Be brief"), "nothing in the clear on the wire");
ok(seen.at(-1).plain[0] === "Be brief." && seen.at(-1).plain[1] === SECRET, "enclave opened both messages with its own name");
ok(seen.at(-1).body.max_tokens === 200 && seen.at(-1).body.model === "open/model-a", "model id and max_tokens sent");
ok(r1.enclaveModel === "enclave/model-a" && r1.chargeUsd === 0.00012 && r1.receiptUrl === "https://offrouter.org/r/c1" && r1.paidWith === "key", "run metadata");
const r0 = await or.run({ task: "default model" }); ok(r0.model === "open/model-a", "default is the first sealed model");

// free demo: no key, stream with gateway notes, demo's model
const dm = new OffRouter({ base: BASE });
const r2 = await dm.run({ task: "hello from the demo" });
ok(r2.answer === "Read privately: hello from the demo" && r2.model === "open/model-b" && r2.paidWith === "demo" && r2.demoRemaining === 3, "demo run " + JSON.stringify(r2));
ok(seen.at(-1).demo && seen.at(-1).body.max_tokens === undefined, "demo path, no max_tokens");
ok(!wires.at(-2).includes("hello from the demo"), "the skipped model only saw ciphertext");
threw = null; try { await dm.run({ task: "x", model: "open/locked" }); } catch (e) { threw = e; } ok(/not end-to-end encrypted/.test(threw?.message), "a model asked for by name is not swapped");

// refusals
const before = chats;
threw = null; try { await or.run({ task: "x", model: "plain/no-e2ee" }); } catch (e) { threw = e; } ok(threw?.code === "e2ee_unsupported", "model without e2ee refused");
debugBit = 1; const or2 = new OffRouter({ apiKey: KEY, base: BASE });
threw = null; try { await or2.run({ task: "secret in debug" }); } catch (e) { threw = e; } ok(threw?.code === "attestation", "debug enclave: nothing sent");
ok(chats === before, "no chat call was made for refused runs"); reset();
applied = false; threw = null; try { await or.run({ task: "not applied" }); } catch (e) { threw = e; } ok(threw?.code === "e2ee_not_applied", "answer not marked encrypted is not read"); reset();
answerModel = "enclave/other"; threw = null; try { await or.run({ task: "wrong binding" }); } catch (e) { threw = e; } ok(threw?.code === "e2ee_open", "answer bound to another model does not open"); reset();
const bad = new OffRouter({ apiKey: "off_sk_wrong", base: BASE });
threw = null; try { await bad.run({ task: "x" }); } catch (e) { threw = e; } ok(threw?.status === 401 && threw.message === "Invalid API key", "wrong key: 401");

// ---- CLI ----
const cli = (args, extra = {}) => new Promise((res) => { const p = spawn(process.execPath, [join(HERE, "../sdk/cli.js"), ...args], { env: { ...process.env, OFFROUTER_API_KEY: KEY, OFFROUTER_BASE: BASE, ...extra } }); let o = "", e = ""; p.stdout.on("data", (d) => (o += d)); p.stderr.on("data", (d) => (e += d)); p.on("close", (code) => res({ code, o, e })); });
let c = await cli(["offrouter", "attest"]); ok(c.code === 0 && c.o.startsWith("OffRouter enclave checks passed"), "cli attest " + c.e);
c = await cli(["offrouter", "models"]); ok(c.o.includes("open/model-a  (enclave name enclave/model-a)") && !c.o.includes("plain/no-e2ee"), "cli models");
c = await cli(["offrouter", "run", "private plan", "--model", "open/model-b"]);
ok(c.code === 0 && c.o.trim() === "Read privately: private plan" && c.e.includes("$0.00012") && c.e.includes("Receipt: https://offrouter.org/r/"), "cli run " + c.o + c.e);
ok(!(c.o + c.e).includes(KEY), "cli never prints the key");
c = await cli(["offrouter", "run", "demo please", "--json"], { OFFROUTER_API_KEY: "" }); const j = JSON.parse(c.o);
ok(j.paid_with === "demo" && j.answer === "Read privately: demo please" && j.demo_remaining === 3, "cli demo json");
c = await cli(["offrouter", "demo"], { OFFROUTER_API_KEY: "" }); ok(c.o.includes("4 of 5 calls left"), "cli demo info");
c = await cli(["offrouter", "nope"]); ok(c.code === 1 && c.e.includes("usage"), "cli usage");

// ---- MCP ----
const mcp = spawn(process.execPath, [join(HERE, "../sdk/mcp.js")], { env: { ...process.env, OFFROUTER_API_KEY: KEY, OFFROUTER_BASE: BASE } });
let mbuf = ""; const waiting = new Map();
mcp.stdout.on("data", (d) => { mbuf += d; let i; while ((i = mbuf.indexOf("\n")) >= 0) { const m = JSON.parse(mbuf.slice(0, i)); mbuf = mbuf.slice(i + 1); waiting.get(m.id)?.(m); } });
let mid = 0; const rpc = (method, params) => new Promise((r) => { const id = ++mid; waiting.set(id, r); mcp.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n"); });
await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } });
let t = await rpc("tools/call", { name: "offrouter_run", arguments: { task: "mcp secret task", model: "open/model-a" } });
const txt = t.result.content[0].text;
ok(!t.result.isError && txt.startsWith("Read privately: mcp secret task") && txt.includes("sealed through OffRouter"), "mcp run " + txt);
ok(!txt.includes(KEY), "mcp never returns the key");
t = await rpc("tools/call", { name: "offrouter_attest", arguments: {} }); ok(t.result.content[0].text.startsWith("OffRouter enclave checks passed"), "mcp attest");
t = await rpc("tools/call", { name: "offrouter_models", arguments: {} }); ok(t.result.content[0].text.includes("open/model-b (enclave name enclave/model-b)"), "mcp models");
mcp.kill();

srv.close(); process.exitCode = fail ? 1 : 0;
console.log(`offrouter: ${pass} passed, ${fail} failed`);
setTimeout(() => process.exit(process.exitCode), 50);
