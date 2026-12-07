// SDK, CLI and MCP end to end: a mock enclave (attestation with a TDX-shaped quote, sealed answers buffered or streamed,
// ed25519 receipts) behind the real gateway worker, plus a streaming gateway. The live enclave is checked separately (--live).
import http from "node:http";
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, mkdtempSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { x25519, ed25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import * as A from "../sdk/aci.js";
import { Sealix, anchorHash, proofLink, failed } from "../sdk/sealix.js";
import { decode } from "../sdk/prooflink.js";
import W, { signInMessage } from "../gateway/src/worker.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const te = new TextEncoder(); let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : (fail++, console.log("FAIL", m)); };
const listen = (srv) => new Promise((r) => srv.listen(0, "127.0.0.1", () => r(srv.address().port)));

// ---- mock enclave ----
const encPriv = x25519.utils.randomPrivateKey(), encPub = A.hex(x25519.getPublicKey(encPriv));
const sigPriv = ed25519.utils.randomPrivateKey(), sigPub = A.hex(ed25519.getPublicKey(sigPriv));
const keyset = { not_after: Math.floor(Date.now() / 1000) + 86400, receipt_signing_keys: [{ key_id: "rk", algo: "ed25519", public_key: sigPub }], e2ee_public_keys: [{ key_id: "ek", algo: "x25519-aes-256-gcm-hkdf-sha256", public_key: encPub }], tls_public_keys: [], subject: null };
const digest = "sha256:" + A.hex(await A.sha256(A.jcs(keyset)));
let debugBit = 0, seenPlain = [];
async function attestation(nonce) {
  const rd = A.hex(await A.sha256(`{"keyset_digest":"${digest}","nonce":"${nonce}","purpose":"aci.report_data.v1"}`));
  const q = new Uint8Array(700); q[0] = 4; q[4] = 0x81; q[168] = debugBit; q.set(A.unhex(rd), 568);
  return { workload_keyset_digest: digest, attestation: { tee_type: "tdx", workload_keyset: keyset, report_data: rd, evidence: { quote: A.hex(q), app_compose: "{}" }, source_provenance: {} } };
}
const receipts = {}; let n = 0;
const AL = "x25519-aes-256-gcm-hkdf-sha256";
const enclave = http.createServer(async (req, res) => {
  let b = ""; for await (const c of req) b += c;
  const u = new URL(req.url, "http://x");
  if (u.pathname === "/aci/attestation") { res.writeHead(200, { "content-type": "application/json" }); return res.end(JSON.stringify(await attestation(u.searchParams.get("nonce")))); }
  if (u.pathname.startsWith("/aci/receipts/")) { const r = receipts[u.pathname.split("/").pop()]; res.writeHead(r ? 200 : 404, { "content-type": "application/json" }); return res.end(JSON.stringify(r || {})); }
  const body = JSON.parse(b), h = req.headers, nonce = h["x-e2ee-nonce"], ts = Number(h["x-e2ee-timestamp"]);
  const plain = JSON.parse(b);
  for (let i = 0; i < body.messages.length; i++) plain.messages[i].content = await A.openField({ x25519 }, encPriv, body.messages[i].content, { purpose: "aci.e2ee.request.v2", algo: AL, model: body.model, field: `messages.${i}.content`, nonce, ts });
  seenPlain.push(plain);
  const answer = "I read: " + plain.messages[plain.messages.length - 1].content.slice(0, 60);
  const id = "chat-" + ++n; let resText;
  if (body.stream) {
    const parts = [answer.slice(0, 5), answer.slice(5)], ev = [];
    for (const p of parts) ev.push("data: " + JSON.stringify({ id, choices: [{ index: 0, delta: { content: await A.sealField({ x25519 }, h["x-client-pub-key"], p, { purpose: "aci.e2ee.response.v2", algo: AL, model: body.model, id, field: "choices.0.delta.content", nonce, ts }) } }] }));
    ev.push("data: " + JSON.stringify({ id, choices: [{ index: 0, delta: {}, finish_reason: "stop" }] }), "data: [DONE]");
    resText = ev.join("\n\n") + "\n\n";
  } else {
    resText = JSON.stringify({ id, object: "chat.completion", choices: [{ index: 0, finish_reason: "stop", message: { role: "assistant", content: await A.sealField({ x25519 }, h["x-client-pub-key"], answer, { purpose: "aci.e2ee.response.v2", algo: AL, model: body.model, id, field: "choices.0.message.content", nonce, ts }) } }] });
  }
  const rid = "rcpt-" + n;
  const rc = { api_version: "aci/1", receipt_id: rid, workload_keyset_digest: digest, model: body.model, event_log: [{ type: "request.received", body_hash: "sha256:" + A.hex(await A.sha256(JSON.stringify(plain))) }, { type: "upstream.verified", result: "verified", required: true, model_id: body.model }, { type: "response.returned", body_hash: "sha256:" + A.hex(await A.sha256(resText)) }], key_id: "rk" };
  rc.signature = A.hex(ed25519.sign(te.encode(A.jcs(rc)), sigPriv)); receipts[rid] = rc;
  res.writeHead(200, { "content-type": body.stream ? "text/event-stream" : "application/json", "x-receipt-id": rid, "x-e2ee-applied": "true" }); res.end(resText);
});
const EP = await listen(enclave), ENC = `http://127.0.0.1:${EP}`;

// ---- the real gateway worker (buffered only) behind a local HTTP server ----
const store = new Map();
const KV = { delete: async (k) => store.delete(k), get: async (k, t) => { const v = store.get(k); return v == null ? null : t === "json" ? JSON.parse(v.v) : v.v; }, put: async (k, v, o = {}) => store.set(k, { v, m: o.metadata }), list: async ({ prefix }) => ({ keys: [...store].filter(([k]) => k.startsWith(prefix)).map(([name, v]) => ({ name, metadata: v.m })) }) };
const env = { RUNS: KV, PHALA_KEY: "test-upstream-key", UPSTREAM: ENC, DAILY_RUNS: "20" };
let gwBodies = [];
const toNode = (fn) => http.createServer(async (req, res) => {
  let b = ""; for await (const c of req) b += c;
  if (req.url === "/v1/run") gwBodies.push(b);
  const r = await fn(new Request("http://gw" + req.url, { method: req.method, headers: req.headers, body: ["GET", "HEAD"].includes(req.method) ? undefined : b }));
  const h = {}; r.headers.forEach((v, k) => (h[k] = v)); res.writeHead(r.status, h); res.end(Buffer.from(await r.arrayBuffer()));
});
const GP = await listen(toNode((r) => W.fetch(r, env))), GW = `http://127.0.0.1:${GP}`;
// a streaming gateway: the same worker with streaming allowed, as the live gateway does
const src = readFileSync(join(HERE, "../gateway/src/worker.js"), "utf8");
const line = '  if (body.stream) return err(env, 400, "stream", "streaming is not offered yet");\n';
ok(src.includes(line), "worker has the stream line");
writeFileSync(join(HERE, "../gateway/src/.worker-stream.test.js"), src.replace(line, ""));
const W2 = (await import("../gateway/src/.worker-stream.test.js")).default;
const GP2 = await listen(toNode((r) => W2.fetch(r, env))), GW2 = `http://127.0.0.1:${GP2}`;

// ---- a wallet signs in and makes an slx_ key ----
const wk = secp256k1.utils.randomPrivateKey(), wallet = "0x" + A.hex(keccak_256(secp256k1.getPublicKey(wk, false).slice(1)).slice(12));
const msg = await (await fetch(`${GW}/v1/auth/message?wallet=${wallet}&origin=https://sealix.dev`)).json();
const personal = (m) => { const b = te.encode(m); return keccak_256(new Uint8Array([...te.encode("\x19Ethereum Signed Message:\n" + b.length), ...b])); };
const sg = secp256k1.sign(personal(signInMessage(wallet, msg.issued, "https://sealix.dev")), wk);
const auth = await (await fetch(GW + "/v1/auth", { method: "POST", body: JSON.stringify({ wallet, issued: msg.issued, signature: A.hex(sg.toCompactRawBytes()) + (27 + sg.recovery).toString(16), origin: "https://sealix.dev" }) })).json();
const made = await (await fetch(GW + "/v1/keys", { method: "POST", headers: { authorization: "Bearer " + auth.token, "content-type": "application/json" }, body: JSON.stringify({ name: "sdk test" }) })).json();
const KEY = made.key; ok(/^slx_[0-9a-f]{48}$/.test(KEY), "api key made");

// ---- SDK ----
ok((() => { try { new Sealix({ apiKey: "nope" }); return false; } catch (e) { return e.code === "bad_key"; } })(), "bad key format refused");
const sx = new Sealix({ apiKey: KEY, gateway: GW, enclave: ENC });
ok(!JSON.stringify(sx).includes(KEY) && !Object.keys(sx).includes("apiKey"), "key not enumerable or serialised");
const att = await sx.attest({ fresh: true });
ok(att.ok && failed(att.checks).length === 0, "attestation passes " + JSON.stringify(failed(att.checks)));
ok(Object.keys(await sx.models()).includes("z-ai/glm-5.3"), "models from gateway");

const SECRET = "Q3 salary bands: L5 210k, L6 260k";
gwBodies = [];
const r1 = await sx.sealedRun({ task: SECRET, system: "Summarise privately.", model: "z-ai/glm-5.3", maxTokens: 300 });
ok(r1.answer === "I read: " + SECRET, "answer opened (buffered fallback): " + r1.answer);
ok(gwBodies.length === 2 && gwBodies.every((b) => !b.includes("salary") && !b.includes("Summarise")), "gateway only saw ciphertext (stream refused, then buffered)");
ok(seenPlain.at(-1).messages[0].content === "Summarise privately." && seenPlain.at(-1).messages[1].content === SECRET, "enclave got system + task");
ok(r1.verified && r1.receipt.receipt_id === r1.receiptId, "receipt verified " + JSON.stringify(failed(r1.checks)));
ok(r1.runsLeft === 19 && r1.runId, "run id and runs left");
// tampered receipt / wrong body fails
const bad = { ...r1.receipt, model: "other" };
ok(!(await sx.verify(bad, { sent: r1.sent, received: r1.received })).ok, "edited receipt fails");
ok(!(await sx.verify(r1.receipt, { sent: r1.sent, received: r1.received + " " })).ok, "different response fails");
// reopen with the key
const re = await sx.open(r1.runId, r1.key);
ok(re.answer === r1.answer, "reopened from stored ciphertext");
ok((await sx.runs()).some((x) => x.id === r1.runId), "runs lists it");
ok((await sx.me()).runs_today === 1, "me counts runs");
// ledger + proof link helpers
const h = await anchorHash(r1.receipt);
const expect = A.hex(await A.sha256("sealix.anchor/v1\n" + A.jcs(r1.receipt)));
ok(h === expect && h.length === 64, "anchor hash matches the ledger's formula");
const link = await proofLink(r1.receipt);
ok(link.startsWith("https://sealix.dev/proof/#r") && JSON.stringify(await decode(link.split("#")[1])) === JSON.stringify(r1.receipt), "proof link round trip");
ok(!link.includes("salary"), "proof link has no task");

// streaming gateway
const sx2 = new Sealix({ apiKey: KEY, gateway: GW2, enclave: ENC });
const r2 = await sx2.sealedRun({ task: "stream me", model: "z-ai/glm-5.3" });
ok(r2.answer === "I read: stream me" && r2.received.startsWith("data:"), "streamed answer opened");
ok(r2.verified, "streamed receipt verified " + JSON.stringify(failed(r2.checks)));

// enclave in debug mode: nothing is sent
debugBit = 1; gwBodies = [];
try { await new Sealix({ apiKey: KEY, gateway: GW, enclave: ENC }).run({ task: "x", model: "z-ai/glm-5.3" }); ok(false, "debug enclave should block"); }
catch (e) { ok(e.code === "attestation" && gwBodies.length === 0, "debug enclave blocks, nothing sent"); }
debugBit = 0;
// wrong key → gateway 401
try { await new Sealix({ apiKey: "slx_" + "0".repeat(48), gateway: GW, enclave: ENC }).me(); ok(false, "bad key"); } catch (e) { ok(e.status === 401 && e.code === "sign_in", "unknown key refused"); }
// no key
try { await new Sealix({ gateway: GW, enclave: ENC }).runs(); ok(false, "no key"); } catch (e) { ok(e.code === "no_key", "no key"); }

// ---- CLI ----
const run = (args, extra = {}) => new Promise((res) => { const p = spawn(process.execPath, [join(HERE, "../sdk/cli.js"), ...args], { env: { ...process.env, SEALIX_API_KEY: KEY, SEALIX_GATEWAY: GW, SEALIX_ENCLAVE: ENC, ...extra } }); let o = "", e = ""; p.stdout.on("data", (d) => (o += d)); p.stderr.on("data", (d) => (e += d)); p.on("close", (code) => res({ code, o, e })); });
const dir = mkdtempSync(join(tmpdir(), "slx-"));
writeFileSync(join(dir, "notes.txt"), "term sheet: 8M at 40M pre");
let c = await run(["run", "summarise", "--file", join(dir, "notes.txt"), "--model", "z-ai/glm-5.3", "--save-key", join(dir, "k")]);
ok(c.code === 0 && c.o.includes("I read: summarise") && c.e.includes("Receipt checks passed") && c.e.includes("Proof link: https://sealix.dev/proof/#r"), "cli run " + c.e);
ok(!c.o.includes(KEY) && !c.e.includes(KEY), "cli never prints the key");
const rid = /run (\S+)/.exec(c.e)[1];
c = await run(["open", rid, "--key-file", join(dir, "k")]); ok(c.code === 0 && c.o.includes("I read: summarise"), "cli open");
c = await run(["verify", rid]); ok(c.code === 0 && c.o.includes("Receipt checks passed") && /Anchor hash: [0-9a-f]{64}/.test(c.o), "cli verify");
c = await run(["run", "x", "--model", "z-ai/glm-5.3", "--json"]); const j = JSON.parse(c.o); ok(j.verified && j.answer === "I read: x" && j.anchor_hash.length === 64, "cli json");
c = await run(["attest"]); ok(c.code === 0 && c.o.includes("Enclave checks passed"), "cli attest");
c = await run(["me"], { SEALIX_API_KEY: "" }); ok(c.code === 1 && c.e.includes("API key"), "cli without key");

// ---- MCP ----
const mcp = spawn(process.execPath, [join(HERE, "../sdk/mcp.js")], { env: { ...process.env, SEALIX_API_KEY: KEY, SEALIX_GATEWAY: GW, SEALIX_ENCLAVE: ENC } });
let mbuf = ""; const waiting = new Map();
mcp.stdout.on("data", (d) => { mbuf += d; let i; while ((i = mbuf.indexOf("\n")) >= 0) { const m = JSON.parse(mbuf.slice(0, i)); mbuf = mbuf.slice(i + 1); waiting.get(m.id)?.(m); } });
let mid = 0; const rpc = (method, params) => new Promise((r) => { const id = ++mid; waiting.set(id, r); mcp.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n"); });
const init = await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } });
ok(init.result.serverInfo.name === "sealix", "mcp init");
mcp.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
const tl = await rpc("tools/list", {}); ok(tl.result.tools.map((t) => t.name).join() === "sealix_attest,sealix_models,sealix_run,sealix_verify,sealix_runs,sealix_me,offrouter_attest,offrouter_models,offrouter_run", "mcp tools");
let t = await rpc("tools/call", { name: "sealix_run", arguments: { task: "private memo", file: join(dir, "notes.txt"), model: "z-ai/glm-5.3" } });
const txt = t.result.content[0].text; ok(!t.result.isError && txt.includes("I read: private memo") && txt.includes("Receipt checks passed"), "mcp run " + txt);
ok(!txt.includes(KEY), "mcp never returns the key");
const mrid = /run (\S+)/.exec(txt)[1];
t = await rpc("tools/call", { name: "sealix_verify", arguments: { run_id: mrid } }); ok(t.result.content[0].text.includes("Receipt checks passed"), "mcp verify");
t = await rpc("tools/call", { name: "sealix_attest", arguments: {} }); ok(t.result.content[0].text.startsWith("Enclave checks passed"), "mcp attest");
t = await rpc("tools/call", { name: "sealix_me", arguments: {} }); ok(/runs today \d+/.test(t.result.content[0].text), "mcp me");
t = await rpc("tools/call", { name: "nope", arguments: {} }); ok(t.result.isError, "mcp unknown tool is an error result");
mcp.kill();

// ---- live enclave (read-only): attestation from the real enclave ----
if (process.argv.includes("--live")) {
  const live = await new Sealix().attest({ fresh: true });
  ok(live.ok, "live enclave attestation " + JSON.stringify(failed(live.checks)));
  console.log("live enclave:", live.ok ? "checks passed" : "FAILED");
}
unlinkSync(join(HERE, "../gateway/src/.worker-stream.test.js")); enclave.close(); process.exitCode = fail ? 1 : 0;
console.log(`sdk: ${pass} passed, ${fail} failed`);
setTimeout(() => process.exit(process.exitCode), 50);
