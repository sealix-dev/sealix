// Sealix gateway (Cloudflare Worker).
// It forwards end-to-end encrypted requests to Phala's confidential AI enclave and adds the API key.
// It only ever handles ciphertext: requests without E2EE v2 headers are refused.
//
// Bindings
//   KV       RUNS           sessions, daily counters, run records (ciphertext only)
//   secret   PHALA_KEY      Phala Confidential AI API key
//   var      DAILY_RUNS     free runs per wallet per UTC day (default 10)
//   var      MAX_TOKENS     cap on max_tokens per run (default 4000)
//   var      ALLOWED_ORIGIN site origin allowed by CORS (default *)
//   var      UPSTREAM       optional, defaults to https://inference.phala.com/v1
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";

const MODELS = { "z-ai/glm-5.3": "GLM 5.3", "qwen/qwen3.8-27b": "Qwen 3.8 27B", "deepseek/deepseek-v4-flash-0731": "DeepSeek V4 Flash" };
const E2EE = ["x-e2ee-version", "x-client-pub-key", "x-model-pub-key", "x-e2ee-nonce", "x-e2ee-timestamp"];
const SESSION_TTL = 7 * 86400, SIGN_WINDOW = 15 * 60;

const te = new TextEncoder();
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h) => { h = h.replace(/^0x/, ""); const o = new Uint8Array(h.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16); return o; };
const isAddr = (a) => /^0x[0-9a-fA-F]{40}$/.test(a || "");
const today = () => new Date().toISOString().slice(0, 10);

const cors = (env) => ({ "access-control-allow-origin": env.ALLOWED_ORIGIN || "*", "access-control-allow-headers": "authorization,content-type," + E2EE.join(","), "access-control-expose-headers": "x-receipt-id,x-e2ee-applied,x-e2ee-version,x-e2ee-algo,x-runs-left,x-run-id", "access-control-allow-methods": "GET,POST,DELETE,OPTIONS" });
const json = (env, o, s = 200, h = {}) => new Response(JSON.stringify(o), { status: s, headers: { ...cors(env), "content-type": "application/json", ...h } });
const err = (env, s, code, message) => json(env, { error: { code, message } }, s);

export const signInMessage = (wallet, issued, origin) => `Sign in to Sealix\n\nWallet: ${wallet.toLowerCase()}\nIssued: ${issued}\nSite: ${origin}\n\nThis free signature only proves you hold this wallet. It sends no transaction and moves no funds.`;

export function recoverPersonal(message, signature) {
  const m = te.encode(message);
  const h = keccak_256(new Uint8Array([...te.encode("\x19Ethereum Signed Message:\n" + m.length), ...m]));
  const s = unhex(signature);
  if (s.length !== 65) throw new Error("signature must be 65 bytes");
  let v = s[64]; if (v >= 27) v -= 27;
  const sig = secp256k1.Signature.fromCompact(s.slice(0, 64)).addRecoveryBit(v);
  const pub = sig.recoverPublicKey(h).toRawBytes(false);
  return "0x" + hex(keccak_256(pub.slice(1)).slice(12));
}

async function sha256hex(t) { return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(t)))); }
async function session(req, env) {
  const t = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  if (/^slx_[0-9a-f]{48}$/.test(t)) return env.RUNS.get("k:" + (await sha256hex(t)));
  if (!/^[0-9a-f]{64}$/.test(t)) return null;
  return env.RUNS.get("s:" + t);
}
const isKey = (req) => /^Bearer\s+slx_/i.test(req.headers.get("authorization") || "");

// API keys let a wallet's own agents send sealed runs from code. A key is shown once and stored only as a hash.
async function createKey(req, env, wallet) {
  if (isKey(req)) return err(env, 403, "keys", "create keys from a wallet session, not with another key");
  const { name } = await req.json().catch(() => ({}));
  const have = await env.RUNS.list({ prefix: `kl:${wallet}:` });
  if (have.keys.length >= 5) return err(env, 400, "too_many", "a wallet can hold at most 5 keys, delete one first");
  const key = "slx_" + hex(crypto.getRandomValues(new Uint8Array(24))), h = await sha256hex(key), id = h.slice(0, 12);
  const meta = { id, name: String(name || "agent").slice(0, 40), at: Math.floor(Date.now() / 1000), hint: key.slice(0, 8) + "…" + key.slice(-4) };
  await env.RUNS.put("k:" + h, wallet);
  await env.RUNS.put(`kl:${wallet}:${id}`, h, { metadata: meta });
  return json(env, { key, ...meta, note: "copy this key now, it is not shown again" });
}
async function listKeys(env, wallet) { const l = await env.RUNS.list({ prefix: `kl:${wallet}:` }); return l.keys.map((k) => k.metadata).sort((a, b) => b.at - a.at); }
async function deleteKey(req, env, wallet, id) {
  if (isKey(req)) return err(env, 403, "keys", "delete keys from a wallet session");
  const h = await env.RUNS.get(`kl:${wallet}:${id}`);
  if (!h) return err(env, 404, "not_found", "no such key");
  await env.RUNS.delete("k:" + h); await env.RUNS.delete(`kl:${wallet}:${id}`);
  return json(env, { deleted: id });
}

async function signIn(req, env) {
  const { wallet, issued, signature, origin } = await req.json().catch(() => ({}));
  if (!isAddr(wallet)) return err(env, 400, "bad_wallet", "wallet must be a 0x address");
  const age = Math.floor(Date.now() / 1000) - Number(issued);
  if (!(age >= -60 && age <= SIGN_WINDOW)) return err(env, 400, "expired", "sign in again, the message is older than 15 minutes");
  let who;
  try { who = recoverPersonal(signInMessage(wallet, issued, origin || ""), signature || ""); } catch (e) { return err(env, 400, "bad_signature", e.message); }
  if (who !== wallet.toLowerCase()) return err(env, 401, "wrong_wallet", "the signature was made by a different wallet");
  const token = hex(crypto.getRandomValues(new Uint8Array(32)));
  await env.RUNS.put("s:" + token, who, { expirationTtl: SESSION_TTL });
  return json(env, { token, wallet: who, expires_in: SESSION_TTL });
}

async function run(req, env, wallet) {
  if (req.headers.get("x-e2ee-version") !== "2" || E2EE.some((h) => !req.headers.get(h))) return err(env, 400, "e2ee_required", "only end-to-end encrypted (E2EE v2) requests are accepted, so this gateway never sees your text");
  const raw = await req.text();
  if (raw.length > 2_000_000) return err(env, 413, "too_large", "a sealed run can be at most about 1.5 MB");
  let body; try { body = JSON.parse(raw); } catch { return err(env, 400, "bad_json", "body is not JSON"); }
  if (!MODELS[body.model]) return err(env, 400, "model", "model must be one of: " + Object.keys(MODELS).join(", "));
  if (body.stream) return err(env, 400, "stream", "streaming is not offered yet");
  const cap = Number(env.MAX_TOKENS || 4000);
  if (!(Number(body.max_tokens) > 0) || Number(body.max_tokens) > cap) return err(env, 400, "max_tokens", "max_tokens must be between 1 and " + cap);
  const dk = `d:${wallet}:${today()}`, used = Number((await env.RUNS.get(dk)) || 0), limit = Number(env.DAILY_RUNS || 10);
  if (used >= limit) return err(env, 429, "daily_limit", `you have used today's ${limit} free runs, they reset at 00:00 UTC`);
  const headers = { "content-type": "application/json", authorization: "Bearer " + env.PHALA_KEY };
  for (const h of E2EE) headers[h] = req.headers.get(h);
  const up = await fetch((env.UPSTREAM || "https://inference.phala.com/v1") + "/chat/completions", { method: "POST", headers, body: raw });
  const resText = await up.text();
  const out = { ...cors(env), "content-type": up.headers.get("content-type") || "application/json" };
  for (const h of ["x-receipt-id", "x-e2ee-applied", "x-e2ee-version", "x-e2ee-algo"]) { const v = up.headers.get(h); if (v) out[h] = v; }
  if (!up.ok) return new Response(resText, { status: up.status, headers: out });
  await env.RUNS.put(dk, String(used + 1), { expirationTtl: 2 * 86400 });
  const id = Date.now().toString(36) + hex(crypto.getRandomValues(new Uint8Array(4)));
  const rec = { id, at: Math.floor(Date.now() / 1000), model: body.model, receipt_id: out["x-receipt-id"] || null, ctx: { nonce: req.headers.get("x-e2ee-nonce"), ts: Number(req.headers.get("x-e2ee-timestamp")), client_pub: req.headers.get("x-client-pub-key"), model_pub: req.headers.get("x-model-pub-key") }, request: raw, response: resText };
  await env.RUNS.put(`r:${wallet}:${id}`, JSON.stringify(rec), { metadata: { at: rec.at, model: rec.model, receipt_id: rec.receipt_id } });
  out["x-run-id"] = id; out["x-runs-left"] = String(limit - used - 1);
  return new Response(resText, { status: 200, headers: out });
}

async function listRuns(env, wallet) {
  const l = await env.RUNS.list({ prefix: `r:${wallet}:`, limit: 200 });
  return l.keys.map((k) => ({ id: k.name.split(":")[2], ...(k.metadata || {}) })).sort((a, b) => b.at - a.at);
}

async function receipt(env, wallet, id) {
  const rec = await env.RUNS.get(`r:${wallet}:${id}`, "json");
  if (!rec) return err(env, 404, "not_found", "no such run for this wallet");
  if (!rec.receipt_id) return err(env, 404, "no_receipt", "the enclave did not return a receipt id for this run");
  const r = await fetch(`${env.UPSTREAM || "https://inference.phala.com/v1"}/aci/receipts/${encodeURIComponent(rec.receipt_id)}`, { headers: { authorization: "Bearer " + env.PHALA_KEY } });
  return new Response(await r.text(), { status: r.status, headers: { ...cors(env), "content-type": "application/json" } });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), p = url.pathname.replace(/\/+$/, "") || "/";
    if (req.method === "OPTIONS") return new Response(null, { headers: cors(env) });
    try {
      if (req.method === "GET" && (p === "/" || p === "/v1")) return json(env, { name: "sealix gateway", e2ee: "v2 required", models: MODELS, daily_free_runs: Number(env.DAILY_RUNS || 10), max_tokens: Number(env.MAX_TOKENS || 4000), upstream: env.UPSTREAM || "https://inference.phala.com/v1" });
      if (req.method === "GET" && p === "/v1/auth/message") {
        const w = url.searchParams.get("wallet"), issued = Math.floor(Date.now() / 1000), origin = url.searchParams.get("origin") || "";
        if (!isAddr(w)) return err(env, 400, "bad_wallet", "wallet must be a 0x address");
        return json(env, { message: signInMessage(w, issued, origin), issued, origin });
      }
      if (req.method === "POST" && p === "/v1/auth") return signIn(req, env);
      const wallet = await session(req, env);
      if (!wallet) return err(env, 401, "sign_in", "sign in with your wallet first");
      if (req.method === "GET" && p === "/v1/me") { const used = Number((await env.RUNS.get(`d:${wallet}:${today()}`)) || 0), limit = Number(env.DAILY_RUNS || 10); return json(env, { wallet, runs_today: used, runs_left: Math.max(0, limit - used), daily_free_runs: limit }); }
      let m;
      if (req.method === "POST" && p === "/v1/run") return run(req, env, wallet);
      if (req.method === "GET" && p === "/v1/keys") return json(env, { keys: await listKeys(env, wallet) });
      if (req.method === "POST" && p === "/v1/keys") return createKey(req, env, wallet);
      if (req.method === "DELETE" && (m = p.match(/^\/v1\/keys\/([0-9a-f]{12})$/))) return deleteKey(req, env, wallet, m[1]);
      if (req.method === "GET" && p === "/v1/runs") return json(env, { runs: await listRuns(env, wallet) });
      if (req.method === "GET" && (m = p.match(/^\/v1\/runs\/([a-z0-9]+)$/))) { const r = await env.RUNS.get(`r:${wallet}:${m[1]}`, "json"); return r ? json(env, r) : err(env, 404, "not_found", "no such run for this wallet"); }
      if (req.method === "GET" && (m = p.match(/^\/v1\/runs\/([a-z0-9]+)\/receipt$/))) return receipt(env, wallet, m[1]);
      return err(env, 404, "not_found", "unknown route");
    } catch (e) { return err(env, 500, "internal", String(e && e.message || e)); }
  },
};
