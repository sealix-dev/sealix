// Bring your own OffRouter key: send sealed runs through OffRouter (offrouter.org) with the same
// checks Sealix uses. The task is sealed on this machine to the enclave's attested key; OffRouter only
// ever sees ciphertext and is paid with your own off_sk_ key. With no key, it uses OffRouter's free demo.
//
//   1. Fetch OffRouter's attestation (GET /v1/private/attestation) with a fresh challenge and check it.
//   2. Read the model's enclave name (e2ee.model in GET /v1/models): every sealed field is bound to it.
//   3. Seal each message (E2EE v2), POST it to /v1/chat/completions (or /v1/demo/chat with no key).
//   4. Refuse to read an answer the enclave did not mark as encrypted (x-e2ee-applied), then open it here.
//
// Your OffRouter key is read from what you pass in; it is never logged, printed or sent anywhere but offrouter.org.
import { x25519, ed25519 } from "@noble/curves/ed25519";
import * as A from "./aci.js";
import { SealixError, failed } from "./errors.js";

export const OFFROUTER = "https://offrouter.org";
const noble = { x25519, ed25519 };
const ALGO = "x25519-aes-256-gcm-hkdf-sha256";
const ATT_TTL = 5 * 60 * 1000;

// SSE body to JSON chunks. Named events (offrouter.forwarded, offrouter.stored) are the gateway's own notes, not model output.
export function sseChunks(text) {
  const out = []; let event = "";
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith("event:")) { event = line.slice(6).trim(); continue; }
    if (!line.startsWith("data:")) continue;
    const d = line.slice(5).trim();
    if (event) { event = ""; continue; }
    if (!d || d === "[DONE]") continue;
    try { out.push(JSON.parse(d)); } catch {}
  }
  return out;
}

// OffRouter's answer when a model listed with an enclave name does not take sealed messages yet.
const notSealable = (e) => e?.code === "e2ee_unsupported" || /not end[- ]to[- ]end encrypted/i.test(e?.message || "");

export class OffRouter {
  constructor({ apiKey, base = OFFROUTER, fetch: f } = {}) {
    if (apiKey != null && apiKey !== "" && !/^off_sk_\S+$/.test(apiKey)) throw new SealixError("an OffRouter key starts with off_sk_ (get one at offrouter.org/dashboard)", { code: "bad_key" });
    Object.defineProperty(this, "apiKey", { value: apiKey || null, enumerable: false }); // never shows up in logs or JSON
    this.base = base.replace(/\/+$/, "");
    this._fetch = f || globalThis.fetch.bind(globalThis);
    this._att = null; this._models = null;
  }
  get mode() { return this.apiKey ? "key" : "demo"; }

  async _get(path, auth = false) {
    const headers = { accept: "application/json" };
    if (auth && this.apiKey) headers.authorization = "Bearer " + this.apiKey;
    const r = await this._fetch(this.base + path, { headers });
    if (!r.ok) throw new SealixError("OffRouter answered " + r.status + " for " + path, { code: "offrouter", status: r.status });
    return r.json();
  }

  // OffRouter's enclave proof, checked here. Returns { nonce, report, at, checks, ok }.
  async attest({ fresh = false } = {}) {
    if (!fresh && this._att && Date.now() - this._att.at < ATT_TTL) return this._att;
    const nonce = A.hex(A.rand(32));
    const att = { nonce, report: await this._get(`/v1/private/attestation?nonce=${nonce}`), at: Date.now() };
    att.checks = await A.checkAttestation(att);
    att.ok = failed(att.checks).length === 0;
    if (att.ok) this._att = att;
    return att;
  }

  // Chat models that take sealed messages: [{ id, e2ee: { version, model }, ... }].
  async models() {
    if (!this._models) this._models = ((await this._get("/v1/models")).data || []).filter((m) => m && m.type !== "image");
    return this._models;
  }
  async sealedModels() { return (await this.models()).filter((m) => m.e2ee && typeof m.e2ee.model === "string" && m.e2ee.model); }
  // What the free demo allows today: { models, remaining, daily_per_ip, max_tokens, resets_at }.
  demo() { return this._get("/v1/demo"); }

  // One sealed run. Returns { answer, reasoning, finish, model, enclaveModel, receiptUrl, chargeUsd, demoRemaining, paidWith }.
  // With no model given, it tries the sealed models in order (the demo's own models on the free demo) and skips any
  // that OffRouter says does not take sealed messages yet. Nothing is ever sent unsealed.
  async run({ task, system, messages, model, maxTokens = 1500 } = {}) {
    if (!messages) {
      if (typeof task !== "string" || !task.trim()) throw new SealixError("task must be a non-empty string", { code: "bad_task" });
      messages = [...(system ? [{ role: "system", content: String(system) }] : []), { role: "user", content: task }];
    }
    if (model) return this._run(messages, model, maxTokens);
    const demo = this.mode === "demo";
    const sealed = await this.sealedModels();
    const allowed = demo ? ((await this.demo().catch(() => null))?.models || []) : null;
    const tries = (allowed ? sealed.filter((m) => allowed.includes(m.id)) : sealed).map((m) => m.id);
    if (!tries.length) throw new SealixError(demo ? "the free demo offers no sealed model right now" : "OffRouter lists no sealed model", { code: "model" });
    let last;
    for (const id of tries.slice(0, 4)) {
      try { return await this._run(messages, id, maxTokens); }
      catch (e) { if (!notSealable(e)) throw e; last = e; }
    }
    throw last;
  }

  async _run(messages, model, maxTokens) {
    const demo = this.mode === "demo";
    const entry = (await this.sealedModels()).find((m) => m.id === model);
    if (!entry) throw new SealixError(`${model} is not an OffRouter model that takes sealed messages`, { code: "e2ee_unsupported" });
    const att = await this.attest();
    if (!att.ok) throw new SealixError("OffRouter's enclave proof did not pass, nothing was sent", { code: "attestation", checks: att.checks });
    const key = att.report.attestation.workload_keyset.e2ee_public_keys.find((k) => k.algo === ALGO);

    const priv = x25519.utils.randomPrivateKey(), pub = x25519.getPublicKey(priv);
    const nonce = A.hex(A.rand(32)), ts = Math.floor(Date.now() / 1000), aadModel = entry.e2ee.model;
    const wire = { model, messages: [] };
    for (let i = 0; i < messages.length; i++) {
      const m = messages[i];
      if (m == null || m.content == null) { wire.messages.push(m); continue; }
      const plain = typeof m.content === "string" ? m.content : JSON.stringify(m.content);
      const aad = { purpose: "aci.e2ee.request.v2", algo: ALGO, model: aadModel, field: `messages.${i}.content`, nonce, ts };
      wire.messages.push({ ...m, content: await A.sealField(noble, key.public_key, plain, aad) });
    }
    if (!demo) wire.max_tokens = maxTokens;
    // Belt and braces: never send a request that still holds a message in the clear.
    const body = JSON.stringify(wire);
    for (const m of messages) if (typeof m?.content === "string" && m.content.length >= 8 && body.includes(JSON.stringify(m.content).slice(1, -1))) throw new SealixError("a message was about to leave unsealed, nothing was sent", { code: "unsealed" });

    const headers = { "content-type": "application/json", "x-e2ee-version": "2", "x-client-pub-key": A.hex(pub), "x-model-pub-key": key.public_key, "x-e2ee-nonce": nonce, "x-e2ee-timestamp": String(ts) };
    if (!demo) headers.authorization = "Bearer " + this.apiKey;
    const r = await this._fetch(this.base + (demo ? "/v1/demo/chat" : "/v1/chat/completions"), { method: "POST", headers, body });
    const text = await r.text();
    if (!r.ok) {
      let code = "http", msg = text;
      try { const e = JSON.parse(text).error; if (e) { code = e.code || code; msg = e.message || msg; } } catch {}
      if (code === "e2ee_rejected") this._att = null; // usually a rotated key: the next call checks a fresh proof
      throw new SealixError(msg || "OffRouter answered " + r.status, { code, status: r.status });
    }
    if (r.headers.get("x-e2ee-applied") !== "true") throw new SealixError("the enclave did not confirm it encrypted the answer, so it was not read", { code: "e2ee_not_applied" });

    const ctx = { algo: ALGO, model: aadModel, nonce, ts };
    let ans = { content: "", reasoning: "", finish: "" };
    try {
      if (A.isStream(text)) {
        for (const ch of sseChunks(text)) {
          if (ch.error) throw new SealixError(ch.error.message || "the stream ended with an error", { code: ch.error.code || "stream" });
          const o = await A.openChunk(noble, priv, ch, ctx);
          ans.content += o.content; ans.reasoning += o.reasoning; if (o.finish) ans.finish = o.finish;
        }
      } else ans = await A.openAnswer(noble, priv, text, ctx);
    } catch (e) {
      if (e instanceof SealixError) throw e;
      throw new SealixError("the answer did not open with this run's key: it was not made by the enclave for this request", { code: "e2ee_open" });
    }
    const num = (h) => (r.headers.get(h) == null ? null : Number(r.headers.get(h)));
    return {
      answer: ans.content, reasoning: ans.reasoning, finish: ans.finish || "",
      model, enclaveModel: aadModel, keyset: att.report.workload_keyset_digest,
      receiptUrl: r.headers.get("x-offrouter-receipt-url"), chargeUsd: num("x-offrouter-charge-usd"),
      demoRemaining: num("x-offrouter-demo-remaining"), paidWith: this.mode, encrypted: true,
    };
  }
}
