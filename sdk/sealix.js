// Sealix SDK: send sealed runs from your own code, the same way sealix.dev/app does.
//
//   1. Fetch the enclave's attestation with a fresh random challenge and check it (refuse to send if any check fails).
//   2. Seal each message to the enclave's attested X25519 key, on this machine.
//   3. POST the sealed body to the Sealix gateway with your slx_ API key. The gateway only ever sees ciphertext.
//   4. Open the sealed answer here, with a one-time X25519 key that never leaves this process.
//   5. Fetch the enclave's ed25519 receipt and check it binds exactly what was sent and received.
//
// Works in Node.js 20+ and modern browsers (fetch + WebCrypto). One dependency: @noble/curves.
import { x25519, ed25519 } from "@noble/curves/ed25519";
import * as A from "./aci.js";

export const VERSION = "0.1.0";
export const GATEWAY = "https://sealix-gateway.sealix-dev.workers.dev";
export const ENCLAVE = "https://inference.phala.com/v1";
const noble = { x25519, ed25519 };
const ATT_TTL = 5 * 60 * 1000;

export class SealixError extends Error {
  constructor(message, { code = "error", status = 0, checks } = {}) { super(message); this.name = "SealixError"; this.code = code; this.status = status; if (checks) this.checks = checks; }
}

// Checks with ok === false block a run. ok === null are shown, not decided here (for example Intel's DCAP signature).
export const failed = (checks) => checks.filter((c) => c.ok === false);

export class Sealix {
  constructor({ apiKey, gateway = GATEWAY, enclave = ENCLAVE, fetch: f } = {}) {
    if (apiKey != null && !/^slx_[0-9a-f]{48}$/.test(apiKey)) throw new SealixError("apiKey must look like slx_ followed by 48 hex characters", { code: "bad_key" });
    Object.defineProperty(this, "apiKey", { value: apiKey || null, enumerable: false }); // never shows up in logs or JSON
    this.gateway = gateway.replace(/\/+$/, "");
    this.enclave = enclave.replace(/\/+$/, "");
    this._fetch = f || globalThis.fetch.bind(globalThis);
    this._att = null;
  }

  // ---- enclave ----

  // Fresh attestation, checked. Returns { nonce, report, at, checks, ok }.
  async attest({ fresh = false } = {}) {
    if (!fresh && this._att && Date.now() - this._att.at < ATT_TTL) return this._att;
    const nonce = A.hex(A.rand(32));
    const r = await this._fetch(`${this.enclave}/aci/attestation?nonce=${nonce}`);
    if (!r.ok) throw new SealixError("the enclave did not answer (" + r.status + ")", { code: "enclave", status: r.status });
    const att = { nonce, report: await r.json(), at: Date.now() };
    att.checks = await A.checkAttestation(att);
    att.ok = failed(att.checks).length === 0;
    if (att.ok) this._att = att;
    return att;
  }

  // ---- gateway ----

  async _api(path, init = {}) {
    if (!this.apiKey) throw new SealixError("an API key is needed for this call (make one at sealix.dev/app, Keys)", { code: "no_key" });
    const r = await this._fetch(this.gateway + path, { ...init, headers: { ...(init.headers || {}), authorization: "Bearer " + this.apiKey } });
    if (!r.ok) {
      const t = await r.text(); let code = "http", msg = t;
      try { const e = JSON.parse(t).error; if (e) { code = e.code || code; msg = e.message || msg; } } catch {}
      throw new SealixError(msg || "the gateway answered " + r.status, { code, status: r.status });
    }
    return r;
  }
  async info() { const r = await this._fetch(this.gateway + "/v1"); if (!r.ok) throw new SealixError("the gateway did not answer (" + r.status + ")", { code: "gateway", status: r.status }); return r.json(); }
  async models() { return (await this.info()).models || {}; }
  async me() { return (await this._api("/v1/me")).json(); }
  async runs() { return ((await (await this._api("/v1/runs")).json()).runs) || []; }
  async getRun(id) { return (await this._api("/v1/runs/" + encodeURIComponent(id))).json(); }

  // One sealed run. task is your text; system is optional instructions (sealed too).
  // Returns { answer, reasoning, finish, runId, receiptId, runsLeft, model, key, sent, received, ctx }.
  // key is the one-time private key (hex) that opens this answer; keep it only if you want to reopen the run later.
  async run({ task, system, messages, model, maxTokens = 1500, stream = true } = {}) {
    if (!messages) {
      if (typeof task !== "string" || !task.trim()) throw new SealixError("task must be a non-empty string", { code: "bad_task" });
      messages = [...(system ? [{ role: "system", content: String(system) }] : []), { role: "user", content: task }];
    }
    const att = await this.attest();
    if (!att.ok) throw new SealixError("the enclave's proof did not pass, nothing was sent", { code: "attestation", checks: att.checks });
    if (!model) { const m = Object.keys(await this.models()); if (!m.length) throw new SealixError("the gateway lists no models", { code: "model" }); model = m[0]; }
    const priv = x25519.utils.randomPrivateKey(), pub = x25519.getPublicKey(priv);
    let built = await A.buildRun(noble, att.report, pub, { model, messages, max_tokens: maxTokens, stream });
    let r;
    try { r = await this._api("/v1/run", { method: "POST", headers: built.headers, body: built.wire }); }
    catch (e) {
      if (!(stream && e.code === "stream")) throw e; // an older gateway without streaming: send it again, buffered
      built = await A.buildRun(noble, att.report, pub, { model, messages, max_tokens: maxTokens, stream: false });
      r = await this._api("/v1/run", { method: "POST", headers: built.headers, body: built.wire });
    }
    const received = await r.text();
    const ans = await A.openAny(noble, priv, received, built.ctx);
    return {
      answer: ans.content, reasoning: ans.reasoning, finish: ans.finish || "",
      runId: r.headers.get("x-run-id"), receiptId: r.headers.get("x-receipt-id"),
      runsLeft: r.headers.get("x-runs-left") == null ? null : Number(r.headers.get("x-runs-left")),
      model, key: A.hex(priv), sent: built.plainBody, received, ctx: built.ctx,
    };
  }

  // Reopen a stored run with the key run() returned. The gateway only keeps ciphertext.
  async open(runId, keyHex) {
    const rec = await this.getRun(runId);
    const ctx = { algo: "x25519-aes-256-gcm-hkdf-sha256", model: rec.model, nonce: rec.ctx.nonce, ts: rec.ctx.ts };
    const ans = await A.openAny(noble, A.unhex(keyHex), rec.response, ctx);
    return { answer: ans.content, reasoning: ans.reasoning, finish: ans.finish || "", runId, model: rec.model, received: rec.response };
  }

  // The enclave's receipt for a run. It can take a few seconds to appear after the answer.
  async receipt(runId, { tries = 6, wait = 2000 } = {}) {
    let last;
    for (let i = 0; i < tries; i++) {
      if (i) await new Promise((ok) => setTimeout(ok, wait));
      try { return await (await this._api(`/v1/runs/${encodeURIComponent(runId)}/receipt`)).json(); } catch (e) { last = e; if (e.status !== 404 && e.status < 500) throw e; }
    }
    throw last || new SealixError("no receipt yet", { code: "no_receipt" });
  }

  // Check a receipt against a fresh attestation. Pass sent/received (from run()) to bind it to your exact run.
  // Returns { ok, checks }.
  async verify(receipt, { sent = null, received = null } = {}) {
    const att = await this.attest({ fresh: true });
    const checks = [...att.checks.filter((c) => c.ok === false), ...(await A.checkReceipt(noble, receipt, att.report, sent, received))];
    return { ok: failed(checks).length === 0, checks };
  }

  // run() + receipt() + verify() in one call.
  async sealedRun(opts) {
    const res = await this.run(opts);
    const receipt = res.runId ? await this.receipt(res.runId) : null;
    const v = receipt ? await this.verify(receipt, { sent: res.sent, received: res.received }) : { ok: false, checks: [{ ok: false, label: "No receipt was returned for this run", detail: "" }] };
    return { ...res, receipt, verified: v.ok, checks: v.checks };
  }
}

// Run Ledger (read-only): anchorHash is SHA-256("sealix.anchor/v1\n" + canonical JSON of the receipt), as sealix.dev/ledger
// computes it, and findAnchor looks that hash up on Robinhood Chain. Anchoring itself is a transaction from your own
// wallet, made in the app; this SDK never sends transactions.
export { anchorHash, find as findAnchor } from "./anchor.js";
// Proof link: the whole receipt packed after "#", checked on sealix.dev/proof against the live enclave. Never holds a task or an answer.
export { link as proofLink } from "./prooflink.js";
export { A as aci };
