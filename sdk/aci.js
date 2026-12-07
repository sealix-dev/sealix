// Seal text to the enclave's attested key, and check the enclave's proof, in the browser.
// Follows Phala's ACI spec (aci/1) and its E2EE v2 field encryption.
// Curve math comes from @noble/curves (passed in); hashing, HKDF and AES-GCM use WebCrypto.

export const ENCLAVE = globalThis.CL_ENCLAVE || "https://inference.phala.com/v1";

const te = new TextEncoder();
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (h) => { h = String(h).replace(/^0x/, ""); const o = new Uint8Array(h.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16); return o; };
export const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
export const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest("SHA-256", typeof data === "string" ? te.encode(data) : data));

// RFC 8785 JSON canonicalization for the shapes these documents use (strings, integers, booleans, null, arrays, objects).
export const jcs = (v) =>
  v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(jcs).join(",") + "]"
  : "{" + Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";

export async function fetchAttestation(nonce = hex(rand(32))) {
  const r = await fetch(`${ENCLAVE}/aci/attestation?nonce=${nonce}`);
  if (!r.ok) throw new Error("the enclave did not answer (" + r.status + ")");
  return { nonce, report: await r.json(), at: Date.now() };
}

// Each check returns { id, ok, label, detail }. ok === null means "shown, not checked here".
export async function checkAttestation({ nonce, report }) {
  const a = report.attestation || {}, ks = a.workload_keyset || {}, ev = a.evidence || {};
  const out = [];
  const digest = "sha256:" + hex(await sha256(jcs(ks)));
  out.push({ id: "keyset", ok: digest === report.workload_keyset_digest, label: "The key list matches its fingerprint", detail: digest });
  const statement = `{"keyset_digest":"${report.workload_keyset_digest}","nonce":"${nonce}","purpose":"aci.report_data.v1"}`;
  const rd = hex(await sha256(statement));
  out.push({ id: "fresh", ok: rd === a.report_data, label: "The proof was made just now, for your challenge", detail: "challenge " + nonce.slice(0, 16) + "… → " + rd.slice(0, 16) + "…" });
  let inQuote = false, debug = null, tdx = false;
  try {
    const q = unhex(ev.quote || "");
    // TDX quote v4: 48-byte header, then the TD report. report_data sits at offset 568, td_attributes at 168.
    tdx = q.length > 632 && q[0] === 4 && q[4] === 0x81;
    inQuote = hex(q.slice(568, 600)) === a.report_data;
    debug = (q[168] & 1) === 1;
  } catch {}
  out.push({ id: "quote", ok: tdx && inQuote, label: "The Intel TDX hardware report carries that proof", detail: "quote " + ((ev.quote || "").length / 2) + " bytes, tee " + (a.tee_type || "?") });
  out.push({ id: "debug", ok: debug === false, label: "The enclave is not in debug mode", detail: debug === false ? "debug bit is 0" : "debug bit set or unreadable" });
  const left = (ks.not_after || 0) * 1000 - Date.now();
  out.push({ id: "expiry", ok: left > 0, label: "The keys have not expired", detail: left > 0 ? "valid for " + Math.round(left / 86400000) + " more days" : "expired" });
  const x = (ks.e2ee_public_keys || []).find((k) => k.algo === "x25519-aes-256-gcm-hkdf-sha256");
  out.push({ id: "e2ee", ok: !!x, label: "It publishes a key to seal messages to", detail: x ? x.key_id + " · " + x.public_key.slice(0, 16) + "…" : "none" });
  out.push({ id: "compose", ok: null, label: "Measured app (compose hash)", detail: hex(await sha256(ev.app_compose || "")) });
  out.push({ id: "source", ok: null, label: "Declared source code", detail: ((a.source_provenance || {}).repo_url || "?") + " @ " + ((a.source_provenance || {}).repo_commit || "?").slice(0, 10) });
  out.push({ id: "intel", ok: null, label: "Intel's signature on the hardware report", detail: "check the quote with an independent DCAP verifier (copy it on the Verify page)" });
  return out;
}

// E2EE v2: one field, sealed to the enclave's X25519 key.
export async function sealField({ x25519 }, enclaveKeyHex, plaintext, aadObj) {
  const eph = x25519.utils.randomPrivateKey();
  const ephPub = x25519.getPublicKey(eph);
  const shared = x25519.getSharedSecret(eph, unhex(enclaveKeyHex));
  const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: te.encode("aci.e2ee.v2.x25519") }, ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = rand(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: te.encode(jcs(aadObj)) }, key, te.encode(plaintext)));
  const blob = new Uint8Array(32 + 12 + ct.length);
  blob.set(ephPub, 0); blob.set(iv, 32); blob.set(ct, 44);
  return hex(blob);
}

export async function sealMessage(noble, report, text, model = "sealed-run") {
  const k = report.attestation.workload_keyset.e2ee_public_keys.find((x) => x.algo === "x25519-aes-256-gcm-hkdf-sha256");
  const nonce = hex(rand(32)), ts = Math.floor(Date.now() / 1000);
  const aad = { purpose: "aci.e2ee.request.v2", algo: k.algo, model, field: "messages.0.content", nonce, ts };
  return { key: k, nonce, ts, aad, sealed: await sealField(noble, k.public_key, text, aad) };
}

// Receipt: ed25519 over JCS(receipt minus signature), by a key the attested keyset lists.
export async function checkReceipt({ ed25519 }, receipt, report, sent, received) {
  const out = [];
  const ks = report.attestation.workload_keyset;
  out.push({ ok: receipt.api_version === "aci/1", label: "Receipt format is aci/1", detail: receipt.api_version || "missing" });
  out.push({ ok: receipt.workload_keyset_digest === report.workload_keyset_digest, label: "Signed by the enclave you just checked", detail: (receipt.workload_keyset_digest || "").slice(0, 30) + "…" });
  const k = (ks.receipt_signing_keys || []).find((x) => x.key_id === receipt.key_id);
  let sigOk = false;
  if (k && receipt.signature) {
    const { signature, ...rest } = receipt;
    const sig = /^[0-9a-f]+$/i.test(signature) ? unhex(signature) : Uint8Array.from(atob(signature), (c) => c.charCodeAt(0));
    try { sigOk = ed25519.verify(sig, te.encode(jcs(rest)), unhex(k.public_key)); } catch {}
  }
  out.push({ ok: sigOk, label: "The enclave's signature is valid", detail: k ? k.key_id : "signing key not in the attested list" });
  const ev = (t) => (receipt.event_log || []).find((e) => e.type === t) || {};
  if (sent != null) out.push({ ok: ev("request.received").body_hash === "sha256:" + hex(await sha256(sent)), label: "It received exactly what you sent", detail: ev("request.received").body_hash || "" });
  if (received != null) out.push({ ok: ev("response.returned").body_hash === "sha256:" + hex(await sha256(received)), label: "It returned exactly what you got", detail: ev("response.returned").body_hash || "" });
  const up = ev("upstream.verified");
  out.push({ ok: up.result === "verified" && up.required === true, label: "The model ran on verified confidential hardware", detail: up.result ? up.result + (up.model_id ? " · " + up.model_id : "") : "no upstream record" });
  return out;
}

// ---- sealed runs (E2EE v2 round trip) ----

async function aesKey(shared, usage) {
  const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: te.encode("aci.e2ee.v2.x25519") }, ikm, { name: "AES-GCM", length: 256 }, false, [usage]);
}

// Open one field sealed to our own X25519 key.
export async function openField({ x25519 }, myPriv, blobHex, aadObj) {
  const b = unhex(blobHex);
  const key = await aesKey(x25519.getSharedSecret(myPriv, b.slice(0, 32)), "decrypt");
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.slice(32, 44), additionalData: te.encode(jcs(aadObj)) }, key, b.slice(44));
  return new TextDecoder().decode(pt);
}

// Build a sealed chat request. Returns the wire body, headers, and the plain body hash the receipt should carry.
export async function buildRun(noble, report, myPub, { model, messages, max_tokens = 1500, stream = false }) {
  const k = report.attestation.workload_keyset.e2ee_public_keys.find((x) => x.algo === "x25519-aes-256-gcm-hkdf-sha256");
  const nonce = hex(rand(32)), ts = Math.floor(Date.now() / 1000);
  const plain = { model, messages, max_tokens, provider: { aci_verified: true } };
  const wire = { model, messages: [], max_tokens, provider: { aci_verified: true } };
  if (stream) { plain.stream = true; wire.stream = true; }
  for (let i = 0; i < messages.length; i++) {
    const aad = { purpose: "aci.e2ee.request.v2", algo: k.algo, model, field: `messages.${i}.content`, nonce, ts };
    wire.messages.push({ role: messages[i].role, content: await sealField(noble, k.public_key, messages[i].content, aad) });
  }
  const headers = { "content-type": "application/json", "x-e2ee-version": "2", "x-client-pub-key": hex(myPub), "x-model-pub-key": k.public_key, "x-e2ee-nonce": nonce, "x-e2ee-timestamp": String(ts) };
  return { wire: JSON.stringify(wire), plainBody: JSON.stringify(plain), headers, ctx: { algo: k.algo, model, nonce, ts } };
}

// Open the answer of a buffered chat response.
export async function openAnswer(noble, myPriv, responseText, ctx) {
  const r = JSON.parse(responseText);
  const out = { id: r.id, content: "", reasoning: "", finish: "" };
  for (const c of r.choices || []) {
    const idx = c.index ?? 0, m = c.message || {};
    if (c.finish_reason) out.finish = c.finish_reason;
    for (const f of ["content", "reasoning_content", "reasoning"]) {
      if (typeof m[f] !== "string" || !m[f]) continue;
      const aad = { purpose: "aci.e2ee.response.v2", algo: ctx.algo, model: ctx.model, id: r.id ?? "", field: `choices.${idx}.message.${f}`, nonce: ctx.nonce, ts: ctx.ts };
      const txt = await openField(noble, myPriv, m[f], aad);
      if (f === "content") out.content += txt; else out.reasoning += txt;
    }
  }
  return out;
}

// Open one streamed chunk (an SSE "data:" line already parsed as JSON). Returns the text it adds.
export async function openChunk(noble, myPriv, chunk, ctx) {
  const out = { content: "", reasoning: "", finish: "" };
  for (const c of chunk.choices || []) {
    const idx = c.index ?? 0, d = c.delta || {};
    if (c.finish_reason) out.finish = c.finish_reason;
    for (const f of ["content", "reasoning_content", "reasoning"]) {
      if (typeof d[f] !== "string" || !d[f]) continue;
      const aad = { purpose: "aci.e2ee.response.v2", algo: ctx.algo, model: ctx.model, id: chunk.id ?? "", field: `choices.${idx}.delta.${f}`, nonce: ctx.nonce, ts: ctx.ts };
      const txt = await openField(noble, myPriv, d[f], aad);
      if (f === "content") out.content += txt; else out.reasoning += txt;
    }
  }
  return out;
}
export const isStream = (text) => /^\s*(data:|:|event:)/.test(text);
export function sseEvents(text) {
  const ev = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.startsWith("data:")) continue;
    const d = line.slice(5).trim();
    if (!d || d === "[DONE]") continue;
    try { ev.push(JSON.parse(d)); } catch {}
  }
  return ev;
}
// Open a whole stored stream (used when reopening a past run).
export async function openStreamText(noble, myPriv, text, ctx) {
  const out = { content: "", reasoning: "", finish: "" };
  for (const ch of sseEvents(text)) {
    if (ch.error) throw new Error(ch.error.message || "the enclave reported an error");
    const o = await openChunk(noble, myPriv, ch, ctx);
    out.content += o.content; out.reasoning += o.reasoning; if (o.finish) out.finish = o.finish;
  }
  return out;
}
export async function openAny(noble, myPriv, text, ctx) { return isStream(text) ? openStreamText(noble, myPriv, text, ctx) : openAnswer(noble, myPriv, text, ctx); }
