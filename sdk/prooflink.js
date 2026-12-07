// Proof links: a whole receipt packed into the part of a URL after "#".
// The part after "#" is never sent to any server, so the receipt only travels inside the link itself.
// Format: #r1.<base64url of deflate-raw(JSON)>, or #r0.<base64url of JSON> where compression is missing.
export const BASE = "https://sealix.dev/proof/";
const te = new TextEncoder(), td = new TextDecoder();
const b64u = (bytes) => { let s = ""; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000)); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const unb64u = (s) => { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); };
async function pipe(bytes, stream) { return new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(stream)).arrayBuffer()); }
const canZip = () => typeof CompressionStream === "function" && typeof DecompressionStream === "function";

// Only receipts go into a link: they hold hashes and a signature, never a task or an answer.
export function isReceipt(r) {
  return !!r && typeof r === "object" && !Array.isArray(r) && r.api_version === "aci/1" && typeof r.receipt_id === "string" && typeof r.signature === "string" && Array.isArray(r.event_log);
}

export async function encode(receipt) {
  if (!isReceipt(receipt)) throw new Error("this is not an aci/1 receipt");
  const raw = te.encode(JSON.stringify(receipt));
  return canZip() ? "r1." + b64u(await pipe(raw, new CompressionStream("deflate-raw"))) : "r0." + b64u(raw);
}
export async function link(receipt, base = BASE) { return base + "#" + (await encode(receipt)); }

export async function decode(frag) {
  frag = String(frag || "").replace(/^#/, "").trim();
  const m = /^(r[01])\.([A-Za-z0-9_-]+)$/.exec(frag);
  if (!m) throw new Error("this link does not carry a receipt");
  let bytes = unb64u(m[2]);
  if (m[1] === "r1") { if (!canZip()) throw new Error("this browser can't unpack the link; try a current browser"); bytes = await pipe(bytes, new DecompressionStream("deflate-raw")); }
  if (bytes.length > 64 * 1024) throw new Error("the receipt in this link is too large");
  const r = JSON.parse(td.decode(bytes));
  if (!isReceipt(r)) throw new Error("the link opened, but what is inside is not an aci/1 receipt");
  return r;
}
