// Run Ledger: anchor a Sealix receipt on Robinhood Chain.
//
// A receipt is hashed in the browser: h = SHA-256("sealix.anchor/v1\n" + canonical JSON of the receipt).
// Its anchor address is the last 20 bytes of h. Anchoring is a normal SEALIX transfer of 0 tokens to that
// address, sent from your own wallet after a simulation, with "SXR1" + h appended to the call data:
//   transfer(anchor, 0) ++ 0x53585231 ++ h
// Nothing moves and nothing is approved. The token's own Transfer event makes every anchor findable by
// anyone, and the appended hash tells a real anchor apart from any other zero-value transfer.
// Only the hash goes on chain: the task and the answer stay sealed.
export const SEALIX = "0xc13c87de2bbf3f4ef4c44e57446f76046bf536a5";
export const RPC = "https://rpc.mainnet.chain.robinhood.com";
export const CHAIN = { id: 4663, hex: "0x1237", name: "Robinhood Chain" };
export const MINT_BLOCK = 128662727; // SEALIX's first Transfer (the mint)
export const TAG = "53585231"; // "SXR1"
const TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const STEP = 9_000_000; // the public RPC allows up to 10M blocks per log query

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const word = (h) => h.replace(/^0x/, "").padStart(64, "0");

export function canon(v) {
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  if (v && typeof v === "object") return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
  return JSON.stringify(v);
}
export async function anchorHash(receipt) {
  const b = new TextEncoder().encode("sealix.anchor/v1\n" + canon(receipt));
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", b)));
}
export const anchorAddr = (h) => "0x" + h.slice(-40);
export const dataFor = (h) => "0xa9059cbb" + word(anchorAddr(h)) + word("0") + TAG + h;
// Reads an anchor out of call data, or null if it is not one.
export function parseData(input) {
  const d = String(input || "").toLowerCase();
  if (d.length !== 2 + 8 + 64 + 64 + 8 + 64 || !d.startsWith("0xa9059cbb")) return null;
  const to = "0x" + d.slice(10 + 24, 10 + 64), amount = d.slice(74, 138), tag = d.slice(138, 146), h = d.slice(146);
  if (tag !== TAG || /[^0]/.test(amount) || to !== anchorAddr(h)) return null;
  return h;
}

export async function rpc(method, params) {
  for (let i = 0; ; i++) {
    const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const j = r.status === 429 ? { error: { code: 429 } } : await r.json();
    if (j.error && j.error.code === 429 && i < 4) { await new Promise((s) => setTimeout(s, 800 * 2 ** i)); continue; }
    if (j.error) throw new Error(j.error.code === 429 ? "The public RPC is busy. Try again in a minute." : j.error.message || "RPC error");
    return j.result;
  }
}
async function logs(topics, toBlock) {
  const out = [];
  for (let f = MINT_BLOCK; f <= toBlock; f += STEP) {
    const t = Math.min(toBlock, f + STEP - 1);
    out.push(...(await rpc("eth_getLogs", [{ address: SEALIX, topics, fromBlock: "0x" + f.toString(16), toBlock: "0x" + t.toString(16) }])));
  }
  return out;
}
async function blockTimes(nums) {
  const m = new Map();
  for (const n of [...new Set(nums)]) m.set(n, parseInt((await rpc("eth_getBlockByNumber", ["0x" + n.toString(16), false])).timestamp, 16) * 1000);
  return m;
}

// Find the anchor of a receipt, if there is one. Returns the earliest.
export async function find(receipt) {
  const h = await anchorHash(receipt), latest = parseInt(await rpc("eth_blockNumber", []), 16);
  const ls = await logs([TRANSFER, null, "0x" + word(anchorAddr(h))], latest);
  for (const l of ls.sort((a, b) => parseInt(a.blockNumber, 16) - parseInt(b.blockNumber, 16))) {
    const tx = await rpc("eth_getTransactionByHash", [l.transactionHash]);
    if (tx && parseData(tx.input) === h) {
      const block = parseInt(l.blockNumber, 16), t = await blockTimes([block]);
      return { h, tx: l.transactionHash, from: tx.from.toLowerCase(), block, time: t.get(block) };
    }
  }
  return { h, tx: null };
}

// Every anchor ever made, newest first.
export async function ledger() {
  const latest = parseInt(await rpc("eth_blockNumber", []), 16);
  const zero = (await logs([TRANSFER], latest)).filter((l) => /^0x0*$/.test(l.data) && !/^0x0{64}$/.test(l.topics[1]));
  const rows = [];
  for (const l of zero) {
    const tx = await rpc("eth_getTransactionByHash", [l.transactionHash]);
    const h = tx && tx.to && tx.to.toLowerCase() === SEALIX ? parseData(tx.input) : null;
    if (h) rows.push({ h, tx: l.transactionHash, from: tx.from.toLowerCase(), block: parseInt(l.blockNumber, 16) });
  }
  const t = await blockTimes(rows.map((r) => r.block));
  rows.forEach((r) => (r.time = t.get(r.block)));
  return { latest, rows: rows.sort((a, b) => b.block - a.block) };
}

// prepare -> simulate -> you sign in your wallet
export async function prepare(receipt) {
  const eth = globalThis.ethereum;
  if (!eth) throw new Error("No browser wallet found. Open this page in a browser with a wallet extension.");
  const [from] = await eth.request({ method: "eth_requestAccounts" });
  if (parseInt(await eth.request({ method: "eth_chainId" }), 16) !== CHAIN.id) {
    try { await eth.request({ method: "wallet_switchEthereumChain", params: [{ chainId: CHAIN.hex }] }); }
    catch (e) {
      if (e && (e.code === 4902 || /unrecognized|not added|unknown chain/i.test(e.message || ""))) await eth.request({ method: "wallet_addEthereumChain", params: [{ chainId: CHAIN.hex, chainName: CHAIN.name, rpcUrls: [RPC], nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 } }] });
      else throw new Error("Switch your wallet to Robinhood Chain and try again.");
    }
    if (parseInt(await eth.request({ method: "eth_chainId" }), 16) !== CHAIN.id) throw new Error("Switch your wallet to Robinhood Chain and try again.");
  }
  const h = await anchorHash(receipt);
  const tx = { from, to: SEALIX, value: "0x0", data: dataFor(h) };
  const ok = await rpc("eth_call", [tx, "latest"]);
  if (BigInt(ok || "0x0") !== 1n) throw new Error("The simulation failed. Nothing was sent.");
  const [gas, price, bal] = await Promise.all([rpc("eth_estimateGas", [tx]), rpc("eth_gasPrice", []), rpc("eth_getBalance", [from, "latest"])]);
  const cost = BigInt(gas) * BigInt(price);
  if (BigInt(bal) < cost * 2n) throw new Error("This wallet needs a little ETH on Robinhood Chain for the network fee.");
  return { eth, h, cost, tx: { ...tx, gas: "0x" + ((BigInt(gas) * 13n) / 10n).toString(16) } };
}
export const send = (p) => p.eth.request({ method: "eth_sendTransaction", params: [p.tx] });
export async function waitReceipt(txHash, tries = 60) {
  for (let i = 0; i < tries; i++) { const r = await rpc("eth_getTransactionReceipt", [txHash]); if (r) return r; await new Promise((s) => setTimeout(s, 1500)); }
  throw new Error("Still waiting for the transaction. Check it again in a minute.");
}
export const fmtTime = (t) => new Date(t + 7 * 3600e3).toISOString().replace("T", " ").slice(0, 16) + " WIB";
