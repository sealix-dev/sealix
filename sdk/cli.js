#!/usr/bin/env node
// sealix: sealed runs from a terminal. The API key comes from SEALIX_API_KEY only, never from arguments.
import { readFileSync, writeFileSync } from "node:fs";
import { Sealix, VERSION, proofLink, anchorHash } from "./sealix.js";

const HELP = `sealix ${VERSION}: private AI runs from your terminal

  sealix attest                       check the enclave right now (no key needed)
  sealix models                       models the gateway offers
  sealix run "<task>" [options]       seal, run, open the answer, check the receipt
      --file <path>                   add a file's text to the task (sealed with it)
      --system "<instructions>"       instructions, sealed too
      --model <id>  --max-tokens <n>  --save-key <path>  --json
  sealix me                           runs left today
  sealix runs                         your past runs (ciphertext on the gateway)
  sealix open <run-id> --key-file <path>   reopen a run with the key saved by --save-key
  sealix verify <run-id>              fetch and check a run's receipt
  sealix verify --receipt <file.json> check a saved receipt

  Set SEALIX_API_KEY to an slx_ key made at sealix.dev/app (Keys).
  Text is sealed on this machine. The gateway only sees ciphertext.`;

const argv = process.argv.slice(2), cmd = argv[0];
const flag = (n) => { const i = argv.indexOf("--" + n); return i < 0 ? undefined : argv[i + 1]; };
const has = (n) => argv.includes("--" + n);
const pos = argv.filter((a, i) => i > 0 && !a.startsWith("--") && !argv[i - 1].startsWith("--"));
const mark = (c) => (c.ok === true ? "✓" : c.ok === false ? "✕" : "·");
const show = (checks) => checks.map((c) => `  ${mark(c)} ${c.label}${c.detail ? "  (" + c.detail + ")" : ""}`).join("\n");

async function main() {
  if (!cmd || cmd === "help" || has("help") || cmd === "-h") return console.log(HELP);
  if (cmd === "version" || cmd === "-v") return console.log(VERSION);
  const key = process.env.SEALIX_API_KEY || undefined;
  const sx = new Sealix({ apiKey: key, gateway: process.env.SEALIX_GATEWAY || undefined, enclave: process.env.SEALIX_ENCLAVE || undefined });

  if (cmd === "attest") { const a = await sx.attest({ fresh: true }); console.log((a.ok ? "Enclave checks passed" : "Enclave checks FAILED") + "\n" + show(a.checks)); process.exitCode = a.ok ? 0 : 1; return; }
  if (cmd === "models") { const m = await sx.models(); for (const [id, name] of Object.entries(m)) console.log(`  ${id}  ${name}`); return; }
  if (cmd === "me") { const m = await sx.me(); console.log(`wallet ${m.wallet}\nruns today ${m.runs_today}, left ${m.runs_left}`); return; }
  if (cmd === "runs") { for (const r of await sx.runs()) console.log(`  ${r.id}  ${new Date(r.at * 1000).toISOString().slice(0, 16)}Z  ${r.model}  ${r.receipt_id || "no receipt"}`); return; }

  if (cmd === "run") {
    let task = pos[0] || "";
    const file = flag("file");
    if (file) task = (task ? task + "\n\n" : "") + `--- ${file} ---\n` + readFileSync(file, "utf8");
    if (!task.trim()) throw new Error('give a task: sealix run "summarise this" --file notes.txt');
    const res = await sx.sealedRun({ task, system: flag("system"), model: flag("model"), maxTokens: Number(flag("max-tokens") || 1500) });
    if (flag("save-key")) writeFileSync(flag("save-key"), res.key + "\n", { mode: 0o600 });
    const link = res.receipt ? await proofLink(res.receipt) : null;
    if (has("json")) return console.log(JSON.stringify({ answer: res.answer, reasoning: res.reasoning || undefined, run_id: res.runId, model: res.model, runs_left: res.runsLeft, verified: res.verified, checks: res.checks, receipt: res.receipt, proof_link: link, anchor_hash: res.receipt ? await anchorHash(res.receipt) : null }, null, 2));
    console.log(res.answer || res.reasoning || "(empty answer)");
    console.error(`\n— run ${res.runId} · ${res.model}${res.runsLeft != null ? " · " + res.runsLeft + " runs left today" : ""}`);
    console.error((res.verified ? "Receipt checks passed" : "Receipt checks FAILED") + "\n" + show(res.checks));
    if (link) console.error("Proof link: " + link);
    if (!res.verified) process.exitCode = 1;
    return;
  }
  if (cmd === "open") {
    const kf = flag("key-file"); if (!pos[0] || !kf) throw new Error("usage: sealix open <run-id> --key-file <path>");
    const r = await sx.open(pos[0], readFileSync(kf, "utf8").trim()); console.log(r.answer || r.reasoning || "(empty answer)"); return;
  }
  if (cmd === "verify") {
    const f = flag("receipt");
    if (!f && !pos[0]) throw new Error("usage: sealix verify <run-id>  or  sealix verify --receipt <file.json>");
    const rc = f ? JSON.parse(readFileSync(f, "utf8")) : await sx.receipt(pos[0]);
    let received = null; if (!f) { try { received = (await sx.getRun(pos[0])).response; } catch {} }
    const v = await sx.verify(rc, { received });
    console.log((v.ok ? "Receipt checks passed" : "Receipt checks FAILED") + "\n" + show(v.checks) + "\nProof link: " + (await proofLink(rc)) + "\nAnchor hash: " + (await anchorHash(rc)));
    process.exitCode = v.ok ? 0 : 1; return;
  }
  throw new Error("unknown command: " + cmd + "\n\n" + HELP);
}
main().catch((e) => { console.error("sealix: " + (e.message || e)); if (e.checks) console.error(show(e.checks)); process.exitCode = 1; });
