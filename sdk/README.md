# Sealix SDK, CLI and MCP server

Send private AI runs from your own code, terminal or agent, the same way [sealix.dev/app](https://sealix.dev/app) does:

1. **Check the enclave first.** A fresh random challenge, then the key fingerprint, freshness, the Intel TDX quote, debug mode off and key expiry. If any check fails, nothing is sent.
2. **Seal on your machine.** Each message is sealed to the enclave's attested X25519 key (HKDF-SHA256, AES-256-GCM, E2EE v2).
3. **Ciphertext only on the way.** The Sealix gateway refuses plain text.
4. **Open on your machine.** The answer is sealed to a one-time key that never leaves your process.
5. **Check the receipt.** The enclave's ed25519 receipt must bind exactly what you sent and what you got back, and say the model ran on verified confidential hardware.

Node.js 20+ or a modern browser. One dependency: `@noble/curves`.

## API key

Sign in at [sealix.dev/app](https://sealix.dev/app), open **Keys** and make an `slx_` key. It is shown once.
Put it in the `SEALIX_API_KEY` environment variable. The CLI and MCP server read it from there only, and never print or return it.

## SDK

```js
import { Sealix } from "sealix";

const sx = new Sealix({ apiKey: process.env.SEALIX_API_KEY });

const run = await sx.sealedRun({
  system: "You are an analyst. Return a five-line summary and the red flags.",
  task: termSheetText,
  maxTokens: 1500,
});

run.answer;     // opened here
run.verified;   // true when every receipt check passed
run.checks;     // each check, with a label and detail
run.receipt;    // the enclave's signed receipt (hashes and a signature, never your text)
```

| Method | What it does |
| --- | --- |
| `attest({ fresh })` | Fetch and check the enclave's attestation. No key needed. |
| `run({ task, system, messages, model, maxTokens, stream })` | One sealed run. Returns `answer`, `reasoning`, `runId`, `receiptId`, `runsLeft`, `model`, `key`, `sent`, `received`. |
| `receipt(runId)` | The enclave's receipt (waits a few seconds if it is not ready). |
| `verify(receipt, { sent, received })` | Check a receipt against a fresh attestation. |
| `sealedRun(opts)` | `run` + `receipt` + `verify`. |
| `open(runId, key)` | Reopen a stored run with the `key` that `run` returned. The gateway only stores ciphertext. |
| `models()`, `me()`, `runs()`, `getRun(id)` | Models offered, runs left today, past runs, one stored run. |

Helpers: `anchorHash(receipt)` and `findAnchor(receipt)` for the [Run Ledger](https://sealix.dev/ledger/) on Robinhood Chain (read-only), and `proofLink(receipt)` for a [proof link](https://sealix.dev/proof/) anyone can open.

`key` is the one-time private key for that run's answer. Keep it only if you want to reopen the run later. Anyone with the key and the stored run can read the answer.

## CLI

```bash
npx sealix attest
```

```bash
npx sealix run "Summarise this and list the red flags" --file memo.txt
```

```bash
npx sealix verify <run-id>
```

Also: `models`, `me`, `runs`, `open <run-id> --key-file <path>` (with a key saved by `run --save-key <path>`), `verify --receipt <file.json>`, and `--json` on `run`. The answer goes to stdout, the checks and the proof link to stderr.

## MCP server

Add it to any MCP client (stdio):

```json
{
  "mcpServers": {
    "sealix": { "command": "npx", "args": ["-y", "-p", "sealix", "sealix-mcp"], "env": { "SEALIX_API_KEY": "slx_..." } }
  }
}
```

Tools: `sealix_attest`, `sealix_models`, `sealix_run` (task, optional local file up to 1 MB, instructions, model), `sealix_verify` (receipt checks, proof link, and the Robinhood Chain anchor if there is one), `sealix_runs`, `sealix_me`.

## Bring your own OffRouter key

Sealix can also send sealed runs through [OffRouter](https://offrouter.org), paid with your own `off_sk_` key. The flow is the same as with Sealix:

1. Fetch OffRouter's enclave proof (`/v1/private/attestation`) with a fresh challenge, and check it with the Sealix checks. If any check fails, nothing is sent.
2. Read the model's enclave name (`e2ee.model` in `/v1/models`). Every sealed field is bound to it.
3. Seal each message on your machine and send it to `/v1/chat/completions`. With no key, it goes to OffRouter's free demo instead (one model, a few calls a day).
4. If the enclave does not mark the answer as encrypted (`x-e2ee-applied`), the answer is not read. Otherwise it is opened on your machine.

```js
import { OffRouter } from "sealix";
const or = new OffRouter({ apiKey: process.env.OFFROUTER_API_KEY }); // leave it out for the free demo
const run = await or.run({ task: "Summarise this memo", maxTokens: 800 });
console.log(run.answer, run.model, run.receiptUrl);
```

```
sealix offrouter attest            # check OffRouter's enclave, no key needed
sealix offrouter models            # models that take sealed messages
sealix offrouter demo              # what the free demo has left today
sealix offrouter run "<task>"      # --file, --system, --model, --max-tokens, --json
```

The key comes from the `OFFROUTER_API_KEY` environment variable only. It is sent only to offrouter.org, and it is never printed or returned by a tool. The MCP server adds three tools: `offrouter_attest`, `offrouter_models` and `offrouter_run`.

OffRouter runs do not use the Sealix daily allowance, and they do not get a Sealix receipt. OffRouter's own receipt link (`x-offrouter-receipt-url`) is shown as it is given. Checking its signature is not done here yet.

## Honest limits

- The text is sealed and opened on the machine that runs the SDK. An agent that calls `sealix_run` sees the answer, because it is the one asking.
- Intel's signature on the hardware quote needs Intel's certificate chain. It is shown, not checked here: copy the quote from the Verify page and check it with any independent DCAP verifier.
- The SDK never sends transactions. Anchoring a receipt on Robinhood Chain is done from your wallet in the app.
- Runs use the same daily allowance as the app.
