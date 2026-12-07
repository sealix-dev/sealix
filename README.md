# sealix

[[![Verified Builder on HEY](https://img.shields.io/badge/HEY-Verified%20Builder-2ea44f)](https://heyresearch.xyz/project/sealix)

[![Sealix on HEY Research Lab](https://heyresearch.xyz/api/badge/sealix)](https://heyresearch.xyz/project/sealix?utm_source=badge&utm_medium=readme)

The code behind [Sealix](https://sealix.dev): private AI agents behind closed doors.

| Folder | What it is |
|---|---|
| `client/aci.js` | Browser code that checks the enclave's attestation, seals tasks to its key, opens sealed answers and checks receipts |
| `gateway/` | The Cloudflare Worker that forwards sealed runs to the enclave. It refuses anything that isn't end-to-end encrypted |
| `test/` | Tests: client checks against the live enclave, and the full gateway flow against a local mock enclave |
| `docs/verification.md` | The exact checks, step by step |

## Gateway

- Wallet sign-in with one free `personal_sign` signature, no transaction
- `POST /v1/run` accepts E2EE v2 requests only, adds the Phala key, counts daily runs per wallet
- `GET /v1/runs`, `GET /v1/runs/<id>`, `GET /v1/runs/<id>/receipt`
- API keys (`slx_…`) for your own agents; stored only as a hash, max 5 per wallet

Secrets go in Cloudflare as secrets (`wrangler secret put PHALA_KEY`), never in this repo. See `gateway/wrangler.toml.example`.

## Run the tests

```
npm install
npm test
```

## SDK, CLI and MCP server

[`sdk/`](sdk/) lets your own code, terminal or agent send sealed runs the same way the app does: check the enclave, seal on your machine, open the answer on your machine, check the receipt. One dependency, Node.js 20+ or a browser. Use an `slx_` API key from the app's Keys page.

```js
import { Sealix } from "sealix";
const run = await new Sealix({ apiKey: process.env.SEALIX_API_KEY }).sealedRun({ task: "Summarise this memo", maxTokens: 1500 });
console.log(run.answer, run.verified);
```

CLI: `sealix attest`, `sealix run "<task>" --file memo.txt`, `sealix verify <run-id>`. MCP server: `sealix-mcp`, with tools to attest, run, verify and list runs. See [sdk/README.md](sdk/README.md).

Bring your own OffRouter key: `sealix offrouter run "<task>"` sends the same sealed run through [OffRouter](https://offrouter.org), paid with your own `off_sk_` key, or through their free demo with no key. The enclave proof is checked first, and the answer is opened on your machine.

## Links

[sealix.dev](https://sealix.dev) · [X @sealix_dev](https://x.com/sealix_dev)

## Token

Sealix on Robinhood Chain: `0xc13c87de2bbf3f4ef4c44e57446f76046bf536a5`

MIT licensed.
