# sealix

[![Ownership verified on HEY](https://img.shields.io/badge/ownership-verified%20on%20HEY-2ea44f)](https://heyresearch.xyz/evidence/claim:5e9ab0df-713c-4867-a358-b8c8f77f47da)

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

## Links

[sealix.dev](https://sealix.dev) · [X @sealix_dev](https://x.com/sealix_dev)

## Token

Sealix on Robinhood Chain: `0xc13c87de2bbf3f4ef4c44e57446f76046bf536a5`

MIT licensed.
