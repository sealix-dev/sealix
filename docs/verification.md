# How Sealix checks the enclave

All of this runs in the browser, in `client/aci.js`.

## Attestation
1. Pick 32 random bytes as a hex challenge and call `GET https://inference.phala.com/v1/aci/attestation?nonce=<hex>`.
2. `sha256(JCS(workload_keyset))` must equal `workload_keyset_digest`.
3. `sha256('{"keyset_digest":"<digest>","nonce":"<nonce>","purpose":"aci.report_data.v1"}')` must equal `report_data`, so the report was made for this challenge.
4. `report_data` must sit in the TDX quote's report-data field (byte 568).
5. Bit 0 of the TD attributes (byte 168) must be 0: debug mode off.
6. `workload_keyset.not_after` must be in the future.
7. Intel's signature on the quote: check it with an independent DCAP verifier.

## Sealing (E2EE v2)
For each message: a one-time X25519 key, ECDH with the enclave's X25519 key, HKDF-SHA256 with info `aci.e2ee.v2.x25519`, AES-256-GCM with a 12-byte nonce. The associated data is the JCS of `{algo, field, model, nonce, purpose: "aci.e2ee.request.v2", ts}`. The sealed value is hex of `public key ‖ nonce ‖ ciphertext ‖ tag`.

## Receipts
ed25519 over `JCS(receipt without signature)`, by `receipt_signing_keys[key_id]` from the checked keyset. The request and response body hashes must match what was sent and received, and `upstream.verified` must be `verified` with `required: true`.
