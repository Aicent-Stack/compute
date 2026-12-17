# Aicent Compute — verifiable inference, billed per token

A compute floor where every job returns a receipt you can verify offline, on your own machine, without an account and without a callback to us.

This is an early project. The floor is in internal test, there is no payment gateway yet, and balances are credited manually. Nothing here is a claim about scale, a certification of any model, or an endorsement by anyone. It is a demonstration that the receipts hold up.

## Verify a real receipt in thirty seconds

The signing machine is separate from the machine that bills you. The bundle below is from a real stamped task on the public floor. Download it, take the published public key, and run the single-file stdlib verifier (Python 3.11+; verified on 3.11, 3.12 and 3.14).

```console
$ curl -o bundle.json \
    https://compute.aicent.com/receipt/848fd8e3ef4a249c4994fb66bf39b7668dcb3495f5d1c2ddb672fa6c3f8496b7.forge.iqa/bundle.json
$ curl -o verify_stamp.py https://compute.aicent.com/verify_stamp.py
$ curl -o organ.json https://compute.aicent.com/.well-known/organ-ed25519.json
$ python verify_stamp.py bundle.json
```

On the bundle above, the verifier checks fourteen things on a receipt, all local. The checks map to the signed bytes, not to our word:

1. bundle format tag
2. transport integrity — `request_sha256` equals the SHA-256 of the signed message bytes
3. organ key algorithm is Ed25519
4. key self-consistency — the fingerprint of the published key matches the declared one
5. signed key pin — the canonical message names the same key fingerprint
6. envelope binding — the message's `envelope_sha256` matches the envelope bytes
7. epoch consistency — the message epoch matches the key epoch
8. signed card AID is well-formed
9. signed card AID matches the bundle's supply identity
10. declared intent, when present, is well-formed (22-field shape; a receipt without intent keeps the 21-field shape)
11. money facts recompute — the amount is re-derived from the prices frozen in the signed bytes
12. supplier share recomputes
13. answer binding — the output hash matches the signed digest (a failure receipt instead checks that no answer hash is bound)
14. the Ed25519 signature verifies over the exact canonical bytes

A copy of that exact bundle is in [`examples/bundle.json`](examples/bundle.json), and the verifier used here is [`verify_stamp.py`](verify_stamp.py). Exit 0 means VERIFIED; exit 1 means FAILED, fail closed.

## How the floor works

A task goes to a card that declares the models it can serve. The card self-reports capacity from measured factors — an AIMD ceiling learned from completions and congestion, free memory after a reserve, and its worker pool. The floor routes; it does not pick the answer. Results come back over a direct data path, while control and verification reconcile at the floor.

Every completed job returns a receipt: a canonical message, an `iqa://` address derived from its bytes, and an organ Ed25519 signature over that message. An empty answer is retried once, then becomes a zero-charge receipt and is listed in the public loss ledger. Invoices use the same spine with twelve signed fields — the issuer and `items_sha256` are bound inside the envelope — so one party can check task ids and tokens while another checks amount and period, independently and offline.

A buyer may declare which model or capability a task wants, and that intent is verified too. The addressing
specification defines a claim of intent and assigns attestation the role of saying whether the claimant is
verified; the floor is a full implementation of those definitions, not a separate design arrived at later. A
declared intent rides in the `rttp` action as a reversible suffix (no registry, no lookup, authority unchanged:
`deepseek-r1:8b` becomes `deepseek-2d-r1-3a-8b`), and the original string is bound into the organ-signed message,
taking the receipt from 21 to 22 fields while an undeclared receipt keeps the 21-field shape. Two real settlement
receipts — [one with intent, 22 fields](https://compute.aicent.com/receipt/eaff5d817f518b2e2fd62c3548a3cafa1f62aab74fa9680089ead83b49c8e94b.forge.iqa)
and [one without, 21 fields](https://compute.aicent.com/receipt/05fcc3bcf5f3092268d5627adbd8f465f4cf9260393a6ef3c7de810b3a9387eb.forge.iqa)
— carry the same 16-byte identity shard, so declaring intent moves neither the address nor the question–answer
seam; the verifier rejects a tampered claim. The model under test is exercised on real billing traffic; the
receipts are the evidence, not a proposal.

## Join as a supplier

The same protocol takes four shapes of cluster: idle rigs (no hardware floor), dedicated farms, in-house clusters, and datacenter rows — named suppliers at every scale, with capacity self-arbitrated by each machine. Two installers ship today (v0.3.0): the [full one](https://compute.aicent.com/download/) installs the Ollama engine and pulls models for your GPU class; the [agent-only one](https://compute.aicent.com/download/) deploys just our client, for machines that already run an engine and want the floor to meet it, not own it. Both carry published SHA-256 sums and need no administrator rights.

## Public evidence

- [Every cluster, put to work](https://blog.aicent.com/every-cluster-put-to-work/) — the updated map: two spectra, one protocol, one receipt
- [A floor for idle compute](https://blog.aicent.com/a-floor-for-idle-compute/) — the earlier guided tour; the market argument still stands
- [A sealed task receipt](https://compute.aicent.com/receipt/848fd8e3ef4a249c4994fb66bf39b7668dcb3495f5d1c2ddb672fa6c3f8496b7.forge.iqa) — the bundle used above
- [A redacted real invoice](https://compute.aicent.com/reports/invoice-INV-000002-redacted.pdf) — 103,061 metered tasks, $0.02334992; buyer key and organ digest masked, issuer/period/totals/seal intact
- [Public loss ledger](https://compute.aicent.com/reliability) — failed tasks stamped at zero charge
- [Full verification walkthrough](https://compute.aicent.com/verify/) — the same steps in the browser
- [The intent is in the address](https://blog.aicent.com/the-intent-is-in-the-address/) — declared intent in the address and in the signed receipt
- [Aicent Compute](https://compute.aicent.com/) — the floor page
- [Playground](https://aicent.com/playground/) — send one task without an account
- [Buyer guide](https://compute.aicent.com/docs/buyer-guide) — metering, disputes and verification

## Protocol base

RTTP answers where and when; IQA answers whether. CRI 27 / CRI 28, IANA Provisional. Specifications: [rttp.com/URI](https://rttp.com/URI/) and [iqa.org/URI](https://iqa.org/URI/). The protocol crates live in [`rttp`](https://github.com/Aicent-Stack/rttp) and [`iqa-org`](https://github.com/Aicent-Stack/iqa-org).

## Try it

Send a task in the [playground](https://aicent.com/playground/), open the receipt link it returns, and run `verify_stamp.py` on the bundle yourself. If the numbers do not add up, you have the verifier and the public ledger — neither needs our permission.
