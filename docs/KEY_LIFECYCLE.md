# Key lifecycle (burn / rotate)

C2PA academia (2026) shows validators lag on certificate revocation. ProofPack **refuses** CA trust-list theatre.

Instead: an operator-local hash-chained notice log (`key_lifecycle.jsonl`) and a triad rail `key_status`.

## CLI

```text
proofpack key-burn [--reason TEXT] [--pubkey HEX]
proofpack key-rotate [--reason TEXT]
proofpack key-status [PACK] [--json]
```

- **burn** — append a terminal notice for a pubkey (current keygen key by default).
- **rotate** — burn current + force-generate a new Ed25519 keypair + rotate event.
- **key-status** — triad for a pack’s signing key, or for the local keygen key if no pack.

## Triad

| Status | Meaning |
|--------|---------|
| `unavailable` | Unsigned pack, or no lifecycle log on this machine |
| `satisfied` | Signed + log present + no burn/revoke for that pubkey |
| `contradicted` | Local burn/revoke_notice exists for the signing pubkey |

RAS residuals: `unsigned_revocation_story`, `signing_key_burned`.

## Honesty

Proves only: this machine recorded a notice. Does **not** prove global revocation, PKI, or authorship. Publish burn out-of-band if peers must learn.
