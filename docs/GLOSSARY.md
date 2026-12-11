# Glossary (plain language → author terms)

ProofPack marketing and peer tools use soft words. We keep a strict vocabulary.
This page translates the README “human” language into the names used in code and MCP.

| Plain language | Author term | Means |
|----------------|-------------|--------|
| Cryptographic seal for a file | **seal** / `.proofpack` | SHA-256 of bytes + manifest of claims/gaps |
| What was actually checked | **proves[]** | Integrity statements that survived verify |
| What was *not* proven | **does_not_prove[]** | Authorship, authenticity, PASS, readiness, … |
| Risks left after a green check | **Residual Attack Surface (RAS)** / `still_attackable[]` | Deterministic hole map — expected, not a “fail list” |
| Satisfied / broken / missing evidence | **Evidence Triad** | `satisfied` \| `contradicted` \| `unavailable` — missing ≠ ok |
| Map of all evidence rails | **Rail Scorecard** | Operator view of every rail + residuals — **no score** |
| Operator must-have rails | **Policy Gate** / `proofpack require` | `contract_met` + `failed_rails` — **not PASS** |
| Local clock vs real time | **temporal** / OTS / TSA | Without external stamp, sealed_at is attackable |
| Chain tip binding | **DUP L1 tip-bind** / tip quorum | Optional mesh tip witness — lab/prod profile dependent |
| Release digest bind | **Release Honesty** | GitHub OIDC attest of wheel digests — not SLSA theatre |
| Burn / rotate signing key | **key lifecycle** | Local notices — not a CA CRL |
| Prior pack chain | **lineage** | Walk `prev_manifest_sha256` on local disk |

## Hard refuses

Never emit as success vocabulary: `PASS`, `authentic`, `human-made`, `score_percent`,
`grade`, `mainnet_ready`, `soak_pass` (unless a sealed soak pack exists and is cited).

## Related

- [`SCORECARD.md`](SCORECARD.md) · [`POLICY_GATE.md`](POLICY_GATE.md) · [`PEERS.md`](PEERS.md)
- [`MCP.md`](MCP.md) · [`RELEASE_HONESTY.md`](RELEASE_HONESTY.md)
