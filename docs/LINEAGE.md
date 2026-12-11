# Lineage audit

Walk `prev_manifest_sha256` set by `--prev` at seal time.

```text
proofpack lineage PACK [--search-root DIR] [--json]
```

## Triad rail `lineage`

| Status | Meaning |
|--------|---------|
| `unavailable` | Pack has no `prev` (unchained seal) |
| `satisfied` | Chain walked; prior packs found under search roots |
| `contradicted` | Missing prior, hash mismatch, cycle, or unreadable hop |

Search always includes the pack directory and its parent. Extra `--search-root` expands the index.

## Honesty

Local filesystem index only. Missing prior pack ≠ authorship. Satisfied ≠ complete history of the world.
