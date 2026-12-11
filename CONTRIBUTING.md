# Contributing

Thanks for looking at **DUP ProofPack** (DUP Labs).

## Rules that keep the brand honest

1. **Fail-closed** — refuse silent green. `unavailable ≠ satisfied`.
2. **No dishonest vocabulary** in claims/docs: `PASS`, `authentic`, `human-made`,
   `score_percent`, `mainnet_ready`, invented soak.
3. **Peers sell valid; we sell the hole map** — Scorecard / RAS / Policy Gate stay that way.
4. **No C2PA embed / SLSA Build provenance theatre** — conflicts with Release Honesty.
5. Unit tests alone are fine for CLI/policy; live mesh/TSA/Rekor claims need sealed
   evidence under `evidence/` or an explicit `unavailable` note.

## Dev loop

```bash
pip install -e ".[dev]"
pytest -q
python scripts/seal_self_evidence.py   # optional self-evidence pack
```

## Docs map

Start at [`README.md`](README.md) → [`docs/PEERS.md`](docs/PEERS.md).

## License

MIT. By contributing you agree your changes are under the same license.
