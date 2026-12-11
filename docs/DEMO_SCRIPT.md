# Live demo script (≈3 min)

Honesty opener (10s): «Мы не продаём valid — показываем карту дыр.»

## 1. Seal (40s)

```powershell
cd D:\DUP_Projects\dup-proofpack
pip install -e ".[dev]" -q
echo demo-bytes > demo.txt
proofpack seal .\demo.txt --claim src=presentation --close
```

Say: хеш + claims; claims ≠ proof.

## 2. Verify + RAS (40s)

```powershell
proofpack verify .\demo.txt.proofpack
proofpack redteam .\demo.txt.proofpack
```

Say: green integrity всё равно оставляет `still_attackable`.

## 3. Scorecard (40s)

```powershell
proofpack scorecard .\demo.txt.proofpack --json
```

Say: нет `pass` / `score_percent` — только triad + дыры.

## 4. Policy Gate (30s)

```powershell
proofpack require .\demo.txt.proofpack --policy .\examples\operator_policy.bytes.json
```

Say: `contract_met` — контракт оператора, не PASS. Если добавить `ots` в policy — честный FAIL.

## 5. Release Honesty (30s, optional if wheel present)

```powershell
gh attestation verify <wheel> --repo Gruver87/dup-proofpack `
  --signer-workflow Gruver87/dup-proofpack/.github/workflows/release.yml `
  --predicate-type https://github.com/Gruver87/dup-proofpack/predicate/release-honesty/v1
```

Say: тот же OIDC rail, opposite claim surface.

## Close (20s)

«Не C2PA. Не soak. Репо: github.com/Gruver87/dup-proofpack»
