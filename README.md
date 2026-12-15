<p align="center">
  <a href="https://github.com/Gruver87/dup-proofpack">
    <img src="https://raw.githubusercontent.com/Gruver87/Gruver87/main/assets/card-dup-proofpack.png" alt="dup-proofpack — Cryptographic Seal & Residual Attack Surface" width="880" />
  </a>
</p>

# DUP ProofPack

[![CI](https://github.com/Gruver87/dup-proofpack/actions/workflows/ci.yml/badge.svg)](https://github.com/Gruver87/dup-proofpack/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/dup-proofpack.svg)](https://pypi.org/project/dup-proofpack/)
[![Glama](https://glama.ai/mcp/servers/Gruver87/dup-proofpack/badges/card.svg)](https://glama.ai/mcp/servers/Gruver87/dup-proofpack)
[![Serverdex](https://serverdex.io/brand/badge.svg)](https://serverdex.io/server/io-github-gruver87-dup-proofpack?utm_source=badge)

**Криптографическая фиксация и проверка целостности артефактов, логов и сборок с явным списком границ проверки.**

### Cinema (Presenter)

[![Watch ProofPack cinema EN](https://raw.githubusercontent.com/Gruver87/dup-presenter/main/docs/media/dup-proofpack-cinema-en-thumb.jpg)](https://github.com/Gruver87/dup-presenter/releases/download/media-dup-proofpack-cinema/dup-proofpack-cinema-en.mp4)

Flagship trailer (EN/RU, 1080p) — [`dup-presenter`](https://github.com/Gruver87/dup-presenter) · [**`media-dup-proofpack-cinema`**](https://github.com/Gruver87/dup-presenter/releases/tag/media-dup-proofpack-cinema).  
**Honesty:** trailer ≠ PASS ≠ authentic ≠ soak.

## Что делает

- **Seal** — хэш + claims + журнал в `.proofpack`.
- **Verify** — что печать защищает и что ещё можно оспорить.
- **Scorecard / redteam** — карта дыр (residual attack surface), без «оценки готовности».
- **Require** — operator policy gate перед действием агента.
- **Lineage** — цепочка `--prev` по локальному индексу.

## Установка

```bash
pip install dup-proofpack
```

## Быстрый старт

```bash
proofpack seal ./README.md --claim src=lab --close
proofpack verify ./README.md.proofpack
proofpack scorecard ./README.md.proofpack
```

Консоль (localhost): `proofpack-ui` → http://127.0.0.1:8799/

| Русский | English |
|---------|---------|
| ![пульт RU](docs/console/console-ru.png) | ![console EN](docs/console/console-en.png) |

## MCP (Cursor / Claude)

11 инструментов: hash, verify, redteam, diff, journal_verify, policy_check, seal_dry_run, seal, scorecard, require, lineage.

```json
{
  "mcpServers": {
    "dup-proofpack": {
      "command": "proofpack",
      "args": ["mcp"]
    }
  }
}
```

Подробнее: [`docs/MCP.md`](docs/MCP.md).

## Ключевые CLI-команды

| Команда | Что делает |
|---------|------------|
| `proofpack seal PATH` | Создать `.proofpack` |
| `proofpack verify PACK` | Проверить целостность + границы |
| `proofpack scorecard PACK` | Hole map / rails |
| `proofpack redteam PACK` | Residual attack surface |
| `proofpack require --policy` | Operator contract |
| `proofpack lineage` | Цепочка `--prev` |
| `proofpack-ui` | Local console |
| `proofpack mcp` | MCP stdio |

Полный CLI и peers (C2PA / Sigstore / SLSA): [`docs/GLOSSARY.md`](docs/GLOSSARY.md), [`docs/PEERS.md`](docs/PEERS.md), [`docs/SCORECARD.md`](docs/SCORECARD.md).

## Документация

| Doc | Topic |
|-----|--------|
| [`docs/MCP.md`](docs/MCP.md) | MCP tools |
| [`docs/CONSOLE.md`](docs/CONSOLE.md) | UI |
| [`docs/POLICY_GATE.md`](docs/POLICY_GATE.md) | Require / policy |
| [`docs/RELEASE_HONESTY.md`](docs/RELEASE_HONESTY.md) | Tag `v*` / OIDC |
| [`docs/PYPI.md`](docs/PYPI.md) | Wheel = distribution |

## License

MIT — [`LICENSE`](LICENSE). Cite: [`CITATION.cff`](CITATION.cff).

Author: **Uladzimir Dabranski (D.U.P.)** · Org: **DUP Labs**
