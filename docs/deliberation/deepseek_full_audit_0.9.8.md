# DeepSeek — аудит ProofPack 0.9.8 (грязное дерево)

См. также: `triple_audit_0.9.8.md`.

**ENGINE:** локальный pytest на dirty tree — наблюдение одной машины, не CI/не PASS.  
**CONSOLE:** kit в исходниках; на момент аудита скринов не было (добавляются в этом же ритуале).

## Блокеры локального ship (на момент аудита)
- Незакоммиченное дерево
- Нет docs/console/*.png
- Диалог Open Windows-only без пометки
- Ready/Готово vs ready=false
- Verify обещан как источник карты
- CSRF без frame denial
- TEMP/ не в коммит

## После principal
Скриншоты RU/EN, правки копирайта/версий/frame headers. Остаётся: commit по «залей», CI, опционально tag/PyPI.

## REFUSE
PASS, soak, 48h, ops-ready, «консоль = весь CLI», «CSRF закрыт полностью», security audit, TEMP в релиз.
