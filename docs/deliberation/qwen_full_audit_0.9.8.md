# Qwen — полный аудит консоли dup-proofpack 0.9.8

См. также: `triple_audit_0.9.8.md` (principal после правок).

**Вердикт:** Не PASS. Не soak. Не 48h. Не релиз до коммита+CI.

## Что есть
- Loopback bind, Host guard, CSRF `X-ProofPack-Token` на POST, `ready=false`.
- Seal/Preview/Verify/Scorecard/Require/export-html/hash/share/journal/scratch.
- Open file / pack Folder / policy (PowerShell WinForms).
- RU/EN/ES/PT/DE chrome; данные карты дыр — EN.

## Дыры (на момент аудита; часть закрыта principal)
1. Карта дыр не из Verify — **исправлено в копирайте**.
2. Ready/Готово vs ready=false — **исправлено**.
3. Зелёная кнопка Verify до вердикта — **класс ok снят**.
4. Версии README/server.json/CITATION разъехались — **выровнены на 0.9.8**.
5. Нет X-Frame-Options — **добавлено DENY + CSP frame-ancestors**.
6. Диалоги Windows-only — **документировано**.
7. GET hash/journal без токена — backlog.
8. export-html без confirm_write — backlog.
9. UI не шлёт content= — backlog.

## Отказ
PASS, soak, authentic, C2PA, «CI green 0.9.8» до push, «Open на POSIX», «пять языков карты дыр».
