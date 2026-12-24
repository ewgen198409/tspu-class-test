# TSPU test 3.1 → 3.2 — changelog

Дата выпуска: 24.12.2026
Пакет: `luci-app-tspu-test` **3.2** (CLI `tspu-test`, ядро `tspu-class-test v3.0`)
Платформа: OpenWrt 23.05/24.x (opkg), 25.x (apk), 24.10.8 aarch64, Zapret2 в `/opt/zapret2`

## 1. Главное в 3.2

- **Транспорт**: кнопка «Остановить» справа от «Запустить проверку транспорта»;
  чекбокс «не останавливать Zapret2» — ниже кнопок; `act=stop` в controller.
- **Подбор**: кнопка «Остановить» перенесена в блок «Запуск» (справа от
  «Запустить подбор»).
- **Честные вердикты узлов googlevideo**: `yt_diag` и `do_run` различают
  IP-дроп и SNI-класс (TCP 443 есть, TLS не завершён); короткий root GET
  googlevideo больше не выдаётся за «адаптивный ТСПУ».
- **Валидатор**: многоступенчатые стратегии (`circular`/`strategy=N`)
  маркируются «НЕ ПРОВЕРЕНА» с объяснением, итог — «НЕДОСТАТОЧНО ДАННЫХ»,
  а не «стратегия НЕ работает».
- **Видео-проба SABR/UMP**: короткий GET Range — `inconclusive`, а не
  «служебный ответ 31 Б» и не «обрыв»; `state=stall` только при реальном
  обрыве (curl rc=28/56/18 и уже получено ≥4096 Б).
- **GGC-live-монитор**: fake-IP больше не считается сервером (`fake_only`);
  поток переносится на реальный IP при reply-паре; «Очистить» сначала гасит
  живой монитор; 30 с работают как 30 с, а не 300.
- **Страница «Устройства»**: кнопка «← Вернуться в „ТСПУ тест“»; для SABR/UMP
  ссылок — Range-проба 256 КБ (не в `<video>`); код 4 объясняется.
- **ttcore**: `tspu-test yt recover` — аварийное восстановление Zapret2 после
  `kill -9`/OOM; статус читается через `sed` (не падает на `msg=` с `;` и
  скобками); атомарная запись статуса; ранний сбой — `state=error`; таймер
  остатка по реальной скорости; пречек TCP 443 двухпутевой; живые имена из
  GGC-live/ytsniff добавляются автоматически (до 4); имена без `rrN---`
  принимаются.
- **Пакет**: `Description` и `Installed-Size` в control; установщик
  проверяет SHA-256 по `SHA256SUMS.txt`; пакетный корпус кандидатов
  (`ttcore/candidates.txt`) входит в пакет; ACL ужесточён; единый
  `ggc/google.awk`; `prerm` при удалении снимает GGC-ремап и возвращает
  Zapret2.
- **diag dns**: тишина при отсутствии `nodes.txt` (`tr -d '\r' ... 2>/dev/null`).
- **rrShow**: кнопка «Очистить» в rr-узлах реально очищает textarea
  (`if (ta) ta.value = lines.length ? lines.join('\n') : ''`).
- **CI 3.1**: `.github/workflows/build-apk.yml`.

## 2. Интерфейс

- Транспорт: `tra_btn_start` + `tra_btn_stop`, `traRunning`, `trStop()`,
  traLock исключает `tra_btn_stop`; чекбокс `tra_nostop` — под кнопками.
- Подбор: `sel_btn_stop` — в блоке «Запуск», рядом с `sel_btn_start`.
- Валидатор: статус `state=` всегда (idle на свежей установке).
- Профиль отпечатка: убраны сырые `profile=`/`hello=`/`label=`; сохранение
  и тест печатают человекочитаемый результат.
- `tspuCopy`/`tspuPrompt`/`tspuGenFetch` требуют маркер `=== конец отчёта ===`.
- `applyStatus` при `state=done` затирает устаревший «Идёт тест…».
- `diagRun`/`videoProbe` понимают `state=started fast=1`, `state=error`,
  `state=idle`.
- Кнопка «Проверить применённый ремап» и пояснения о применённости ремапа.

## 3. Вердикты и разбор

- `yt_diag`: DEADINFO (nslookup + curl `--resolve` `time_connect`), ветки
  «закрыт АДРЕСНО (IP-блок)» / «SNI-класса (TCP есть, TLS не завершён)» /
  «класс не определён»; итог `allsni` — «ВСЕ трудные узлы: TCP есть, TLS не
  завершён (SNI-класс/зависание) — это НЕ IP-дроп».
- `do_run`: PC-проба (пре-чек TCP 443 до узла) перед SUMMARY-проверкой;
  `awk -v PC` — ветки `V[p]` при `st == ""`; уточнённые `NT[p]`.
- `do_run`: SHORTGO — при `DMAX > 0` для googlevideo не «ТСПУ АДАПТИВНЫЙ»,
  а «повтор провалился на части TLS-проб … соединение ЖИВО; для googlevideo
  root GET это штатный короткий ответ».
- Валидатор: многоступенчатые стратегии (`circular`/`strategy=N`) —
  «НЕ ПРОВЕРЕНА» с объяснением (blockcheck2 видит только первую ступень).
- Видео-проба: `sabr=1` и короткий GET Range — `inconclusive`; `ump=`;
  `note=` про POST/UMP; `state=stall` только при реальном обрыве.
- SABR/UMP и код 4 `<video>` — объяснение на странице «Устройства».

## 4. Подбор (ttcore)

- `tspu-test yt recover` / `ttcore.sh recover` — аварийное восстановление
  Zapret2; `ttcore.sh status` подсказывает команду.
- Статус читается через `sed` (не `source`); атомарная запись.
- Ранний сбой — `state=error`; маркер `/tmp/tspu_yt.exit` не выдаётся за
  результат `_run`.
- Таймер остатка по реальной скорости.
- Пречек TCP 443 двухпутевой (через Zapret2 + напрямую); мёртвые адреса
  исключаются; живые имена из GGC-live/ytsniff добавляются автоматически.
- Формулировки отчёта: «недоступны именно эти адреса», а не «все стратегии
  бесполезны».
- Имена без `rrN---` (`sn-…`) принимаются.
- Валидатор: фикс path token (`.` в `TOKEN.txt` больше не ломает путь).

## 5. GGC-live-монитор

- fake-IP не считается сервером (`fake_only`); при reply-паре — перенос на
  реальный IP; счётчики не задваиваются.
- «Очистить» сначала останавливает живой монитор; пустой `samples=` больше
  не появляется.
- 30 с работают как 30 с, а не 300.
- `samples=` — реальные снимки `#SNAP`.

## 6. Пакет и установка

- `Description` + `Installed-Size` в control; описание и размер в заголовке
  страницы.
- Установщик: SHA-256 по `SHA256SUMS.txt`; при отсутствии сумм — стоп.
- Пакетный корпус кандидатов (`ttcore/candidates.txt`) входит в пакет.
- ACL ужесточён (удалён лишний `ubus.file`).
- Единый `ggc/google.awk`.
- `prerm` при удалении снимает GGC-ремап и возвращает Zapret2.
- `uninstall.sh` останавливает монитор и транспорт, убивает `_diag`/`_video`,
  чистит `/tmp/tspu_*`, `/tmp/class_*`, `/tmp/ttcore`.

## 7. CI

- `.github/workflows/build-apk.yml` (CI 3.1).

## 8. Методология

- §38 AGENTS.md: diff Bionic «было → стало» — не дубль; не искать дубли
  «на всякий случай».
- §39–§41 AGENTS.md: правки 22–24.12, релиз 3.2, открытые задачи.

## 9. Известные ограничения

- `diag dns` sync через SSH — висит (workaround: `diag start dns` +
  `diag status`, LuCI так и делает).
- §11: `xhr tmoMs`, `action_download` чанки — осталось (см. §22 AGENTS.md).
- Видео на конкретном узле `rr4---sn-4g5ednre` (stalling на data-фазе) —
  дробилка/универсальные 8–11 или WARP; не блокер 3.2.
- Windows-программа (Python + Tkinter) — отложена.
- Портирование генератора JS → Python — отдельная задача.

## 10. Обновление с 3.1

OpenWrt 24.x:
curl -L -o /tmp/tspu3.ipk https://github.com/saitkul/tspu-class-test/releases/latest/download/luci-app-tspu-test_3.2_aarch64_cortex-a53.ipk
opkg install --force-reinstall /tmp/tspu3.ipk

OpenWrt 25.x:
curl -L -o /tmp/tspu3.apk https://github.com/saitkul/tspu-class-test/releases/latest/download/luci-app-tspu-test_3.2_aarch64_cortex-a53.apk
apk add --allow-untrusted --force-non-repository /tmp/tspu3.apk

Для CLI-only архитектур — `...-cli.ipk` / `...-cli.apk`.

Конфиг Zapret2 и профиль отпечатка сохраняются. После установки — Ctrl+F5
в LuCI. Панель: **Службы → TSPU test**.