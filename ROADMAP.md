# Protocol Alpha: план работ

Здесь собраны задачи по разработке протокола и приложений Protocol Alpha. Любой агент берёт отсюда следующую задачу и делает её по правилам [CLAUDE.md](CLAUDE.md). Спецификация лежит в [SPEC.md](SPEC.md).

## Как агенту взять задачу

1. Прочитай целиком CLAUDE.md, SPEC.md и этот файл.
2. Посмотри открытые pull request. Задача занята, если есть открытый PR, в заголовке которого стоит её номер, например `[T-03]`.
3. Возьми **первую** задачу из таблицы со статусом `todo`, у которой все зависимости в статусе `done` и которая не занята.
4. Создай ветку от свежей `main`. Открой PR в `main` как можно раньше, хотя бы черновиком, с заголовком `[T-xx] <название>`. Так другие агенты увидят, что задача занята.
5. Сделай задачу целиком по её описанию ниже. Если задача слишком большая для одного PR, раздели её на части `[T-xx.1]`, `[T-xx.2]` и опиши деление в первом PR.
6. В том же PR поменяй статус задачи в таблице на `done` и впиши номер PR. Задача станет `done` в `main` в момент слияния.
7. Дождись автоматического ревью. Исправь все замечания `BLOCKING` новыми коммитами в ту же ветку и ответь на них. После этого PR сольётся сам (CLAUDE.md, раздел 9). Если ревью поставило `needs-owner`, PR ждёт владельца.
8. Заверши работу отчётом: ссылка на PR, что реализовано, вывод трёх обязательных проверок, открытые вопросы. Следующую задачу бери после слияния, если владелец не сказал иначе.

Задачи с одинаковыми зависимостями можно делать параллельно разными агентами, если они не меняют одни и те же файлы. Колонка «Файлы» подсказывает, где возможен конфликт.

## Статус

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-01 | Спецификация v0.1.1 | | `SPEC.md` | done |
| T-29.15 | Размеры пакетов при внешнем IPv6 | T-01 | `SPEC.md`, `docs/{how-it-works,troubleshooting}.md` | done (PR #263) |
| T-02 | Каркас `alpha-core` и пакеты данных | T-01 | `crates/alpha-core/*`, `fuzz/*` | done (PR #1) |
| T-03 | Рукопожатие | T-02 | `crates/alpha-core/src/{kdf,handshake}.rs` | done (PR #5) |
| T-04 | Обфускация | T-03 | `crates/alpha-core/src/{obfs,header,padding}.rs`, `fuzz/*` | done (PR #8) |
| T-05 | Endpoint: сеансы, таймеры, разбор входящих пакетов | T-04 | `crates/alpha-core/src/endpoint/*` | done (PR #10) |
| T-05.1 | Скрыть содержимое пакетов при отладочном выводе ядра | T-05 | `alpha-core/src/{endpoint,obfs}`, `alpha-core/tests` | done |
| T-29.2 | Отброс одного пакета сверх MTU с сохранением сеанса | T-05 | `alpha-core`, `docs/architecture.md` | done (PR #259) |
| T-05.2 | Очищать IP-пакеты при удалении из очереди подключения | T-05 | `alpha-core/src/endpoint/mod.rs` | done |
| T-29.7 | Общий расчёт сроков для пачки исходящих пакетов | T-29.2 | `alpha-core/src/endpoint`, `alpha-core/tests` | done (PR #262) |
| T-29.7a | Сохранять ближайший срок таймера при запуске потоков клиента | T-14.7 | `client/threads.rs`, `client/threads/tests.rs` | done |
| T-29.7b | Сократить расчёт таймера при передаче данных с тремя и более пирами | T-29.7, T-29.7a | `client/threads.rs`, `client/threads/tests.rs` | done |
| T-29.7c | Сократить время расчёта ближайшего срока таймера клиента | T-29.7b | `endpoint/mod.rs` | done |
| T-29.23 | Обновлять окно принятых номеров без сдвига всей карты | T-02 | `alpha-core/src/replay.rs`, `alpha-core/benches/core.rs` | done (PR #321) |
| T-29.5a | Размеры IP-пакетов для учёта отправки | T-29.7 | `alpha-core/src/endpoint`, `alpha-core/tests` | done (PR #267) |
| T-29.5b | Учёт отправки клиента после принятия пакетов транспортом | T-29.5a | `client`, `transport/https_client.rs` | done (PR #270) |
| T-29.16 | Ожидание готовности сокета Windows | T-29.5b | `client/threads` | done (PR #280) |
| T-06 | CLI: ключи и конфигурация | T-02 | `crates/alpha-cli/*` | done (PR #11) |
| T-06.1 | Скрыть путь HTTPS и ключи пира при отладочном выводе профиля | T-06 | `alpha-cli/src/{config,profile}.rs`, `profile/tests.rs` | done |
| T-29.3 | Индекс точных адресов и подсетей | T-06 | `routing.rs` | done (PR #260) |
| T-29.3a | Сверять префиксы IPv4 и IPv6 по маске сети | T-29.3 | `routing.rs` | done (PR #331) |
| T-29.3b | Ускорить поиск в плотных таблицах подсетей | T-29.3a | `routing.rs` | done |
| T-29.26 | Выделять место для всей пачки при подготовке отправки | T-14 | `endpoint/mod.rs` | done |
| T-29.26a | Хранить длины дополнений для коротких пачек на стеке | T-29.26 | `endpoint/mod.rs` | done |
| T-07 | Linux: UDP, TUN, клиент и сервер | T-05, T-06 | `crates/alpha-cli/*`, `scripts/*` | done (PR #12) |
| T-29.13 | Настройка ядер CPU для промежуточного узла | T-07 | `deploy/*`, `docs/console.md` | done (PR #264) |
| T-08 | Windows-клиент через wintun | T-07 | `crates/alpha-cli/src/platform/windows*` | done (PR #13) |
| T-29.1 | Тесты службы Windows без прав администратора | T-08 | `service/windows/tests.rs` | done (PR #258) |
| T-29.1a | Дождаться ручного подключения перед проверкой автоправил | T-29.1 | `service/server/tests.rs` | done (PR #300) |
| T-28.2a | Отложить действие по правилам до подтверждения сети | T-20 | `service/server/{auto,tests}.rs` | done (PR #306) |
| T-09 | Сквозные тесты и проверка обфускации в CI | T-07 | `tests/e2e/*`, `scripts/*`, `.github/workflows/*` | done (PR #14) |
| T-29.18 | Точное время сеанса при коррекции часов | T-09 | `alpha-android`, `client/tests.rs` | done (PR #288) |
| T-29.18a | Единый отсчёт времени в тестах диагностики | T-29.18 | `diagnose.rs` | done (PR #301) |
| T-29.18b | Собирать тесты диагностики без аппаратных 64-битных атомарных операций | T-29.18a | `diagnose.rs` | done (PR #332) |
| T-10 | Производительность и бенчмарки | T-09 | `crates/*/benches/*`, горячие пути | done (PR #15, #16, #17, #18) |
| T-29.14 | Стенд проверки скорости и просадок на двух участках | T-10 | `scripts/bench-cascade*`, `docs/benchmarks.md` | done (PR #272) |
| T-29.14c | Задавать скорость всех потоков стенда вместе | T-29.14a | `scripts/bench-cascade*.mjs`, `docs/benchmarks.md` | done (PR #317) |
| T-29.14g | Сохранять транспорт первого участка и длительность замера в JSON | T-29.14f | `scripts/bench-cascade*.mjs`, `docs/benchmarks.md` | done (PR #327) |
| T-29.14h | Сравнивать парные замеры скорости, задержки и затрат CPU | T-29.14g | `scripts/compare-cascade*.mjs`, `docs/benchmarks.md` | done (PR #328) |
| T-29.14t | Сравнивать затраты CPU в пользовательском режиме и в ядре по парам запусков | T-29.14h | `scripts/compare-cascade*.mjs`, `docs/benchmarks.md` | done |
| T-29.14w | Сравнивать загрузку закреплённого CPU, доли softirq и steal в парных замерах | T-29.14t | `scripts/compare-cascade*.mjs`, `docs/benchmarks.md` | done |
| T-29.14n | Сравнивать принятый объём с планом за весь запуск, включая прогрев | T-29.14h | `scripts/compare-cascade*.mjs`, `docs/benchmarks.md` | done |
| T-29.14o | Сравнивать сборки на транзитном узле с неизменными клиентом и выходом | T-29.14i | `scripts/bench-cascade*`, `docs/benchmarks.md` | done |
| T-29.14p | Выбирать, какой узел устанавливает соединение на втором участке стенда | T-29.14o | `scripts/{bench,compare}-cascade*`, `docs/benchmarks.md` | done |
| T-29.14x | Проверять оба варианта транзита и восстановление после обрыва в изолированной сети | T-29.14p | `scripts/transit-smoke.sh`, `docs/transit.md` | done |
| T-29.14r | Собирать два коммита в отдельных каталогах для сравнения на стенде | T-29.14i | `scripts/build-cascade-pair*.sh`, `docs/benchmarks.md` | done |
| T-29.14j | Закреплять оба процесса транзитного узла за одним CPU на стенде | T-29.14i | `scripts/bench-cascade*`, `scripts/compare-cascade*`, `docs/benchmarks.md` | done |
| T-29.14v | Измерять занятость выбранного CPU и обработку прерываний на стенде каскада | T-29.14j | `scripts/bench-cascade*.mjs`, `docs/benchmarks.md` | done |
| T-29.14i | Запускать парное сравнение двух сборок на стенде каскада | T-29.14h | `scripts/bench-cascade-pair.mjs`, `scripts/compare-cascade.test.mjs`, `docs/benchmarks.md` | done (PR #337) |
| T-29.14k | Показывать влияние порядка запусков и самые медленные передачи в парном замере | T-29.14i | `scripts/bench-cascade-pair.mjs`, `scripts/compare-cascade.test.mjs`, `docs/benchmarks.md` | done |
| T-29.14l | Проверять часы Linux перед замером каскада | T-29.14 | `alpha-cli/examples/bench_clock.rs`, `docs/benchmarks.md` | done |
| T-29.14d | Сверять объём приёма по потокам при расхождении счётчиков iperf3 | T-29.14a | `scripts/bench-cascade*.mjs`, `docs/benchmarks.md` | done (PR #315) |
| T-29.14a | Процессорное время и память обоих процессов на транзитном узле | T-29.14 | `scripts/bench-cascade*`, `docs/benchmarks.md` | done (PR #313) |
| T-29.14b | UDP через IPv6 на первом участке стенда по выбору | T-29.14a | `scripts/bench-cascade*.sh`, `docs/benchmarks.md` | done (PR #314) |
| T-29.14e | Убирать просроченные запросы задержки во время замера | T-29.14 | `scripts/bench-cascade*.mjs` | done (PR #320) |
| T-29.14m | Указывать направление и причину отклонения отчёта iperf3 | T-29.14d | `scripts/bench-cascade*.mjs` | done |
| T-29.14q | Считать пропущенные подряд ответы UDP при тесте каскада | T-29.14m | `scripts/{bench,compare}-cascade*.mjs`, `docs/benchmarks.md` | done |
| T-29.14s | Показывать время CPU при транзите отдельно в пользовательском режиме и в ядре | T-29.14a | `scripts/bench-cascade*.mjs`, `docs/benchmarks.md` | done |
| T-29.14f | Считать прямой и обратный трафик на обоих участках стенда | T-29.14e | `scripts/bench-cascade*`, `docs/benchmarks.md` | done (PR #324) |
| T-29.14u | Учитывать пропуски при расчёте задержки для 95% запросов | T-29.14q | `scripts/{bench,compare}-cascade*.mjs`, `docs/benchmarks.md` | done |
| T-29.25a | Собирать профили четырёх процессов Alpha на стенде IPv6 | T-29.14f | `scripts/bench-cascade*.sh`, `docs/benchmarks.md` | done (PR #325) |
| T-29.25b | Проверять и собирать Linux-бинарник по профилю каскада | T-29.25a | `scripts/build-pgo*.sh`, `docs/benchmarks.md` | done (PR #326) |
| T-29.25c | Проверять неизменность профилей LLVM во время сборки | T-29.25b | `scripts/build-pgo*.sh`, `docs/benchmarks.md` | done |
| T-29.25d | Разделить промежуточные файлы Cargo по этапам сборки с PGO | T-29.25c | `scripts/build-pgo*.sh`, `docs/benchmarks.md` | done |
| T-29.30c | Разрешать обратный путь только для проверенных соединений на выходе Linux | T-29.29a | `scripts/transit/linux` | done |
| T-29.30d | Проверять обратную связь с клиентом перед ускорением на Linux | T-29.30c, T-29.30a | `scripts/transit/linux` | done |
| T-29.30e | Считать в проверке маршрутов только пакеты IPv4 | T-29.30c | `scripts/transit/linux/policy-test.sh` | done |
| T-29.30a | Проверять двустороннюю передачу через выбранный интерфейс Linux | T-29.27b | `bin/alpha-probe` | done |
| T-29.30b | Запускать проверку пути при готовности клиента в OpenWrt | T-29.30a | `scripts/transit/openwrt` | done |
| T-11 | Укрепление, документация, релизы | T-07 | `.github/workflows/*`, `README.md`, `docs/*` | done (PR #19, #20) |
| T-12 | Скорость выше `wireguard-go` | T-10 | `crates/alpha-core/src/{data,endpoint}*`, `crates/alpha-cli/src/platform/*` | done |
| T-29.17 | Проверка sendmmsg при перестановке датаграмм | T-12 | `platform/dataplane.rs` | done (PR #286) |
| T-29.17a | Тесты клиента узнают UDP-порт после запуска сервера | T-29.17 | `client.rs`, `client/` | done |
| T-13 | Второй транспорт: настоящий HTTPS | T-12 | `SPEC.md`, `crates/alpha-cli/src/transport/*`, `scripts/*` | done |
| T-29.19 | Отдельный учёт раннего сброса и нехватки места | T-29.11c | `transport/mod.rs`, `docs/architecture.md` | done (PR #289) |
| T-29.20 | Причины потерь на приёме HTTP/2 и WebSocket | T-29.19 | `transport`, `docs/architecture.md` | done (PR #291) |
| T-29.21 | Совместная отправка готовых сообщений WebSocket | T-29.20 | `transport/{mod,https,https_client}.rs` | done (PR #297) |
| T-29.22 | Выбор BBR для исходящего HTTPS-соединения в Linux | T-29.21 | `config`, `client`, `transport/https_client`, `docs/configuration.md` | done (PR #302) |
| T-29.22a | Выбор BBR для клиента HTTPS через UCI | T-29.22 | `platform/openwrt`, `netifd`, `docs/openwrt.md` | done (PR #303) |
| T-29.28a | Проверять настройки двух независимых сторон транзитного узла до запуска | T-29.22 | `bin/alpha-bridge/{main,setup,policy}.rs` | done |
| T-29.28b | Проверять направление и адреса пакета до пересылки между двумя сеансами | T-29.28a | `alpha-bridge/policy`, `fuzz` | done |
| T-29.28c | Передавать проверенные пакеты между независимыми сеансами Alpha в памяти | T-29.28b | `alpha-bridge/bridge.rs`, `bridge/tests.rs` | done |
| T-29.28d | Запускать транзит UDP и HTTP/2 в одном процессе Linux без промежуточных TUN | T-29.28c | `alpha-bridge/{main,runtime}.rs` | done |
| T-29.28f | Восстанавливать порядок подтверждённых пакетов UDP перед пересылкой на мосту | T-29.28d | `bin/alpha-bridge/bridge.rs`, `bridge/tests.rs` | done |
| T-29.31 | Настраивать очередь приёма UDP для транзита в Linux без изменения системных лимитов | T-29.28d, T-29.27a | `bin/alpha-bridge`, `bin/alpha-relay`, `udp_family`, `docs/transit.md` | done (PR #448) |
| T-29.32 | Замерять скорость обоих направлений транзита, задержку и потери в очереди UDP | T-29.31 | `scripts/transit-smoke.sh`, `scripts/transit-smoke.test.sh`, `docs/transit.md` | done (PR #449) |
| T-29.33 | Проверять параметры стенда в CI и объяснять причины отклонения замера | T-29.32 | `scripts/transit-smoke.sh`, `scripts/transit-smoke.test.sh`, `.github/workflows/ci.yml` | done (PR #450) |
| T-29.22b | Настройка BBR для клиента HTTPS в LuCI | T-29.22a | `openwrt/files/www`, `openwrt/po`, `openwrt/tests` | done (PR #304) |
| T-29.27b | Закреплять исходящий UDP-порт клиента без смены его роли | T-10 | `client`, `config`, `profile`, `openwrt/settings`, `docs/configuration.md` | done |
| T-29.27c | Передавать исходящий UDP-порт из UCI в клиент OpenWrt | T-29.27b | `platform/openwrt`, `netifd`, `openwrt/tests`, `docs/openwrt.md` | done |
| T-29.29a | Выбирать второй путь после проверенного ответа на запрос клиента | T-29.27b | `routing/return_path.rs`, `packet.rs` | done |
| T-29.29b | Проверить повторное открытие потока и возврат на основной путь | T-29.29a | `return_path/tests.rs`, `fuzz/return_path` | done |
| T-29.29c | Разделить подготовку отправки и приём сообщения конкретного сеанса | T-29.29b | `platform/dataplane.rs` | done |
| T-29.29d | Разделить состояние двух сеансов в клиенте OpenWrt | T-29.29c | `platform/dataplane/transit.rs`, `linux.rs` | done |
| T-29.29e | Включать второй путь по явным параметрам клиента OpenWrt | T-29.29d | `platform/openwrt/settings.rs`, `alpha.sh` | done |
| T-29.27d | Останавливать перезапуски netifd при занятом порте клиента | T-29.27c | `platform/openwrt`, `openwrt`, `docs/openwrt.md` | done |
| T-29.27f | Восстанавливать порядок подтверждённых пакетов HTTPS от ретранслятора | T-14.17 | `platform/dataplane.rs` | done |
| T-14 | Максимальная скорость | T-12 | `crates/alpha-core/src/{data,endpoint}*`, `crates/alpha-cli/src/platform/*`, `crates/alpha-cli/src/client*`, `docs/benchmarks.md`, `scripts/bench-pair.sh` | done (PR #43, #46, #55, #56, #59, #63, #67, #70, #74, #76, #79, #84) |
| T-14.7a | Очищать пропущенные пакеты в поточном клиенте | T-14.7 | `client/threads.rs`, `client/threads/tests.rs` | done |
| T-29.9a | Распределение IP-потоков между каналами | T-14 | `alpha-cli/src/flow.rs`, `fuzz` | done (PR #266) |
| T-29.9b | Проверка профилей многоканального участка | T-29.9a | `alpha-cli`, `docs/cli.md` | done (PR #269) |
| T-29.9c | Запуск группы каналов для одного туннеля | T-29.9b | `platform`, `transport/https` | done (PR #277) |
| T-29.9j | Оставлять место хотя бы для одного сообщения в каждой очереди приёма | T-29.9c | `platform/{channels,dataplane,linux}.rs` | done |
| T-29.9d | Изолированная проверка многоканального участка | T-29.9c | `scripts/channels-test.sh`, `docs` | done (PR #282) |
| T-29.9f | Загрузка процессора и память в тесте каналов | T-29.9d | `scripts/channels-test.sh`, `docs/channels.md` | done (PR #295) |
| T-29.9g | Одинаковая задержка при установке соединения и замере | T-29.9f | `scripts/channels-test.sh`, `docs/channels.md` | done (PR #296) |
| T-29.9h | Различать недоступные счётчики TCP и отсутствие трафика при проверке каналов | T-29.9g | `scripts/channels-test*.sh`, `docs/channels.md` | done |
| T-15 | Клиент для macOS и общий клиентский цикл | T-13 | `crates/alpha-cli/src/{lib,config,keys,routing,client}*`, `crates/alpha-cli/src/platform/{mod,windows,macos,macos_net}.rs`, `docs/macos.md` | done (PR #64) |
| T-15.1a | Очищать буфер TUN в асинхронном клиенте | T-15.1 | `client.rs`, `client/tests.rs` | done |
| T-16 | Клиент для Android: ядро и VpnService | T-13 | `crates/alpha-android/*`, `crates/alpha-cli/src/trace*`, `apps/{settings,build}.gradle.kts`, `apps/gradle/*`, `apps/tunnel-api/*`, `apps/tunnel/*`, `fuzz/*`, `docs/android.md` | done (PR #66) |
| T-29.4b | Переподключение при смене адреса Linux | T-29.4 | `platform/dataplane`, `transport/https_client` | done (PR #274) |
| T-17 | HTTPS-транспорт и автопереход на Windows | T-13 | `crates/alpha-cli/src/platform/{mod,windows}.rs`, `crates/alpha-cli/src/transport/select.rs` | done |
| T-29.4 | Подключение HTTPS без ожидания секундного таймера | T-17 | `client`, `transport`, `platform/dataplane.rs` | done (PR #261) |
| T-29.24 | Сохранять одно ожидание отключения на весь сеанс HTTP/2 | T-29.4 | `transport/https_client.rs` | done (PR #322) |
| T-29.24a | Проверять завершение сеанса после закрытия клиента HTTPS | T-29.24 | `transport/https_client.rs` | done |
| T-29.27a | Передавать пакеты одного UDP-клиента через HTTP/2 по IPv6 без раскрытия трафика на промежуточном узле | T-29.24a | `bin/alpha-relay`, `transport/https_client.rs` | done |
| T-29.27e | Принимать объединённые пакеты UDP на ретрансляторе в Linux | T-29.27a | `alpha-relay`, `client/threads/batch` | done |
| T-29.6 | Ожидание места в очереди HTTPS по сигналу | T-29.4 | `transport/{mod,https,https_client}.rs` | done (PR #265) |
| T-29.8a | Чтение записей без лишней копии | T-29.6 | `transport/records.rs` | done (PR #275) |
| T-29.8b | Пакетная отправка через HTTP/2 | T-29.8a | `transport` | done (PR #278) |
| T-29.8c | Повторное использование буферов TUN при разных размерах пачки | T-29.8b | `platform/dataplane.rs` | done (PR #298) |
| T-14.13a | Очищать исходный кадр и пропущенные пакеты TUN в Linux | T-14.13 | `platform/dataplane.rs` | done |
| T-29.8d | Ограничить рост буфера при отправке записей HTTP/2 разного размера | T-29.8b | `transport/records.rs` | done (PR #323) |
| T-29.8f | Освобождать принятые записи HTTPS без пополнения запаса UDP в Linux | T-29.8d | `platform/dataplane.rs` | done |
| T-29.11c | Счётчики процессов и соединений | T-29.8b | `transport`, `docs/architecture.md` | done (PR #283) |
| T-29.11d | Выдача метрик для наблюдателя | T-29.11c | `platform/linux`, `alpha-managed@.service` | done (PR #285) |
| T-18 | Постквантовая аутентификация (SPEC 0.2) | T-13 | `SPEC.md`, `crates/alpha-core/src/{handshake,handshake_v2,kem,assembly,obfs,constants}.rs`, `crates/alpha-core/src/endpoint/*`, `crates/alpha-cli/src/{keys,config,client,diagnose,main}.rs`, `crates/alpha-cli/src/platform/linux.rs`, `scripts/netns-test.sh`, `fuzz/*` | done |
| T-29.9e | Проверка переключения и возврата каналов | T-29.9c | `dataplane`, `docs/cli.md` | done (PR #290) |
| T-29.9i | Проверить возврат потока после обрыва всех соединений | T-29.9e | `platform/dataplane/parallel.rs` | done |
| T-20 | GUI-клиент в духе WG Tunnel (Android и компьютеры) | T-15, T-16 | `apps/{autotunnel,ui,app,desktop}/*`, `apps/settings.gradle.kts`, `apps/gradle/libs.versions.toml`, `crates/alpha-cli/src/service*`, `docs/{desktop-app,desktop-service,android}.md` | done (PR #51, #58, #77, #80, #83, #91–#101); до выпуска ручная проверка на устройствах, см. раздел T-20 |
| T-28.2c | Учитывать непроверенные исключения Wi-Fi в правилах доверия и выбора профиля | T-20 | `service/rules`, `apps/autotunnel`, `docs/android.md` | done (PR #308) |
| T-29.12a | Графики скорости и задержки с показателями процессов Alpha | T-29.10a | `admin/web`, `deploy/tests` | done (PR #273) |
| T-29.12b | Скорость каждого клиента в панели | T-29.12a | `admin/web`, `deploy/tests` | done (PR #279) |
| T-29.12c | История просадок и сопутствующих событий | T-29.12b | `admin/web`, `deploy/tests` | done (PR #284) |
| T-21.3 | Подготовить профиль приложения на OpenWrt | T-21 | `platform/openwrt`, `docs/openwrt.md` | done |
| T-21.4 | Показывать профили, выданные на роутере | T-21.3 | `platform/openwrt`, `openwrt/files/usr/share/rpcd` | done |
| T-21.5 | Проверять доступ гостя и домашнего клиента на OpenWrt | T-21.4 | `platform/openwrt`, `docs/openwrt.md` | done |
| T-21.6 | Проверять изменения на копии конфигурации OpenWrt | T-21.5 | `platform/openwrt`, `docs/openwrt.md` | done |
| T-21.7 | Выдавать и отзывать профили на сервере OpenWrt | T-21.6 | `platform/openwrt`, `docs/openwrt.md` | done |
| T-21.8 | Выдавать TOML и QR через rpcd на OpenWrt | T-21.7 | `platform/openwrt`, `openwrt/files/usr/share/rpcd` | done |
| T-21.9 | Управлять профилями клиентов в LuCI | T-21.8 | `openwrt/files`, `openwrt/po`, `openwrt/tests` | done |
| T-21 | Общий профиль приложений и постквантовые ключи в нём | T-16, T-18 | `crates/alpha-cli/src/profile*`, `crates/alpha-android/*`, `apps/tunnel-api/*`, `apps/tunnel/*`, `fuzz/fuzz_targets/app_profile.rs`, `docs/android.md` | done |
| T-22 | Документация, вики, README и лицензия | T-11 | `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE-*`, `docs/*` (кроме `android.md`, `benchmarks.md`, `macos.md`) | done (PR #72) |
| T-23 | Исправления по итогам документации | T-22 | по подзадачам, см. раздел T-23 | done (PR #73, #75, #78, #81, #82, #85, #87, #88, #89, #90) |
| T-29.10a | Сквозной замер скорости из командной строки | T-23 | `admin/{speed,measure,observer}`, `deploy` | done (PR #268) |
| T-29.10b | Доступ к сквозному замеру из панели | T-29.10a | `admin`, `web/audit` | done (PR #271) |
| T-29.10c | Сквозной замер в панели | T-29.10b, T-29.12c | `admin/web`, `deploy/tests` | done (PR #287) |
| T-29.10d | Устойчивый к переводу часов срок разрешения на замер | T-29.10c | `admin/speed.rs`, `deploy/alphactl.sh` | done (PR #299) |
| T-24 | Подготовка к первому выпуску | T-23 | по подзадачам, см. раздел T-24 | done (PR #212, #214–#235); ручная проверка на устройствах по `docs/release-checklist.md` |
| T-24.10a | Восстанавливать резервный запрет маршрутизации при запуске участка каскада | T-24.10 | `deploy/{network,tests/network}.sh` | done |
| T-24.11a | Выдавать файл TOML и QR-код PNG в панели клиентов | T-24.11 | `crates/alpha-cli/src/admin/web`, `deploy/tests/panel.test.mjs`, `docs/console.md` | done |
| T-29.11a | Совместимый формат наблюдения за процессами | T-29.10a | `admin/{observer,observation}.rs` | done (PR #276) |
| T-29.11b | Метрики участков и смена поколения счётчиков | T-29.11a | `admin/{metrics,observer}` | done (PR #281) |
| T-25 | Установка приложения без ручных шагов | T-20 | `apps/desktop/*`, `scripts/{msi-test.ps1,windows/*}`, `.github/workflows/desktop-packages.yml`, `docs/*` | done (PR #237) |
| T-25.2 | Установка приложения и службы на macOS одним PKG | T-25 | `apps/desktop`, `scripts/macos`, `.github/workflows`, `docs` | done (PR #421) |
| T-28.2d | Проверка поддержки автоправил при смене версии службы | T-28.2b, T-28.2c | `apps/desktop`, `docs/desktop-app.md` | done (PR #309) |
| T-28.2e | Дождаться хранилища профилей при повторном подключении к службе | T-28.2d | `apps/desktop` | done (PR #310) |
| T-28.2h | Проверить ручную остановку на Wi-Fi без имени и переход на кабель | T-28.2b | `service/server/tests.rs` | done (PR #319) |
| T-28.5 | Сохранить порядок снимка и событий при подключении к службе | T-20 | `ServiceConnection.kt`, `ServiceConnectionTest.kt` | done (PR #335) |
| T-26 | Автообновление клиентов | T-25 | `crates/alpha-cli/src/{update,service}*`, `crates/alpha-android/*`, `apps/*`, `.github/workflows/release.yml`, `docs/*` | done (PR #239, #240, #242, #244, #247, #248, #250, #251, #252, #358) |
| T-27 | Журнал подключений в приложениях | T-20, T-24 | `crates/alpha-cli/src/{journal,client,service}*`, `crates/alpha-android/*`, `apps/*`, `docs/*` | done (PR #241, #243, #246, #249) |
| T-27.4 | Причина обрыва HTTPS в журнале клиента | T-27 | `journal`, `transport/https_client.rs`, `docs/desktop-service.md` | done (PR #410) |
| T-27.5 | Отчёт о сбоях без адресов и имён профилей | T-27.4 | `apps/ui`, `docs/desktop-service.md` | done (PR #411) |
| T-27.6 | Поиск по журналу и выгрузка диагностики | T-27.5 | `apps/ui`, `docs/desktop-service.md` | done (PR #412) |
| T-27.7 | События для диагностики на iPhone | T-27.4 | `crates/alpha-android/src/ios*`, `apps/ios/Bridge` | done (PR #413) |
| T-27.8 | Сохранять причину остановки на iPhone | T-27.7 | `apps/ios/{PacketTunnel,Shared,Tests}` | done (PR #414) |
| T-27.9 | Экран диагностики на iPhone | T-27.8 | `apps/ios/{App,Tests}`, `docs/ios.md` | done (PR #415) |
| T-27.10 | Причины остановки службы Android | T-27.6 | `apps/{tunnel,ui}`, `crates/{alpha-cli,alpha-android}`, `docs` | done (PR #416) |
| T-27.11 | Чтение журнала iPhone после обновления | T-27.8 | `apps/ios/{Shared,Tests}` | done (PR #417) |
| T-27.12 | Порядок событий при коротком подключении HTTPS | T-27.4 | `crates/alpha-cli/src/client*` | done (PR #418) |
| T-27.13 | Время с первого предупреждения и с потери сессии | T-27.9, T-27.12 | `apps/{ui,ios}`, `docs` | done (PR #419) |
| T-27.14 | Причина отказа при проверке сертификата HTTPS | T-27.13 | `alpha-cli`, `alpha-android`, `apps/{ui,ios}` | done (PR #420) |
| T-28.3 | Проверка пути XDG в тестах приложения на Windows и Unix | T-20 | `apps/desktop`, `StorageTest.kt` | done (PR #305) |
| T-28.4 | Применять начальное состояние службы до первой команды приложения | T-20 | `ServiceTunnelBackend.kt`, `CodecAndBackendTest.kt` | done (PR #334) |
| T-28 | Удобство настольного приложения | T-20, T-27 | `apps/{desktop,tunnel-api,ui}/*`, `service/*`, `docs/*` | по подзадачам, см. раздел T-28 |
| T-28.2b | Автовключение туннеля по сети в службе Windows | T-20 | `service/windows`, `docs/desktop-service.md` | done (PR #307), проверка Wi-Fi на устройстве впереди |
| T-28.2f | Подсказки Windows в правилах сети и в профиле | T-28.2b, T-28.2c | `apps/desktop`, `apps/ui` | done (PR #311) |
| T-28.2g | Проверка службы Windows при смене сети перед выпуском | T-28.2f | `docs/release-checklist.md` | done (PR #316), сценарий для проверки на устройстве |
| T-29 | Скорость и наблюдение каскада | T-24 | по подзадачам, см. раздел T-29 | по подзадачам, см. строки T-29.x |
| T-30.1 | Запуск клиента и сервера в Entware без замены маршрутов Keenetic | T-07 | `platform/keenetic.rs`, `platform/linux.rs`, `keenetic/tests` | done (PR #422) |
| T-30.2 | Подключение к штатному OpkgTun и команды KeeneticOS для политик | T-30.1 | `platform/keenetic`, `platform/linux.rs`, `keenetic/tests/link.sh` | done (PR #423) |
| T-30.3 | Регистрация свободного OpkgTun через утилиту ndmc | T-30.2 | `platform/keenetic.rs`, `platform/keenetic/register.rs`, `platform/keenetic/tool.rs` | done (PR #424) |
| T-30.4 | Импорт профилей приложений и закрытое хранилище Entware | T-30.3 | `alpha-cli/src/main.rs`, `platform/keenetic`, `keenetic/tests/import.sh` | done (PR #425) |
| T-30.5 | Создание сервера, выдача и отзыв индивидуальных профилей | T-30.4 | `platform/keenetic`, `keenetic/tests/peers.sh` | done (PR #426) |
| T-30.6 | Состояние сессий и трафик для локальной панели | T-30.5 | `platform/keenetic`, `platform/linux.rs`, `platform/dataplane.rs`, `keenetic/tests/peers.sh` | done (PR #427) |
| T-30.7 | Автозапуск и восстановление независимых туннелей | T-30.6 | `platform/keenetic`, `keenetic/tests/service.sh` | done (PR #428) |
| T-30.8 | Локальный доступ к состоянию туннелей по SSH и HTTPS | T-30.7 | `platform/keenetic/panel.rs`, `platform/keenetic/panel/auth.rs`, `keenetic/tests/panel.sh` | done (PR #429) |
| T-30.9 | Изменение профилей и управление доступом из панели | T-30.8 | `platform/keenetic/panel`, `supervisor.rs`, `fuzz/keenetic_request`, `keenetic/tests/actions.sh` | done (PR #430) |
| T-30.10 | Локальная выдача QR и файла профиля на Entware | T-30.9 | `platform/qr.rs`, `platform/router_tool.rs`, `platform/keenetic`, `platform/openwrt/profiles.rs`, `keenetic/tests` | done (PR #431) |
| T-30.11 | HTTPS на сервере и выбор транспорта при выдаче профиля | T-30.10 | `platform/keenetic/server.rs`, `platform/keenetic/panel`, `keenetic/tests` | done (PR #432) |
| T-30.12 | Управлять подключениями и видеть состояние и журнал на компьютере и телефоне | T-30.11 | `platform/keenetic/web`, `keenetic/tests/panel.sh` | done (PR #433) |
| T-30.13 | Импортировать профили клиентов и создавать серверы в панели Keenetic | T-30.12 | `platform/keenetic/web/editor.js`, `keenetic/tests/panel.sh` | done (PR #434) |
| T-30.14 | Регистрировать OpkgTun из панели и проверять команды для политик KeeneticOS | T-30.13 | `platform/keenetic/register.rs`, `platform/keenetic/web/native.js`, `keenetic/tests/actions.sh` | done (PR #435) |
| T-30.15 | Выдавать и отзывать доступ к серверу через QR и TOML, выбирать HTTPS в панели | T-30.14 | `platform/keenetic/web/devices.js`, `keenetic/tests/qr.cjs` | done (PR #436) |
| T-30.16 | Собирать пакеты Entware для MIPS, MIPSel и ARM64 | T-30.15 | `openwrt/compile.sh`, `keenetic/build.sh`, `keenetic/ipk.sh`, `keenetic/tests/package.sh` | done (PR #437) |
| T-30.17 | Запускать панель и профили вместе с Entware и сохранять ключи при обновлении | T-30.16 | `platform/keenetic/panel.rs`, `keenetic/S99protocol-alpha`, `keenetic/postinst`, `keenetic/prerm`, `keenetic/tests/init.sh` | done (PR #438) |
| T-30.18 | Собирать общий архив и подбирать пакет по архитектуре Entware | T-30.17 | `keenetic/install.sh`, `keenetic/bundle.sh`, `keenetic/tests/installer.sh` | done (PR #439) |
| T-30.19 | Отличать ожидание трафика от попытки установить сеанс и ошибки запуска | T-30.18 | `platform/keenetic/web/status.js`, `keenetic/tests/status.cjs` | done (PR #440) |
| T-30.20 | Сохранять локальные маршруты при конфликте подсети туннеля с сетью роутера | T-30.19 | `platform/keenetic/ndm.rs`, `platform/keenetic/panel`, `keenetic/tests/link.sh`, `keenetic/tests/actions.sh` | done (PR #441) |
| T-31.1 | Выдавать и отзывать профили Keenetic с сохранением других сеансов | T-30.20 | `platform/managed.rs`, `platform/keenetic`, `keenetic/tests` | done (PR #442) |
| T-31.2 | Сохранять сеансы OpenWrt при выдаче и отзыве профилей в LuCI и командной строке | T-31.1 | `platform/openwrt`, `platform/linux.rs`, `openwrt/tests` | done (PR #443) |
| T-31.3 | Дождаться запуска сервера OpenWrt при резервном перезапуске | T-31.2 | `platform/openwrt/profiles/reload.rs`, `openwrt/tests/live.sh` | done (PR #456) |
| T-31.4 | Уточнить порядок выдачи и отзыва профилей в панели Keenetic | T-31.1 | `docs/keenetic.md` | done (PR #458) |

Для серверов Linux предусмотрены [мастер установки и панель клиентов](docs/console.md). Они используют действующий формат профилей приложений и запускают отдельные процессы для клиентских и межсерверных соединений. Команда `alphactl speedtest` измеряет скорость в обе стороны до соседнего узла через основной или резервный туннель. С входного сервера также можно проверить отдельный участок по номеру или запустить замер в карточке узла на схеме сети. Команда `alphactl doctor` проверяет участки каскада и внешний IP узлов. На схеме маршрута можно назвать узлы, посмотреть их нагрузку и включить уведомления об обрыве. Выход и промежуточные серверы можно подключать по одноразовым кодам. Сменить TCP на UDP и обратно можно в карточке узла и командой `alphactl transport`. На схеме можно подключить резервный выход, выбрать его вручную или включить автоматический переход при обрыве.

Если предыдущий узел перезапустился, выход и промежуточные серверы проверяют простаивающую связь и возобновляют сеанс до появления клиентского трафика.

Дополнительно реализована [интеграция с OpenWrt](docs/openwrt.md) на базе Linux-клиента и сервера. Пакет `alpha-openwrt` работает с netifd, UCI и rpcd. Пакет `luci-proto-alpha` добавляет настройку интерфейсов и страницу сеансов LuCI. Сборка для разных процессоров, установщик и тесты находятся в `openwrt/`.

У каждого клиента есть группа и срок доступа. Сервер отключает просроченные профили и принимает продление без замены ключей. Ручная блокировка сохраняется при продлении. В панели можно выбрать группу и отдельно посмотреть профили с истёкшим сроком. Суммарный трафик и суточные значения за 30 дней сохраняются после перезапуска и входят в резервную копию. В карточке клиента доступны график по дням и выгрузка за выбранный период. Для каждого клиента можно закрепить отдельный выход из каскада и установить общий лимит трафика для IPv4 и IPv6. Пределы скорости загрузки и отправки настраиваются раздельно. Эти настройки собраны в карточке клиента вместе с расходом квоты. В панели можно выдать или отозвать одноразовую ссылку. Сервер создаёт новые ключи в момент получения профиля.

Команда `alphactl backup` шифрует копии настроек и ключей туннеля с помощью системного пакета age. Ключ можно хранить отдельно от сервера. Команда `alphactl verify` проверяет архив и настройки без остановки служб. Команда `alphactl restore` возвращает копию на исходный узел и отменяет замену при ошибке запуска. На чистом VPS установщик принимает `--restore` и `--identity`. Команды `alphactl update` и `alphactl rollback` меняют версию программы с сохранением действующих прав клиентов. Можно передать локальный пакет или полный SHA коммита. Для первой версии панели есть перенос с сохранением профилей.

Администратор видит открытые сеансы панели и может завершить один или все остальные. Сеансы и ключи клиентов независимы.

В разделе «Сервер» панель можно установить на главный экран смартфона или компьютера. Для работы нужна связь с сервером.

Стандартный прогон тестов в Linux проверяет создание сертификатов для обоих начальных транспортов и резервного выхода. Для него нужна утилита `openssl`. Проверки панели включают схему сети и выбор выхода.

### T-32. Сборки для роутеров

Сначала проверяем образы MikroTik для ARM64, затем собираем исполняемые файлы для OpenWrt и Keenetic и упаковываем их. После проверки каждой архитектуры отдельными PR подключаем сборки к CI и включаем архивы в подписанный список файлов выпуска.

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-32.1 | Собирать и проверять образы клиента и сервера MikroTik ARM64 | T-07 | `routeros`, `docs/routeros.md` | done (PR #444) |
| T-32.2 | Собирать бинарные файлы для восьми архитектур OpenWrt, трёх платформ Entware и RouterOS ARM64 | T-32.1 | `scripts/routers`, `openwrt/compile.sh` | done (PR #445) |
| T-32.3 | Готовить пакеты для обоих менеджеров OpenWrt, комплект Entware и два образа RouterOS | T-32.2 | `scripts/routers` | done (PR #446) |
| T-32.4 | Собирать 33 пакета для apk и 34 для opkg с проверкой архитектуры | T-32.3 | `scripts/routers`, `routeros/build.sh`, `routeros/tests/test_images.py` | done (PR #451) |
| T-32.5 | Подбирать пакет OpenWrt из общего архива без подключения к интернету | T-32.4 | `scripts/routers` | done (PR #453) |
| T-32.6 | Проверять комплекты для роутеров в GitHub Actions | T-32.5 | `.github/workflows/routers.yml`, `.github/workflows/auto-merge.yml`, `scripts/routers/`, `docs/routeros.md` | done (PR #454) |
| T-32.7 | Включить пакеты роутеров в подписанный список выпуска | T-32.6, T-33.3 | `.github/workflows/release.yml`, `.github/scripts` | done (PR #457) |

## Задачи

### T-03. Рукопожатие

**Спецификация:** SPEC.md, разделы 3.1, 4.1–4.6.

**Сделать:**
- Модуль `kdf`: `HASH`, `KDF1..KDF4` на `hkdf` + `hmac::SimpleHmac<blake2::Blake2s256>`.
- Модуль `handshake`: построение и разбор Init и Resp в точном порядке полей, цепочка `ck`/`h`, проверка DH на нулевой результат, ML-KEM-768 через `ml-kem`.
- Типы `Initiator` (ожидает Resp) и `Responder` (обрабатывает Init). Результат успешного рукопожатия: структура с `key_i2r`, `key_r2i`, `hp_i2r`, `hp_r2i`, индексами и `S_i.pub`, из которой строится `Session` из T-02. Ключи маски пока просто хранятся, используются в T-04.
- Проверка TAI64N по разделу 4.4. Часы и последняя метка клиента передаются параметрами, модуль не читает системное время сам.
- Случайность передаётся через `rand_core::CryptoRngCore`, чтобы тесты могли подставить детерминированный генератор. В рабочем коде только `OsRng`.

**Тесты:**
- Полное рукопожатие инициатор–ответчик даёт совпадающие ключи по направлениям.
- Тестовый вектор: фиксированные ключи и фиксированный RNG дают фиксированные байты Init, Resp и итоговые ключи. Вектор сохраняется в `crates/alpha-core/tests/vectors/handshake_v0_1.json`.
- Негативные: неизвестный `S_i`, испорченный любой байт Init и Resp, неверный `S_r`, неверный `psk` с одной стороны, повтор Init, метка вне допуска часов, метка не больше предыдущей, нулевой DH.
- Fuzz-цели: разбор Init у ответчика, разбор Resp у инициатора.

**Новые зависимости:** `x25519-dalek` (feature `static_secrets`), `ml-kem`, `blake2`, `hkdf`, `hmac`, `rand_core`.

### T-04. Обфускация

**Спецификация:** SPEC.md, разделы 6.1–6.4, 6.6.

**Сделать:**
- Модуль `obfs`: вывод `obfs_key`, обёртка и снятие обёртки Init/Resp, паддинг до равномерно случайной длины по разделу 6.2.
- Модуль `header`: маска заголовка по разделу 6.3 на `chacha20`. `Session` из T-02 получает ключи `hp` и маскирует заголовок при отправке, снимает при приёме.
- Модуль `padding`: режимы `none`, `bucket`, `random` с константами из раздела 8.1, ограничение `tun_mtu + 2`.
- Исправить замечание из ревью PR #1: fuzz-цель, которая доходит до разбора внутреннего кадра.

**Тесты:**
- Тестовые векторы обёртки и маски с фиксированными ключами и nonce.
- Распределение длин обёрнутых Init и Resp: все значения в допустимом диапазоне, Init и Resp не различаются по минимальной длине выше 1339 байт.
- Негативные: неверный `obfs_key`, неизвестный `type`, неверный `msg_len`, обрезанный пакет, испорченный байт маски заголовка.
- Fuzz-цели: снятие обёртки, путь данных с маской.

**Новые зависимости:** `chacha20`.

### T-05. Endpoint

**Спецификация:** SPEC.md, разделы 4.5, 5, 6.5, 8.

**Сначала исправить замечания ревью PR #5 (рукопожатие):**
- `Initiator::complete` потребляет состояние и меняет `ck`/`h` до проверки AEAD. Поддельный Resp с верным индексом уничтожает ожидающее рукопожатие (CLAUDE.md §6.9). Нужно считать в локальных копиях и потреблять состояние только при успехе.
- На путях ошибки (`?`) промежуточные секреты (`k`, `ck`, `es`, `ee`, `se`, `e_r_priv`, `s_i_bytes`) не обнуляются. Нужно обернуть их в `Zeroizing`.

Ядро без ввода-вывода (sans-IO): оно не открывает сокеты и не читает часы, а принимает события и возвращает действия.

**Сделать:**
- `Endpoint` с таблицей собеседников. У собеседника текущий, предыдущий и ожидающий сеансы, адрес, последняя метка времени, ожидающее рукопожатие.
- API (примерный, можно улучшить):
  - `handle_datagram(now, src_addr, bytes) -> Vec<Action>`
  - `send_ip_packet(now, peer_id, ip_packet) -> Vec<Action>`
  - `tick(now) -> Vec<Action>`
  - `Action`: `SendDatagram { addr, bytes }`, `DeliverIpPacket { peer_id, bytes }`, `ScheduleTick { at }`.
- Разбор входящих пакетов строго по разделу 6.5. Смена ключей, keepalive, повторы Init, срок жизни сеансов и обнуление ключей, роуминг, лимит рукопожатий по IP (token bucket).
- Очередь исходящих пакетов на время рукопожатия (ограниченная, например 1024 пакета).

**Тесты:**
- Симулятор сети в памяти с двумя и более `Endpoint`, виртуальными часами, потерями, перестановкой и дублированием пакетов.
- Сценарии: первое соединение, смена ключей через 120 секунд без потери пакетов, потеря Resp и повтор, смена адреса клиента, перезапуск сервера, 1000 клиентов на одном сервере, флуд Init сверх лимита, мусор и зондирование не вызывают ни одного `SendDatagram`.

### T-06. CLI: ключи и конфигурация

**Можно делать параллельно с T-03–T-05.**

**Сделать:**
- Crate `crates/alpha-cli`, бинарник `alpha`.
- Команды: `alpha genkey` (приватный ключ в base64), `alpha pubkey` (из stdin), `alpha genpsk`, `alpha check-config <file>`.
- Формат конфигурации TOML:

```toml
[interface]
private_key_file = "/etc/alpha/server.key"
listen_port = 51820            # только сервер
address = ["10.77.0.1/24"]
mtu = 1380
padding = "bucket"             # none | bucket | random

[[peer]]
public_key = "base64..."
psk_file = "/etc/alpha/client1.psk"   # необязательно
allowed_ips = ["10.77.0.2/32"]
endpoint = "203.0.113.10:51820"       # только клиент
keepalive = 25
```

- Файлы ключей создаются с правами `0600` на Unix. Конфиг с ключом прямо внутри не поддерживается.
- Ключи в памяти в типах с `Zeroize`.

**Тесты:** разбор корректных и некорректных конфигов, round-trip ключей, `pubkey` совпадает с вычислением через `x25519-dalek`.

**Новые зависимости:** `clap`, `serde`, `toml`, `base64`, `ipnet`.

### T-07. Linux: клиент и сервер

**Сделать:**
- Команда `alpha up <config>`: создаёт TUN, назначает адрес и MTU, открывает UDP-сокет, гоняет `Endpoint` из T-05 в цикле на `tokio`. `alpha down` или Ctrl+C корректно всё убирает.
- Маршрутизация: на клиенте маршруты для `allowed_ips` собеседника. Полный туннель (`0.0.0.0/0`) с исключением маршрута до сервера. На сервере пересылка между клиентами и в интернет описывается в `docs/server-setup.md` (sysctl и nftables), а не делается программой молча.
- Проверка `allowed_ips` на приёме: пакет с чужим исходным адресом отбрасывается.
- Скрипт `scripts/netns-test.sh`: два сетевых пространства имён, сервер и клиент, `ping` и `iperf3` через туннель. Требует root, в обычные тесты не входит.

**Новые зависимости:** `tokio`, `tun-rs` (или другой поддерживаемый crate для TUN с обоснованием в PR), `tracing`.

### T-08. Windows-клиент

**Сделать:** TUN через wintun, маршруты через Windows API, тот же `alpha up`. Инструкция по установке `wintun.dll` в `docs/windows.md`. В CI сборка и unit-тесты на `windows-latest`.

### T-09. Сквозные тесты и проверка обфускации

**Сделать:**
- CI-задача на `ubuntu-latest` с `sudo`, запускает `scripts/netns-test.sh`.
- Проверка обфускации на записанном трафике (tcpdump в netns): ни одна позиция байта не имеет фиксированного значения среди 10 000 пакетов (критерий хи-квадрат), длины рукопожатий распределены в своих диапазонах.
- Проверка зондирования: 10 000 случайных UDP-пакетов разной длины на порт сервера не вызывают ни одного ответа.

### T-10. Производительность

**Сделать:**
- Бенчмарки `criterion` для шифрования и расшифровки пакетов, рукопожатия, маски заголовка.
- Оптимизации: переиспользование экземпляров шифра и буферов, пакетная отправка (`sendmmsg`, GSO/GRO где доступно).
- Сравнение с WireGuard в netns: пропускная способность и задержка. Результаты в `docs/benchmarks.md`. Цель: не хуже 70% от `wireguard-go`.

Задача делится на четыре PR:

- `[T-10.1]` бенчмарки `criterion` в `crates/alpha-core/benches/` и кэш экземпляров AEAD и буферов в `Session` (PR #15).
- `[T-10.2]` пакетный цикл в Linux-клиенте: однопоточный runtime, вычерпывание сокета за одно пробуждение, TUN с offload (TSO/GRO), скрипт `scripts/bench-netns.sh` (PR #16).
- `[T-10.3]` буферы UDP-сокета и пакетная отправка UDP (GSO). Шифрование на нескольких ядрах (rayon) и конвейер из двух потоков проверены замером и прироста на 4 ядрах не дали, поэтому не включены; подробности в `docs/benchmarks.md` (PR #17).
- `[T-10.4]` `docs/benchmarks.md` со сравнением с `wireguard-go`, программный бэкенд Poly1305 в `.cargo/config.toml`.

Итог T-10: 1.2–1.6 Гбит/с против 2.9–4.8 у `wireguard-go` на 4-ядерной машине (было 0.42). Цель 70% не достигнута, список следующих шагов в `docs/benchmarks.md`. Продолжать ли оптимизацию до версии 0.1, решает владелец.

Статус T-10 становится `done` в PR `[T-10.4]`.

### T-11. Укрепление, документация, релизы

**Можно начинать CI-часть сразу после T-02.**

**Сделать:**
- `cargo-deny` (уязвимости, лицензии, источники) и `cargo-audit` в CI.
- Ночной запуск fuzz-целей по расписанию (по 10 минут на цель) с загрузкой найденных падений как артефактов.
- `README.md` на русском: что это, установка, генерация ключей, примеры конфигов клиента и сервера, systemd-юнит.
- Workflow релиза по тегу `v*`: бинарники для Linux x86_64 и Windows x86_64.

Задача делится на два PR:

- `[T-11.1]` `README.md` и вывод журнала `alpha up` в stderr (раньше подписчик `tracing` не создавался и журнал терялся). PR #19.
- `[T-11.2]` `cargo-deny` и `cargo-audit` в CI, ночной fuzz, workflow релиза. Меняет `.github/`, поэтому сливает владелец. PR #20.

### T-12. Скорость выше `wireguard-go`

Решение владельца от 19.12.2026: после версии 0.1 обогнать `wireguard-go` по пропускной способности в `scripts/bench-netns.sh`, не ослабляя защиту.

Задача делится на PR:

- `[T-12.1]` API ядра для многопоточного шифрования: `SendCipher`/`RecvCipher` без изменяемого состояния, резервирование счётчиков (`Endpoint::prepare_send`), поиск сессии без изменений (`Endpoint::data_target`) и фиксация состояния после AEAD (`Endpoint::commit_data`).
- `[T-12.2]` Linux-клиент на потоках ОС по образцу `wireguard-go`: очереди по порядку, пул шифрования, UDP GRO на приёме, исправление склейки пакетов (GRO) при записи в TUN.
- `[T-12.3]` ChaCha20-Poly1305 из `ring` для пакетов данных (согласие владельца 19.12.2026), правка SPEC §3, замеры в `docs/benchmarks.md`.
- Итог после T-12.3: 3.1–3.3 Гбит/с против 4.2–4.4 у `wireguard-go` (70–75%). Следующие шаги (аллокации, пробуждения потоков, маска заголовка) перечислены в `docs/benchmarks.md`; их PR получают номера `[T-12.4]` и дальше.
- `[T-12.4]` Очередь пула шифрования без мьютекса (`crossbeam-channel`) и переиспользование буферов пакетов между потоками: 4.1–4.4 Гбит/с, вровень с `wireguard-go`.
- `[T-12.5]` Буферы переходят между потоками пачками по 64, UDP GSO без лишней копии, маска заголовка входящего пакета считается один раз (`RecvCipher::open_with_header`): 3.9–4.6 Гбит/с против 3.6–4.2 у `wireguard-go` в парных прогонах.
- `[T-12.6]` Fuzz-цель `decrypt_data_packet` покрывает `unmasked_header` и `open_with_header`, в том числе с поддельным заголовком. T-12 закрыта.

Итог T-12: 0.42 Гбит/с в начале T-10, 3.9–4.6 Гбит/с после T-12.5, быстрее `wireguard-go` на том же стенде в каждом парном прогоне (на 7–10%). Подтвердить отрыв стоит замером на двух отдельных машинах (`docs/benchmarks.md`).

### T-14. Максимальная скорость

Решение владельца от 19.12.2026: сделать протокол максимально быстрым. Те же ограничения, что в T-12: защита не ослабляется, формат на проводе не меняется без согласия владельца.

Замер в начале T-14 (`scripts/bench-netns.sh`, 4 ядра, на них оба конца туннеля и `iperf3`): скорость вровень с `wireguard-go`, но процессы туннеля переключаются в 3 раза чаще (около 175 тыс. переключений контекста на гигабайт против 60 тыс.), а 20–30% процессорного времени простаивает. Под нагрузкой копится очередь внутри туннеля, и RTT растёт с 0.2 до 2.5–4 мс. Значит, предел задают пробуждения потоков, блокировка `Endpoint` и копирования, а не само шифрование.

Задача делится на PR:

- `[T-14.1]` Шифрование и расшифровка пакета данных на месте, без копии (`SendCipher::seal_in_place`, `RecvCipher::open_in_place`). Байты на проводе те же. Выполнено (PR 43).
- `[T-14.2]` Конвейер Linux: блокировка `Endpoint` не держится во время копий и стирания буферов, истечение сессий проверяется только у нужного собеседника, а не у всех на каждом пакете. Приём пакета на сервере с 1000 настроенных клиентов: 1.05 µs вместо 2.14 µs (`cargo bench -p alpha-core -- endpoint/`). Выполнено (PR 46).
- `[T-14.3]` Конвейер Linux без пула шифрования и без копии пакета перед шифрованием и расшифровкой: поток чтения TUN читает пакет в буфер с местом под заголовок, шифрует его на месте и сам отправляет; поток чтения UDP расшифровывает пачку на месте; поток записи TUN по порядку фиксирует состояние под блокировкой и пишет в TUN. На пачку одна передача между потоками вместо четырёх. В 10 парных прогонах из 10 (`docs/benchmarks.md`): 5.1–6.9 Гбит/с против 4.5–5.5 до T-14.3 и 3.5–4.8 у `wireguard-go`, процессорное время на гигабайт в среднем на 30% меньше. Выполнено (PR 55). Отправитель переиспользует буферы чтения TUN, проверяет поддержку UDP GSO на каждом сокете и собирает ссылки на пакеты на стеке. Проверка и отправка сегментов общие с переносимым клиентом.
- `[T-14.4]` Приём без копии: датаграммы, которые ядро склеило при приёме (UDP GRO), остаются в своём буфере чтения, расшифровываются на месте и пишутся в TUN оттуда, без копии каждой датаграммы в отдельный буфер. Поток приёма UDP на сервере занят 72–83% времени вместо 80–90% при той же скорости. Скорость одного TCP-потока на стенде теперь задаёт поток чтения TUN у отправителя: половину его времени занимает шифрование. Выполнено (PR 56); если пачка отбрасывается без возврата буферов (остановка потока), открытый текст стирается при её удалении.
- `[T-14.5]` Скрипт парного замера `scripts/bench-pair.sh`: сборки, `wireguard-go` и `amneziawg-go` по очереди, скорость, процессорное время и переключения контекста на гигабайт, сверка данных по SHA-256, один или несколько клиентов. Для обоих направлений можно задать задержку и сравнить RTT под нагрузкой на маршруте IPv4 или IPv6. Скрипт проверяет как UDP, так и TCP через HTTPS и HTTP/2. Перед сверкой данных в каждом направлении он ждёт, пока приёмник откроет порт. Пределы буферов TCP можно менять внутри тестовых пространств, а порядок запусков чередовать по кругам. При скачках системного времени RTT измеряется по монотонным часам в режиме `RTT=mono`. Итоговые замеры в `docs/benchmarks.md`: один TCP-поток 5.4–6.2 Гбит/с против 3.8–4.4 у `wireguard-go`, 4 клиента с сервера 7.9–8.4 против 4.5–5.4. Выполнено.
- `[T-14.6]` Сервер с многими клиентами на нескольких ядрах: по конвейеру на ядро (до 8), у каждого своя очередь TUN (`IFF_MULTI_QUEUE`) и свой UDP-сокет на общем порту (`SO_REUSEPORT`). Ядро ОС держит каждый TCP-поток на одной очереди, а каждый адрес клиента на одном сокете, поэтому порядок пакетов сохраняется. Клиент по-прежнему работает на одном конвейере. Формат на проводе не меняется. Четыре клиента одновременно на 4-ядерном стенде: загрузка с сервера 8.6 Гбит/с вместо 6.4–6.8 (раньше единственный поток отправки сервера был занят на 98%), загрузка на сервер 7.0–7.4 вместо 6.3–6.8. Скорость одного TCP-потока не меняется. Выполнено (PR 63).
- `[T-14.7]` Клиенты Windows, macOS и Android: вариант переносимого цикла на потоках ОС (`client::run_threaded`, трейт `client::BlockingTun`), устроенный как Linux-конвейер с одним пакетом на системный вызов. Чтение TUN шифрует на месте и отправляет само, чтение UDP и HTTPS расшифровывает на месте и пишет в TUN, блокировка `Endpoint` не держится во время шифрования. Windows-клиент переведён на него (блокирующий Wintun, кольцо 8 МиБ). В macOS этот цикл используется с T-14.8, в Android — с T-14.10. Замер того же цикла на Linux (`examples/portable_loop.rs`): 2.7–3.3 Гбит/с к серверу и 2.0–2.3 с сервера вместо 0.6–1.0. Формат на проводе не меняется. Выполнено (PR 70).
- `[T-14.8]` Клиент macOS на цикле с потоками ОС (`client::run_threaded`): `utun` читается блокирующими вызовами, а остановка будит чтение событием (`client::InterruptibleTun`, `tun-rs` с `interruptible`). Тот же тип теперь использует `examples/portable_loop.rs`. Формат на проводе не меняется. Выполнено (PR 74).
- `[T-14.9]` Отправка пачкой в цикле на потоках (`client/threads/batch.rs`): датаграммы одного собеседника уходят одним вызовом, `sendmsg` с `UDP_SEGMENT` на Linux и Android, `WSASendMsg` с `UDP_SEND_MSG_SIZE` (USO) на Windows; поддержка проверяется при запуске, без неё и после отказа системы по одной. На проводе те же датаграммы. Замер на Linux (`portable_loop`): к серверу 2.4–2.8 → 4.6–4.8 Гбит/с, 4 потока 3.0–3.3 → 4.9–5.6, процессора на гигабайт почти вдвое меньше. Выполнено (PR 79). Переносимый клиент собирает ссылки на исходящие пакеты на стеке. При выборе размера пачки он проверяет длины до первой границы, а на Linux и Android передаёт ядру массив сегментов без выделения памяти в куче.
- `[T-14.10]` Android на цикле с потоками ОС (`client::run_threaded`): `FdTun` из `alpha-android` читает и пишет дескриптор `VpnService` блокирующими вызовами (`poll` на дескрипторе и на сокете пробуждения, который будит остановка) и отказывается от дескриптора, который не устройство и не сокет. Паника в потоке пакетов кончает туннель ошибкой «internal error: …» без текста паники. Формат на проводе и JSON событий не меняются. Выполнено (PR 76).
- `[T-14.11]` Приём пачкой в цикле на потоках: на Linux и Android ядро склеивает датаграммы одного отправителя в одно чтение (UDP GRO, `recvmsg` с `UDP_GRO`), поток чтения UDP режет их по размеру сегмента, расшифровывает на месте и отдаёт пачку отдельному потоку записи в TUN (`alpha-tun-wr`), одна передача на чтение. Без GRO (старое ядро, Windows, macOS) всё как раньше. На Windows URO не включается: по опыту `quinn` он работает с ошибками. Формат на проводе не меняется. Замер на Linux (`portable_loop`): с сервера 2.2–2.4 → 4.5–5.1 Гбит/с, процессора на гигабайт почти вдвое меньше, переключений контекста втрое меньше; к серверу без изменений. Выполнено (PR 84). В тесте серии пакетов итоговые счётчики сверяются после остановки клиента и сервера.
  - В PR #161 поток записи возвращает буфер приёма вместе с массивом границ пакетов для повторного использования. Перед этим он стирает расшифрованные данные и очищает список пакетов.
- `[T-14.12]` При запуске UDP-клиент Linux без явного `mtu` учитывает MTU маршрута до каждого узла. Внешние IPv4 и IPv6 проверяются отдельно. Выполнено (PR 164).
- `[T-14.13]` В Linux кэш свободных буферов учитывает MTU туннеля. При MTU до 2018 общий пул хранит до 16 МиБ данных. Для крупных пакетов порог выше. Лимит действует после обработки пакета. Выполнено (PR 198).
- `[T-14.14]` В Linux без UDP GSO один вызов `sendmmsg` отправляет до 32 датаграмм подряд одному получателю. Если ядро приняло часть пакетов, по одному уходят только оставшиеся. Выполнено (PR 199).
- `[T-14.15]` Клиент и сервер HTTP/2 читают целые записи из входного кадра без промежуточной копии. Для записи на стыке кадров декодер собирает недостающие байты в буфере. Выполнено (PR 201).
- `[T-14.16]` В Linux после передачи пачки данных Alpha проверяет таймеры только тех клиентов, чьи пакеты отправила или приняла. При срабатывании таймера по-прежнему проверяет все подключения и незавершённые рукопожатия. Выполнено.
- `[T-14.17]` Перед записью в TUN на Linux Alpha восстанавливает порядок принятых по UDP пакетов одного сеанса в пределах готовой пачки. Проверка подлинности и защита от повторов работают в порядке поступления. Ожидания пропущенных пакетов нет. Выполнено.
- `[T-14]` Передача по HTTPS с одним собеседником. Поток чтения TUN резервирует место для пачки сообщений. При краткой перегрузке он ждёт до 10 мс за всю пачку. Размер очереди и формат пакетов сохранены. На одноядерном сервере Linux HTTPS обслуживает один рабочий поток. Администратор может включить BBR только для HTTPS-сервера. Замеры в [отчёте](docs/benchmarks.md). Выполнено.

### T-13. Второй транспорт: настоящий HTTPS

Решение владельца от 19.12.2026 (тред проекта): кроме быстрого UDP-режима нужен «скрытный» транспорт, который не рисует HTTPS вручную, а передаёт сообщения протокола внутри настоящего HTTPS. TLS и HTTP делает готовая библиотека, нашими остаются формат сообщений и логика туннеля. Начинать после T-12.

Принципы:
- TLS 1.3 через `rustls` (TLS 1.2 только для совместимости), свой домен и обычный сертификат (например Let's Encrypt). Никакой ручной имитации TLS: имитацию выдают отличия в поведении (The Parrot Is Dead, HTTPT).
- Первый транспорт поверх TLS: WebSocket (RFC 6455), одно сообщение протокола в одном бинарном кадре. HTTP/2 вторым шагом.
- Без секретного пути или без верного рукопожатия сервер ведёт себя как обычный сайт (страница-заглушка, 404), а не молчит и не рвёт соединение: так он переживает активное зондирование (аналог SPEC §6.6 для TCP).
- UDP-режим с шумовой маскировкой остаётся основным. Клиент пробует UDP и при неудаче сам переходит на HTTPS, периодически проверяя, не заработал ли UDP снова.
- Честное ограничение: настоящий HTTPS убирает отличия реализации, но поток туннеля всё равно не выглядит как браузер (размеры и тайминги), а отпечаток ClientHello у `rustls` не браузерный. Если заблокирован сам адрес сервера, никакая маскировка не поможет; для этого нужна диагностика (T-13.4).

Задача делится на PR:

- `[T-13.1]` SPEC: раздел о транспорте HTTPS (кадрирование, адрес собеседника для `Endpoint` без UDP, поведение при зондировании, TCP поверх TCP и таймеры), обновление решения №6 в §9, список новых зависимостей (`rustls`, `tokio-rustls`, `tokio-tungstenite` или аналог). Меняет SPEC, сливает владелец; новые крипто-зависимости требуют его согласия.
- `[T-13.2]` Сервер: TLS-листенер на 443, сайт-заглушка, WebSocket на секретном пути, тот же `Endpoint`, что и для UDP. Fuzz-цель для разбора запроса и выбора между сайтом-заглушкой и WebSocket (CLAUDE.md §7).
  Делится на части:
  - `[T-13.2a]` Ядро различает адреса транспортов: `PeerAddr { Udp, Https }` вместо `SocketAddr` в `Endpoint` (SPEC §12.5). Поведение не меняется.
  - `[T-13.2b]` Модуль HTTPS-сервера в `alpha-cli`: TLS (`rustls`), сайт-заглушка, WebSocket на секретном пути, очереди и таймеры (SPEC §12.2–12.7), с тестами на loopback.
  - `[T-13.2c]` Подключение к конвейеру данных Linux и секция `[https]` в конфиге сервера, fuzz-цель разбора запроса.

  T-13.2 выполнена: сервер принимает HTTPS-транспорт (PR 30, 31 и `[T-13.2c]`).
- `[T-13.3]` Клиент: транспорт WebSocket over TLS, автоматический переход UDP → HTTPS и обратно, настройки в конфиге.

  - `[T-13.3a]` Ядро: `Endpoint` считает неотвеченные Init, умеет перевести собеседника на другой адрес и пробовать рукопожатие через другой транспорт, не трогая рабочую сессию (SPEC §12.8).
  - `[T-13.3b]` Модуль клиента в `alpha-cli`: TLS 1.3 (`rustls`, корни `webpki-roots`), WebSocket, переподключение с паузой.
  - `[T-13.3c]` Подключение к Linux-клиенту: настройки `https_endpoint`, `https_path`, `transport`, автопереход UDP → HTTPS и проба UDP раз в 5 минут.

  T-13.3 выполнена на Linux (PR 33, 34 и `[T-13.3c]`). На Windows то же самое сделано в T-17.
- `[T-13.4]` Диагностика `alpha diagnose`: время TCP-соединения и TLS-рукопожатия до сервера, загрузка тестового файла по обычному HTTPS и того же файла через туннель. Если зависают оба, блокируют адрес или маршрут, а не протокол.

  T-13.4 выполнена: команда `alpha diagnose`. Она сравнивает DNS, TCP, TLS, сайт-заглушку, рукопожатие по UDP и по HTTPS и прямую загрузку по `--url`. Загрузку через сам туннель она не делает: для этого нужны TUN и права root.
- `[T-13.5]` Сквозные тесты в netns: UDP заблокирован (`nft drop`) → клиент переходит на HTTPS; зонды на 443 получают обычный сайт. Сделано: `scripts/https-fallback-test.sh` (запускается в CI E2E); клиенту тестовый УЦ задаётся через `https_ca_file`.
- `[T-13.6]` HTTP/2 поверх TLS как второй вариант кадрирования (по замерам и по сетям, где WebSocket режут). Решение: поток `POST` на секретном пути с записями `len || сообщение`, выбор по ALPN (`h2, http/1.1`), WebSocket остаётся для старых собеседников (SPEC 0.2.1, разделы 12.2, 12.4.2). Делится на части:
  - `[T-13.6a]` SPEC 0.2.1: кадрирование HTTP/2, правила ALPN, поведение при зондировании по HTTP/2, настройки `[https] http2` и `https_framing`. Меняет SPEC, сливает владелец.
  - `[T-13.6b]` Сервер и клиент в `alpha-cli`: поток HTTP/2 через `hyper` рядом с WebSocket на том же TLS-листенере, выбор по ALPN, кодек записей, тесты на loopback (в том числе негативные: запись длины 0 и сверх `MAX_WS_MESSAGE`, обрезанная запись, второй поток в соединении), fuzz-цели для разбора записей и выбора маршрута запроса.
  - `[T-13.6c]` Конфиг (`[https] http2`, `https_framing` у `[[peer]]`), `alpha diagnose` (ALPN сервера и кадрирование рукопожатия), сквозной тест в netns для обоих кадрирований и сайта-заглушки по HTTP/2, документация, замер скорости WebSocket против HTTP/2 в `docs/benchmarks.md`.

  T-13.6 выполнена (PR 52, 54 и `[T-13.6c]`): поток HTTP/2 работает рядом с WebSocket, клиент `auto` выбирает его по ALPN. Без задержки он почти вдвое быстрее WebSocket (2.2 против 1.3 Гбит/с), при RTT 50 и 100 мс вровень (`docs/benchmarks.md`). Вместе с T-13.6 закрыта и T-13.
- `[T-13.7]` Быстрое обнаружение обрыва канала (решение владельца от 19.12.2026, SPEC 0.1.4, раздел 5): пассивный keepalive через 10 с после безответных данных и новое рукопожатие инициатора, если на отправленные данные 15 с нет ответа. Блокировка UDP посреди сеанса с данными переводит клиента `auto` на HTTPS примерно за 20–25 с вместо ожидания смены ключей (120 с). Сделано.
- `[T-13.8]` Клиент и диагностика принимают один корневой сертификат в `https_ca_der` для отдельного сервера. При неверном сертификате соединение отклоняется. Настройки остальных серверов сохраняются. Готово.
- `[T-13]` Восстановление соединения и доставка пакетов (SPEC, разделы 5 и 12). Клиент повторяет подключение при смене локального адреса, перебирает адреса сервера и сохраняет первый пакет при запуске. Пакеты старого сеанса больше не отменяют переход между UDP и HTTPS. Ожидание места в очереди зависит от числа активных получателей. При обрыве HTTPS сервер удаляет только очередь закрытого туннеля. На Linux сервер HTTP/2 при перегрузке очереди учитывает задержку внешнего TCP. Проверки охватывают оба пути приёма и смену адреса в сетевом пространстве Linux.

### T-15. Клиент для macOS и общий клиентский цикл

Решение владельца от 19.12.2026 (тред проекта): клиенты для macOS и Android. Протокол не меняется, SPEC.md не правится.

Принципы:
- Linux-конвейер (`platform/dataplane.rs`: потоки ОС, `sendmmsg`, GSO) остаётся отдельным. Остальные клиенты (Windows, macOS, Android) работают на одном переносимом цикле в библиотеке `alpha-cli` (`alpha_cli::client`; Windows с T-14.7 и macOS с T-14.8 на его варианте с потоками ОС): UDP, HTTPS-транспорт и автопереход UDP → HTTPS (SPEC §12.8). Код платформы только создаёт TUN и настраивает адреса и маршруты.
- macOS: `alpha up` на `utun` через `tun-rs`, адреса и маршруты через `ifconfig` и `route`. Полный туннель как у `wg-quick`: маршруты `0.0.0.0/1` и `128.0.0.0/1` (`::/1`, `8000::/1`) в туннель и маршрут до сервера через прежний шлюз. Нужны права root (`sudo alpha up`).
- Приложение macOS с Network Extension (`NEPacketTunnelProvider`) в эту задачу не входит: для него нужны аккаунт Apple Developer и подпись владельца.
- DNS на macOS, как на Linux и Windows, программа не меняет.

Задача делится на PR:

- `[T-15.1]` `config`, `keys` и `routing` переходят из бинарника в библиотеку `alpha-cli`. Новый модуль `alpha_cli::client`: переносимый цикл на основе цикла Windows из T-17 (UDP, HTTPS, `Supervisor::drive`), обобщённый по TUN-устройству, с остановкой, счётчиками и событиями для GUI (T-20). Windows переходит на него.
- `[T-15.2]` macOS: `platform/macos.rs`, `docs/macos.md`, сборка, clippy и тесты на `macos-latest` в CI. Меняет `.github/`, сливает владелец.

### T-16. Клиент для Android: ядро и VpnService

Решение владельца от 19.12.2026. Интерфейс приложения (список туннелей, импорт, автовключение) делает отдельная задача T-20; T-16 даёт ей ядро и интеграцию с ОС.

Принципы:
- Rust-ядро в новом crate `crates/alpha-android`: библиотека `libalpha_android.so` с функциями JNI (crate `jni`). Туннель работает на `alpha_cli::client` из T-15; TUN это дескриптор из `VpnService.Builder.establish()`.
- Собственный трафик приложения исключается из туннеля (`addDisallowedApplication`), поэтому сокеты UDP и HTTPS не уходят в петлю через TUN.
- Ключи в Rust приходят байтами и хранятся в `Zeroizing`. Хранение ключей на устройстве (Android Keystore) делает приложение.
- Профиль для импорта в приложение: тот же TOML, что у `alpha-cli`, но ключи `private_key` и `psk` записаны внутри в base64, есть `dns`, `excluded_apps` и `included_apps`. Это исключение из правила T-06 «ключи только в файлах»: на телефоне профиль приходит файлом или QR-кодом. Разбор и проверка в Rust, правила общие с `alpha check-config`.
- `.so` для `arm64-v8a` и `x86_64` собирается `cargo-ndk`. Сборка в CI на `ubuntu-latest`, где Android SDK и NDK уже стоят.
- Gradle-проект приложений лежит в `apps/` (там же модули GUI из T-20: приложение для Android и настольное). Модуль `:tunnel-api` на чистом Kotlin/JVM без Android: интерфейс `TunnelBackend` и типы `TunnelProfile`, `TunnelState`, `TunnelStats`, `KeyPair`, `ProfileError`. Модуль `:tunnel` (Android library) реализует его для Android. Модули GUI (T-20) зависят только от этого интерфейса.

Задача делится на PR:

- Для проверки выхода из туннеля готов HTTPS-запрос с ограничением размера ответа и проверкой сертификата. Для него подготовлен TCP-поток внутри туннеля по IPv4 или IPv6 с замером времени подключения. Проверка идёт через открытый профиль и учитывает разрешённые подсети. Кнопка в приложении идёт отдельно.
- `[T-16.1]` Скелет Gradle-проекта `apps/` (wrapper, `settings.gradle.kts`, каталог версий) и модуль `:tunnel-api` с тестами. Сборка `apps/` в CI появляется в T-20.1, T-16.4 добавляет в неё сборку `.so`.
- `[T-16.2]` Crate `alpha-android`: JNI для ключей и профиля (`generatePrivateKey`, `publicKeyOf`, `parseProfile`, `toToml`) и для туннеля на `alpha_cli::client` (`startTunnel(fd, profile)`, `stopTunnel`, `tunnelStats`, `nextEvent`), тесты на хосте, fuzz-цель разбора профиля, формат профиля и контракт JNI в `docs/android.md`.
- `[T-16.3]` Вошёл в T-16.2: запуск туннеля из JNI сделан там же. Номер не используется, чтобы T-16.4 сохранил свой.
- `[T-16.4]` Модуль `:tunnel` (Android library: `AlphaVpnService`, реализация `TunnelBackend`), сборка `.so` и модуля в CI. Меняет `.github/`, сливает владелец.
  - `[T-16.4]` Приложение объявляет в APK только те архитектуры, для которых собирается ядро Alpha. При сборке с JNI проверяется его наличие для ARM64 и x86-64. Готово.

### T-17. HTTPS-транспорт и автопереход на Windows

Решение владельца от 19.12.2026 (тред проекта): клиент на Windows получает тот же HTTPS-транспорт, что и Linux (SPEC §12), с автопереходом UDP ↔ HTTPS (SPEC §12.8). SPEC не меняется: раздел 12 не привязан к платформе.

**Сделать:**
- Шаг супервизора транспорта, применённый к `Endpoint` (`Supervisor::drive`), один для Linux и Windows; Linux-конвейер переходит на него.
- Общие для платформ настройки клиента: `https_client_settings`, однократное разрешение имени сервера.
- В цикле `windows.rs`: HTTPS-клиент, приём его сообщений, шаг супервизора раз в секунду, отправка по адресу `PeerAddr::Https`, обходные маршруты до адресов HTTPS-сервера при полном туннеле.
- `https_endpoint`, `https_path`, `https_ca_file`, `transport` в `docs/windows.md`.

**Проверка:** unit-тесты шага супервизора и настроек; clippy и тесты на `windows-latest` в CI; сквозной тест Linux (`scripts/https-fallback-test.sh`) проходит на общем коде. Сквозного теста с Wintun в CI нет: нужен драйвер и права администратора.

Сделано.

### T-18. Постквантовая аутентификация

Решение владельца от 19.12.2026 (тред проекта): аутентификация сторон не должна зависеть от необязательного `psk`. Владелец выбрал схему с одним кругом, в которой каждое сообщение рукопожатия идёт двумя UDP-пакетами (SPEC 0.2.0, раздел 4.7).

**Спецификация:** SPEC.md, разделы 3, 4.7, 6.2.1, 6.5, 8, 9 (№2, №5).

Задача делится на PR:

- `[T-18.1]` SPEC 0.2.0: рукопожатие v0.2 (`pqIK` поверх Noise IK), части Init2 и Resp2, выбор версии и защита от отката, константы. Меняет SPEC и модель угроз, сливает владелец.
- `[T-18.2]` Ядро, рукопожатие: возможность `deterministic` у `ml-kem`, тип статического ключа ML-KEM (зерно 64 байта, `Zeroize`), проверка открытого ключа ML-KEM из FIPS 203 §7.2 (и для `K_i.pub` в v0.1), `Initiator2`/`respond2` по разделам 4.7.2–4.7.3. Тесты: совпадение ключей, тестовый вектор `crates/alpha-core/tests/vectors/handshake_v0_2.json`, негативные (чужой `P_r`, чужой `P_i`, испорченный байт в каждом поле, неверный `psk`, повтор, метка вне допуска, неверный ключ ML-KEM). Fuzz-цели: разбор Init2 у ответчика, Resp2 у инициатора.
- `[T-18.3]` Ядро, части и `Endpoint`: обёртка частей и их разбор (6.2.1), таблица сборки с лимитами, выбор версии для собеседника и защита от отката (4.7.4), лимит рукопожатий после сборки. Тесты в симуляторе: потеря, перестановка и дублирование частей, повтор Init2, смешанные клиенты v0.1 и v0.2 на одном сервере, отказ v0.1 для клиента с ключом ML-KEM, флуд частями не выходит за лимиты и не вызывает ответов. Fuzz-цель для разбора и сборки частей.
- `[T-18.4]` CLI: команды `alpha genpqkey` и `alpha pqpubkey`, `pq_private_key_file` в `[interface]` и `pq_public_key` у собеседника, проверка ключей в `alpha check-config`, `alpha diagnose` с v0.2, README и сквозной тест в netns с ключами ML-KEM.

**Совместимость:** собеседники без ключей ML-KEM работают по v0.1 без изменений. Пакеты данных и транспорт HTTPS не меняются.

### T-20. Графический клиент для Android и компьютеров

Решение от 19.12.2026 сохраняет подход WG Tunnel к управлению профилями на Android, Windows, macOS и Linux. Для оформления выбран стиль iOS. На главном экране видны все профили, каждый со своим переключателем. Протокол и `SPEC.md` не меняются.

Принципы:
- Экраны пишутся один раз на Compose Multiplatform в модуле `:ui` (Kotlin Multiplatform, цели Android и JVM). Приложение для Android `:app` и настольное `:desktop` только подключают платформу: хранилище, выбор файла, камеру для QR-кода, уведомления.
- GUI работает с туннелем только через `:tunnel-api` (T-16). На Android его реализует `:tunnel` с `VpnService`. На компьютерах туннелю нужны права администратора, поэтому туннель держит служба `alpha service` (служба Windows, launchd, systemd) на `alpha_cli::client` из T-15, а GUI без прав управляет ею по локальному каналу: named pipe на Windows, Unix-сокет на macOS и Linux. Доступ к каналу есть только у администраторов и группы `alpha`. Профили с ключами на компьютерах хранит служба в каталоге, закрытом от обычных пользователей.
- Правила автовключения лежат в модуле `:autotunnel` на чистом Kotlin, без Android и без часов: на входе сеть и настройки, на выходе действия «запустить», «остановить», «поставить таймер». Правила как у WG Tunnel: доверенные сети Wi-Fi, свой туннель для сети, отдельные переключатели для Wi-Fi, мобильной сети и Ethernet, шаблоны `*`, `?`, `!`, задержка отключения на доверенной сети, ручное переключение отменяет автоматику до смены сети.
- Ключи в памяти GUI живут как можно меньше и затираются после передачи туннелю. На Android профили хранятся зашифрованными ключом из Android Keystore, экраны с ключами закрыты от снимков экрана (`FLAG_SECURE`). Ключи и PSK не попадают в логи, сообщения об ошибках и вывод тестов (CLAUDE.md, раздел 6).

Возможности на Android: список туннелей с переключателем, импорт из файла, QR-кода и буфера обмена, создание и правка профиля, экспорт, состояние и счётчики, автовключение по сетям, раздельное туннелирование по приложениям, плитка в быстрых настройках, запуск при загрузке, режим «всегда включён» через системные настройки Android.

Задача делится на PR:

- `[T-20.1]` Модуль `:autotunnel` с тестами и сборка `apps/` в CI (job `apps`: `./gradlew build`). Меняет `.github/`, сливает владелец. Готово: PR #51.
  - Для автовключения на Android добавлена настройка «Дома без туннеля» с точным сравнением имён Wi-Fi. Проверку в фоне на телефоне провести перед выпуском.
- `[T-20.2]` Модуль `:ui`: общие экраны, логика приложения, тесты логики и снимки экранов на JVM, снимки выкладываются артефактом CI. Готово: PR #58.
- `[T-20.3]` Приложение для Android `:app` поверх `:tunnel`, после T-16.4. Делится на PR:
  - `[T-20.3e]` Виджет на главном экране показывает профиль и состояние туннеля. Готово в PR #142. Перед выпуском проверить переключение и смену темы на телефоне.
  - `[T-20.3a]` Приложение: хранилище профилей с ключом Android Keystore, импорт и экспорт файлов, буфер обмена, разрешение на создание сетевого туннеля, раздельное туннелирование, режим «всегда включён» через системные настройки, `FLAG_SECURE` на редакторе. CI выкладывает отладочный APK. Меняет `.github/`, сливает владелец. Готово: PR #77; до выпуска проверить на телефоне.
  - `[T-20.3g]` Проверка внешнего IP, страны и времени подключения к Cloudflare в активном профиле. IPv4 и IPv6 запускаются отдельно. Готово в PR #151. Перед выпуском проверить оба варианта на телефоне.
  - `[T-20.3b]` Автовключение по сетям в фоновой службе, запуск при загрузке, плитка быстрых настроек. Готово: PR #96; до выпуска проверить на телефоне: смена Wi-Fi и мобильной сети в фоне, перезагрузка, плитка.
  - `[T-20.3d]` Импорт одноразового приглашения с панели Alpha после подтверждения домена. Профиль сохраняется в общем списке. Готово в PR #141. Перед выпуском проверить переход из Chrome на телефоне.
  - `[T-20.3c]` Импорт и экспорт профиля QR-кодом. Готово: PR #97; до выпуска проверить на телефоне: сканирование плотного кода с ключом ML-KEM с экрана другого телефона.
  - `[T-20.3f]` В настройках Android видны недоступные приложения из профиля. Для выборочной маршрутизации требуется хотя бы одно доступное приложение. Готово в PR #144. Перенос профиля на другой телефон входит в проверку перед выпуском.
- `[T-20.4]` Служба `alpha service` и локальный канал управления в `alpha-cli`, после T-15.1. Тесты протокола канала и проверки прав доступа. Делится на PR:
  - `[T-20.4a]` Ядро службы: протокол канала (JSON по строке), служба с одним туннелем и подпиской на состояние, хранилище профилей, Unix-сокет, fuzz-цель разбора запросов. Готово: PR #80.
  - `[T-20.4b]` Команда `alpha service run`: профиль с ключами внутри (`alpha_cli::profile`) запускается через `platform::run` на Windows и macOS, DNS профиля на Windows. На Linux служба пока хранит профили, но туннель не запускает. Готово: PR #83.
  - `[T-20.4c]` Windows: named pipe с DACL только для SYSTEM, администраторов и заданных пользователей, защищённый каталог профилей в `%ProgramData%`, работа под диспетчером служб, `alpha service install` и `uninstall`. Готово: PR #91; до выпуска проверить вручную на Windows: `alpha service install`, `sc query ProtocolAlpha`, `sc stop`, `alpha service uninstall`.
  - `[T-20.4e]` macOS: установка службы в launchd; описание службы в `docs/desktop-service.md`. Готово: PR #92; до выпуска проверить вручную на Mac: `sudo alpha service install`, `sudo launchctl print system/io.github.asofwar.protocolalpha`, `sudo alpha service uninstall`.
  - `[T-20.4f]` Linux: запуск туннеля из службы на переносимом цикле клиента, DNS профиля через systemd-resolved, `alpha service install` и `uninstall` с unit systemd и группой `alpha`; сквозной тест `scripts/service-test.sh` в CI. Полный туннель с `::/0` больше не требует шлюз IPv6, если сервер указан IPv4-адресом. Готово: PR #98; до выпуска проверить вручную на Linux с systemd: `sudo alpha service install`, `systemctl status alpha-service`, DNS туннеля в `resolvectl status alpha-gui`, `sudo alpha service uninstall`.
  - `[T-20.4g]` Замечания ревью службы: установка отказывается от файла `alpha`, который может заменить пользователь (флаг `--allow-unsafe-binary`), предупреждение о широких группах в `--allow-sid`, запись plist без замены существующего файла. Готово: PR #93.
- `[T-20.5]` Настольное приложение `:desktop` для Windows, macOS и Linux поверх службы из T-20.4. Делится на PR:
  - `[T-20.5a]` Методы службы для ключей и профилей (`key_generate`, `key_public`, `pq_key_generate`, `pq_key_public`, `profile_parse`, `profile_build`): приложение разбирает и собирает профили по правилам Rust через службу, без своего разборщика. Готово: PR #94.
  - `[T-20.5b]` Приложение `:desktop`: канал к службе (Unix-сокет; named pipe на Windows через JNA с проверкой владельца канала), туннели в хранилище службы, переподключение; описание в `docs/desktop-app.md`. Готово: PR #95; до выпуска проверить вручную на Windows, Mac и Linux с установленной службой: окно приложения, импорт и запуск туннеля, на Windows канал через JNA с проверкой владельца.
  - `[T-20.5c]` Установщики приложения (jpackage через плагин Compose): MSI для Windows x64, DMG для macOS на Apple silicon, DEB и RPM для Linux x86_64; значок приложения; workflow `desktop-packages.yml` собирает их на PR и для релиза, где рядом появляется и `alpha` для macOS. Меняет `.github/`. Готово: PR #101; до выпуска проверить вручную установку и первый запуск на Windows, Mac и Linux.
- `[T-20.6]` Замечания ревью приложений: запись в канал Windows без продвижения заканчивается ошибкой, а не бесконечным циклом; тесты кадра камеры с нулевым и отрицательным шагом строки; в журнал Android пишется, почему не запустилось автовключение; в `docs/android.md` отмечено, что текст отсканированного QR-кода остаётся строкой в памяти. Готово: PR #99.
- `[T-20.7]` Ключи ML-KEM-768 в редакторе туннеля: новый туннель сразу получает пару ML-KEM, редактор показывает открытый ключ ML-KEM устройства, заменяет, убирает и добавляет его и принимает ключ ML-KEM сервера; карточка туннеля показывает, включена ли постквантовая защита. Готово: PR #100.
- `[T-20.8]` Версия приложения Android берётся из `[workspace.package]` корневого `Cargo.toml`, как у настольного приложения и релиза: `versionName` равна версии, `versionCode` растёт с каждой версией (MAJOR × 1 000 000 + MINOR × 1 000 + PATCH). Раньше версия была зашита как 0.1.0 и не менялась бы при выпуске. Готово: PR #104.
- `[T-20.9a]` Клиент для iPhone. Готов интерфейс между Swift и ядром Alpha для чтения профиля, работы с пакетами, контроля состояния и проверки выхода.
- `[T-20.9b]` В редакторе профиля на iPhone можно менять транспорт, маршруты, DNS и MTU. Проверку параметров и сохранение ключей выполняет ядро Alpha.
- `[T-20.9c]` Профили iPhone хранятся в общей для приложения и расширения связке ключей. В списке видны только название и сервер, в системные настройки передаётся идентификатор.
- `[T-20.9d]` На iPhone приглашение открывается после подтверждения домена. Одноразовый код уходит только в теле HTTPS-запроса, перенаправления отключены.
- `[T-20.9e]` Расширение Packet Tunnel передаёт пакеты через системный интерфейс iOS, применяет маршруты IPv4 и IPv6, DNS и MTU. Приложение получает статистику и результат проверки выхода.
- `[T-20.9f]` iPhone проверяет профиль до переключения, защищает активный профиль от удаления и отбрасывает запоздавшие ответы старого сеанса.
- `[T-20.9g]` На экране импорта можно выбрать файл, отсканировать QR-код или вставить приглашение. Если профиль по одноразовой ссылке не удалось сохранить, операцию можно повторить без нового запроса.
- `[T-20.9h]` Главный экран iPhone показывает все профили и переключатели. В карточке доступны параметры подключения, счётчики, проверка внешнего IP, страны и задержки.
- `[T-20.9i]` Проект Xcode собирает приложение, расширение Packet Tunnel и тесты. Подготовка проекта и запуск на симуляторе описаны в [инструкции для iPhone](docs/ios.md).
- `[T-20.9j]` В CI добавлена сборка приложения и расширения для iPhone и симулятора. Тест строки профиля проверяет оба размера текста и ширину 320 и 430 точек.
- `[T-20.9k]` Хранилище профилей iPhone. Повреждённая запись не скрывает остальные, а ошибка сохранения не меняет исходный профиль.
- `[T-20.9l]` Одноразовые приглашения на iPhone. При обрыве связи до ответа запрос можно повторить вручную. Повторное сохранение уже выданного профиля выполняется на телефоне.
- `[T-20.9m]` Проверены маски IPv4 на границах диапазона и обработка маршрутов и DNS при изменении профиля на iPhone.
- `[T-20.9n]` После ответа расширения или отмены запроса приложение на iPhone останавливает таймер. Запоздалый ответ не меняет результат следующего запроса.
- `[T-20.9o]` На iPhone можно выбрать другое имя профиля до отправки одноразового кода. Проверка учитывает пробелы по краям и регистр букв.

**Проверка:** unit-тесты правил автовключения и логики приложения, снимки экранов в CI, ручная проверка на устройствах перед релизом.

### T-21. Общий профиль приложений и постквантовые ключи в нём

Профиль приложений с ключами внутри (T-16.2) читают и Android, и служба `alpha service` для компьютеров (T-20.4), поэтому он переезжает в библиотеку `alpha-cli`. Затем в профиль добавляются ключи ML-KEM-768 из T-18, чтобы мобильный клиент получал ту же постквантовую защиту, что `alpha up`: `interface.pq_private_key` (зерно 64 байта в base64, секрет) и `peer.pq_public_key`. Без `pq_public_key` у сервера рукопожатие остаётся v0.1, как в CLI. Протокол не меняется.

Задача делится на PR:

- `[T-21.1]` Модуль профиля переезжает в `alpha_cli::profile` без изменений поведения; `alpha-android` его реэкспортирует, fuzz-цель `app_profile` смотрит туда же.
  - `[T-21.1]` Импорт и редактор отклоняют профиль с выбранным UDP, если у сервера указан только адрес HTTPS. Готово.
- `[T-21]` Импорт, редактор и экспорт профилей сохраняют отдельный корневой сертификат сервера для HTTPS. Старые профили остаются совместимыми. Готово.
  - `[T-21]` LuCI и OpenWrt сохраняют `https_ca_der` при импорте профиля. Клиент отклоняет сочетание корневого сертификата профиля с дополнительным `ca_file`. Готово.
- `[T-21.2]` Ключи ML-KEM в профиле, JSON-виде и JNI (`generatePqPrivateKey`, `pqPublicKeyOf`, зерно в `parseProfile`, `toToml`, `startTunnel`), запуск через `TunnelSetup::from_config_with_pq`, поля в `:tunnel-api` и `:tunnel`, тесты и `docs/android.md`.
- `[T-21.3]` Подготовка профиля приложения для сервера на OpenWrt. Адрес из пула не пересекается с адресами роутера, клиентов и их подсетей. Готово.
- `[T-21.4]` Список выданных профилей LuCI показывает только имя, адрес, транспорт, доступ и идентификатор. Клиенты, которых добавили вручную, остаются в настройках интерфейса. Готово.
- `[T-21.5]` Команда `check-access` сверяет зону сервера и списки адресов. Проверка домашнего доступа ограничена выбранной частной сетью и одним адресом клиента. Готово.
- `[T-21.6]` Перед выдачей профиля настройки проверяются на отдельной копии UCI. Несохранённые правки в LuCI и изменения другого администратора останавливают операцию. Готово.
- `[T-21.7]` Команды `issue` и `revoke` меняют только выбранный сервер и его правила доступа. При ошибке роутер возвращает прежнюю конфигурацию. Готово.
- `[T-21.8]` Методы `issue` и `revoke` требуют права записи. Код QR создаётся локально. Если его нельзя построить, клиент получает TOML. Готово.
- `[T-21.9]` На странице «Сеть → Профили Alpha» можно создать профиль, сохранить TOML и QR-код, отозвать доступ. Для домашней сети требуется явный выбор. Готово.

**Проверка:** тесты профиля (круговой путь с ключами ML-KEM, ключ сервера без своего зерна, неверные длины), туннель на петле с рукопожатием v0.2, fuzz-цель профиля, тесты JVM модуля `:tunnel`.

### T-22. Документация, вики, README и лицензия

Решение владельца от 20.12.2026 (тред проекта): полная документация для пользователей и разработчиков, исправленный README и лицензия. Протокол и код не меняются.

- Вики это каталог `docs/` с оглавлением `docs/README.md`: вкладка Wiki в репозитории выключена, а страницы в `docs/` меняются тем же PR, что и код, и не расходятся с `main`.
- Страницы: обзор, быстрый старт, установка, сервер, клиенты Linux и Windows, транспорт HTTPS, диагностика, справочники конфигурации и команд, устройство протокола, безопасность, устройство кода, разработка, частые вопросы, словарь терминов.
- `README.md` стал короткой входной страницей со ссылками на `docs/`. Лицензия MIT или Apache-2.0 на выбор (выбор владельца 20.12.2026): `LICENSE-MIT`, `LICENSE-APACHE`. Добавлены `SECURITY.md` (закрытые сообщения об уязвимостях) и `CONTRIBUTING.md`.
- Правило на будущее: PR, который меняет поведение программы, правит описывающие его страницы `docs/` в том же PR.
- `[T-22.1]` Документация догоняет T-20: настольное приложение, служба `alpha service` и приложение для Android описаны как готовые в README, обзоре, установке, частых вопросах, устройстве кода и справочниках; раздел `alpha service` в `docs/cli.md`; новая страница `docs/release-checklist.md` с ручными проверками перед выпуском. Готово: PR #103.

### T-23. Исправления по итогам документации

При сверке документации (T-22) с кодом нашлись ошибки. Каждая чинится отдельным PR с тестом, который без исправления падает, и с правкой страниц `docs/`, где ошибка описана. Протокол не меняется; если исправлению понадобится правка SPEC.md, его сливает владелец.

- `[T-23.1]` Клиент на Linux ставит IPv6-маршруты командой `ip -6 route …` вместо `ip route add -6 …`, которую `ip` отвергает; раньше любой IPv6-префикс в `allowed_ips` клиента не давал запустить `alpha up`. Файлы: `crates/alpha-cli/src/platform/linux.rs`, `scripts/netns-test.sh` (полный туннель IPv4 и IPv6), `docs/`. Готово: PR #73.
- `[T-23.2]` `alpha down` проверяет, что процесс из PID-файла действительно `alpha`, прежде чем послать ему сигнал. Готово: PR #75 (блокировка `flock` на PID-файле, `platform/pidfile.rs`).
- `[T-23.3]` `alpha diagnose` берёт адрес, путь и сертификат HTTPS-сервера из конфига (`https_endpoint`, `https_path`, `https_ca_file`), а не только из флага `--https`. Готово: PR #78.
- `[T-23.4]` Верхняя граница `mtu` в проверке конфига: пакет больше `MAX_WS_MESSAGE` не проходит через транспорт HTTPS. Готово: PR #82.
- `[T-23.5]` Второй сервер на занятом UDP-порту не встаёт молча в общую группу `SO_REUSEPORT`, а завершается с понятной ошибкой. Готово: PR #85.
- `[T-23.6]` `alpha diagnose | head` и другие команды не паникуют на закрытом канале вывода. Готово: PR #81.
- `[T-23.7]` Клиент на Windows передаёт длину IPv6-префикса адреса интерфейса в `netsh`. Готово: PR #87; до выпуска проверить вручную на Windows с Wintun.
- `[T-23.8]` Внешний транспорт по IPv6: UDP-сокеты клиента и сервера принимают IPv6-адрес собеседника. Затрагивает клиентские циклы, согласуется с задачей T-14. Готово: PR #88 (модуль `udp_family`: сервер слушает `[::]` для обоих семейств, клиент открывает сокет в семействе адреса сервера; IPv6-фаза `netns-test.sh` в CI).
- `[T-23.9]` SPEC 12.8 называет транспорт по умолчанию так же, как код: `https`, если у собеседника есть только адрес HTTPS. Меняет SPEC, сливает владелец. Готово: PR #89.
- `[T-23.10]` Доработки по замечаниям ревью T-23: откат сервера на IPv4 только при отсутствии IPv6 в системе (`EAFNOSUPPORT`), одна функция для семейства сокета, тест `check-config` с закрытым stdout, комментарий об окне между проверкой порта и группой `SO_REUSEPORT`. Готово: PR #90.

### T-24. Подготовка к первому выпуску

Решение владельца от 22.12.2026 (тред проекта): перед v0.1.0 исправить ошибки, которые заметят первые пользователи, целиком проверить серверную часть, дать клиентам панели переход на HTTPS и затем выпустить пробную версию. Каждая подзадача это отдельный PR с тестом и правкой страниц `docs/`. Изменения SPEC.md и модели угроз сливает владелец.

Клиенты:

- `[T-24.1]` Клиент на Windows не требует шлюз IPv6, если сервер указан IPv4-адресом. Раньше профиль с `::/0`, а такие выдаёт панель, не запускался в сети без IPv6. Шлюз IPv4 берётся из активного маршрута с наименьшей метрикой. Выбор маршрутов вынесен в `platform/windows_net.rs`, его тесты идут на всех ОС. Выполнено.
- `[T-24.2]` Проверка клиента Windows с настоящим Wintun в CI: адаптер, адреса, маршруты и их снятие. Разбор `route PRINT` проверяется и на выводе русской Windows. Это делает `scripts/service-test.ps1` через службу настольного приложения. Тест сразу нашёл ошибку: первые секунды после подключения адрес туннеля не работал, потому что Windows искала в сети такой же. Выполнено.
- `[T-24.3]` Туннель сразу восстанавливается после сна: таймеры учитывают время, пока устройство спало (`crates/alpha-cli/src/clock.rs`). Если сон длился дольше `REJECT_AFTER_SECS`, клиент сразу заменяет HTTPS-соединение, которое сервер уже закрыл, и выполняет в новом рукопожатие. Выполнено.
- `[T-24.4]` После смены сети клиенты на Linux, Windows и macOS обновляют маршрут к серверу и заново выполняют рукопожатие (`crates/alpha-cli/src/platform/uplink.rs`). HTTPS-соединение прежней сети заменяется новым. Переход в другую сеть на Linux проверяют `scripts/netns-test.sh` и `scripts/service-test.sh`. Выполнено.
- `[T-24.5]` Служба настольного приложения ставит DNS профиля и на macOS (`scutil`), а на Windows правило NRPT не даёт запросам уходить через другие адаптеры. Настройки убитой службы снимает следующий её запуск. Если DNS применить не удалось, приложение предупреждает на экране туннеля. Выполнено, проверка на настоящих Windows и Mac по `docs/release-checklist.md`.
- `[T-24.6]` `alpha.exe` запускается без установленного Visual C++ Redistributable: библиотека времени выполнения C встроена в программу (`.cargo/config.toml`), это проверяет `crates/alpha-cli/tests/windows_runtime.rs`. Выполнено.
- `[T-24.7]` Режим `auto` запускается по UDP, если имя HTTPS-сервера не разрешается. Имя клиент ищет дальше сам и ставит маршрут к найденным адресам, это проверяет `scripts/https-fallback-test.sh`. Выполнено.
- `[T-24.8]` Туннель на компьютере возвращается после перезагрузки и сбоя службы: служба помнит включённый туннель и повторяет запуск, пока нет сети. Маршрут к серверу, оставшийся от убитого процесса, следующий запуск узнаёт и заменяет, а на Windows маршруты больше не переживают перезагрузку. На Linux это проверяет `scripts/service-test.sh`. Выполнено, проверка на настоящих Windows и Mac по `docs/release-checklist.md`.

Сервер:

- `[T-24.9]` Полная проверка установщика, панели, агента и пакета OpenWrt. Найденные ошибки исправляются отдельными PR:
  - посетитель без входа не занимает соединения и ожидающие входы панели, которые нужны администратору. Выполнено;
  - подбор одноразового кода с чужим ключом администратора замедляется растущей паузой, а панель сообщает о нём при входе. Описание утечки ключа ведёт к `reset-access`. Выполнено;
  - установка и обновление по SHA собирают только коммиты, которые вошли в `main`. Выполнено;
  - `alphactl update-caddy` обновляет Caddy, который обслуживает домен панели. Раньше его копия не обновлялась. Выполнено;
  - ошибка в конфиге называет номер строки и не печатает её содержимое: там мог быть ключ, а ошибки попадают в журнал. Выполнено;
  - службы узла работают в более строгой изоляции systemd: у каждой только нужные ей системные вызовы, устройства, каталоги и виды сокетов. Это проверяет `deploy/tests/units.sh`. Выполнено;
  - сертификат участка каскада не называет программу, а его серийный номер случайный: порт участка виден сканерам. Касается новых участков. Выполнено;
  - один адрес не может занять все соединения сервера HTTPS: порт 443 открыт всем. Выполнено.
- `[T-24.10]` Проверки сетевых правил, резервных копий и обновления узла запускаются в CI. Там же сервер ставится из пакета на чистую машину, и к нему подключаются клиенты по UDP и HTTPS. Выполнено.
- `[T-24.11]` HTTPS для клиентов панели и адрес HTTPS в выдаваемых профилях. Порт 443 занимает Alpha, панель открывается на порту 8443 (решение владельца):
  - сервер HTTPS подхватывает продлённый сертификат без перезапуска. Выполнено;
  - ограничения на адрес клиента работают и тогда, когда сервер HTTPS принимает IPv4 и IPv6 на одном сокете. Выполнено;
  - узел умеет отдать порт 443 туннелю: копия сертификата, профили с адресом HTTPS, вход, ссылки и ключи доступа панели на её порту. Выполнено;
  - установщик ставит панель на порт 8443, команда `alphactl https` переключает уже работающий сервер и возвращает настройки при сбое. Выполнено.
- `[T-24.11a]` Панель выдаёт файл TOML и QR-код PNG при создании и замене профиля. В совместимом браузере можно передать файл через системное меню. При закрытии окна панель удаляет ссылки на скачивание. Выполнено.

Выпуск:

- `[T-24.12]` Документация, чек-лист и сборка релиза соответствуют текущему составу проекта. Версии 0.x выходят с пометкой Pre-release. Выполнено.
- `[T-24.13]` APK для Android в релизе, подписанный ключом владельца. Ключ лежит в окружении `release`, доступном только тегам `v*`. Подписывает и проверяет сертификат `.github/scripts/sign-apk.sh`, пробный прогон делает то же с одноразовым ключом. Выполнено.

### T-25. Установка приложения без ручных шагов

В v0.1.0 установщики ставят только приложение, а службу нужно ставить отдельно, командами от имени администратора. Владелец 23.12.2026 увидел в приложении «Служба не установлена» и спросил, почему она не ставится сама (тред проекта).

- `[T-25.1]` MSI ставит и запускает службу вместе с `alpha.exe` и `wintun.dll`, а при удалении убирает её. Службу, поставленную вручную, он забирает под своё управление, профили остаются. Обновление и восстановление не меняют список тех, кому разрешён доступ к службе. Установку поверх v0.1.0, восстановление и удаление проверяет `scripts/msi-test.ps1` в CI. Версия поднята до 0.1.1: MSI той же версии поверх установленной не ставится. Готово: PR #237.
- `[T-25.2]` PKG для Mac с Apple silicon устанавливает приложение и службу одной версии. Повторная установка сохраняет профили и группу доступа. В GitHub Actions на macOS проверены установка с нуля, обновление и восстановление службы. Тест `scripts/macos/installer.test.sh` проверяет ответ службы из учётной записи пользователя и сохранность профилей. Готово в PR #421.

### T-26. Автообновление клиентов

Владелец 23.12.2026: «надо сделать автообновление клиентов» (тред проекта). Сейчас о новой версии нужно узнать самому, скачать установщик и запустить его. Начинаем с Windows и Android. На Linux и macOS приложение на первом шаге только сообщает о новой версии: служба там ставится отдельно от приложения. Серверы обновляет `alphactl update`, к этой задаче они не относятся.

Устройство описано в [docs/updates.md](docs/updates.md): один подписанный файл по постоянному адресу, подпись Ed25519, открытый ключ в программе, установка только более новой версии. Ключ подписи по решению владельца хранится в секретах GitHub.

- `[T-26.1]` Файл обновления: формат, проверка подписи и версии, загрузка по HTTPS с пределами, команда `alpha update`, fuzz-цель `update_manifest`. Готово: PR #239.
- `[T-26.2]` Служба на Windows проверяет обновления, скачивает MSI в папку, закрытую для пользователей, и ставит его. Сама ставит, только когда туннель выключен и приложение закрыто, иначе ждёт кнопки в приложении. Неудачная установка возвращает прежнюю версию и не повторяется по кругу. Методы канала `update_*`. Имя канала службы защищено Windows: обычная программа не может его занять. Проверка в CI настоящим MSI. Готово: PR #240, исправления PR #247, #250, #251.
- `[T-26.3]` Настольное приложение: сообщение о новой версии, кнопка «Обновить», переключатель автоматической проверки и установки. На Linux и macOS вместо установки ссылка на страницу выпуска. Готово: PR #242.
- `[T-26.4]` Android: проверка дважды в день и при открытии приложения, загрузка и проверка APK в ядре, установка системным установщиком, сама или по кнопке. Прерванный туннель включается снова. Готово: PR #244.
- `[T-26.5]` Выпуск: `release.yml` составляет файл обновления, подписывает, проверяет командой `alpha update verify` и публикует. Этот PR собирается и на macOS, поэтому открывается с согласия владельца. Готово: PR #248, отделение ключей от собранных программ PR #252.

### T-27. Журнал подключений в приложениях

Владелец 23.12.2026: «нужно еще добавить логи или журналы подключений чтобы видеть проблемы с соединением» (тред проекта). Сейчас приложение показывает только состояние и последнюю ошибку, а лог службы на Windows открывают только администраторы. Нужен понятный журнал прямо в приложении: что туннель пробовал, что ответил сервер, почему не вышло или оборвалось. Его можно скопировать, сохранить и стереть. Ключей и секретного пути в нём нет.

- `[T-27.1]` Ядро и служба: события соединения с кодами, хранение последних 500 записей рядом с профилями, методы канала `journal` и `journal_clear`, проверка на настоящем туннеле в `scripts/service-test.sh` и `scripts/service-test.ps1`. Готово: PR #241, уточнение записей PR #243.
- `[T-27.2]` Экран журнала в настольном приложении: события словами, новые сверху, «Копировать», «Сохранить в файл», «Очистить». Если служба старой версии, приложение просит её обновить. Готово: PR #246.
- `[T-27.3]` Android: журнал в закрытом хранилище приложения и тот же экран. Готово: PR #249.
- `[T-27.4]` При обрыве HTTPS клиент пишет, какая операция завершилась ошибкой, какое кадрирование использовалось и когда назначена следующая попытка. Старые записи читаются без новых полей. Готово в PR #410.
- `[T-27.5]` В Android и настольном клиенте журнал объясняет причины обрыва. Отчёт разделяет восстановление HTTPS и туннеля, заменяет имена профилей номерами и пропускает адреса и свободный текст ошибок. Готово в PR #411.
- `[T-27.6]` В Android и настольном приложении из журнала можно открыть диагностику, найти событие по коду или тексту, скопировать одну запись или сохранить только отобранные события. Готово в PR #412.
- `[T-27.7]` Команда `J` в локальном канале iOS возвращает обновления журнала без имён, адресов и свободного текста ошибок. Очередь служебных событий остаётся независимой. Готово в PR #413.
- `[T-27.8]` Расширение iPhone сохраняет до 32 последних событий в отдельной записи Keychain. Журнал различает отключение вручную, потерю сети, замену туннеля системой и ошибки запуска, маршрутов и передачи пакетов. Готово в PR #414.
- `[T-27.9]` На экране профилей iPhone можно открыть журнал, найти причину обрыва и время восстановления, скопировать строку или поделиться отчётом с учётом фильтра. Готово в PR #415.
- `[T-27.10]` В Android журнал отличает отзыв разрешения и завершение службы при работающем туннеле от нового подключения и выключения по запросу приложения. Старые записи читаются без причины. Готово в PR #416.
- `[T-27.11]` Неизвестный код больше не скрывает соседние события. Если данные журнала повреждены, новая запись создаёт читаемую историю. При отказе Keychain прежний журнал не перезаписывается. Готово в PR #417.
- `[T-27.12]` Запоздалая проверка состояния больше не пишет об успешном подключении к уже оборванному каналу HTTPS. Повторное открытие TCP само по себе не означает восстановление туннеля. Готово в PR #418.
- `[T-27.13]` При восстановлении связи журнал различает время без канала HTTPS, время без активной сессии и время с первого предупреждения об отсутствии ответа. Готово в PR #419.
- `[T-27.14]` Клиенты уточняют причину отказа при проверке сертификата HTTPS. Имена из сертификата и текст ошибки TLS остаются за пределами отчёта. Готово в PR #420.

### T-28. Удобство настольного приложения

Владелец 25.12.2026: «начни с настольного приложения». Берём то, чего на компьютере не хватает по сравнению с Android. Запуск приложения при входе в систему не делаем: включённый туннель после перезагрузки поднимает служба, а открытое приложение мешает ей ставить обновления без вопросов.

- `[T-28.1]` Показ профиля QR-кодом, чтобы перенести его на телефон. Кодирование общее с Android (`QrCodes` в `:tunnel-api`).
- `[T-28.2]` Автовключение по сетям Wi-Fi: имя сети на Windows, macOS и Linux и правила из `:autotunnel`. Правила работают в службе: закрытое приложение за сетью не следит. Linux готов: служба ([desktop-service.md](docs/desktop-service.md#автовключение-по-сети), PR #256) и экран в приложении ([desktop-app.md](docs/desktop-app.md#автовключение-по-сети)). В Windows служба получает имя сети через WinRT (PR #307). До выпуска проверьте доступ к имени сети от учётной записи службы [на устройстве с Wi-Fi](docs/release-checklist.md#автовключение-по-сети-в-windows). macOS отложен до появления способа читать имя сети из службы.

### T-29. Скорость и наблюдение каскада

Цель: убрать лишние задержки и сбросы на пути через несколько серверов и показать администратору, на каком участке падает скорость. Формат пакетов, рукопожатие и модель угроз не меняются. Каждая подзадача это отдельный PR со своей строкой в таблице.

- Исправления: `[T-29.1]` тесты службы Windows под обычной учётной записью, `[T-29.2]` пакет сверх MTU не сбивает сеанс, `[T-29.5]` счётчик отправки клиента, `[T-29.16]` приём датаграмм у границы таймаута Windows, `[T-29.17]` тест порядка отправки UDP.
- Скорость: `[T-29.3]` поиск маршрута, `[T-29.4]` запуск и восстановление HTTPS без ожидания таймера, `[T-29.6]` очередь HTTPS, `[T-29.7]` сроки сеансов на пачку, `[T-29.8]` записи HTTP/2, `[T-29.13]` ядра процессора для промежуточного узла.
- Несколько HTTPS-каналов на одном участке Linux: `[T-29.9]`. Режим экспериментальный и включается явно на обоих концах.
- Измерения и панель: `[T-29.10]` замер по всей цепи, `[T-29.11]` метрики процессов на каждом узле, `[T-29.12]` графики, просадки и скорость клиентов.
- Стенд и документация: `[T-29.14]` воспроизводимый каскад TCP через IPv6 в изолированных пространствах имён (`scripts/bench-cascade.sh`): скорость по окнам приёмника, просадки, задержка под нагрузкой. `[T-29.15]` размеры пакетов UDP для IPv4 и IPv6.

### T-30. Клиент и сервер для Keenetic

На моделях с Entware обе роли могут работать одновременно. В KeeneticOS 5.x используются интерфейсы OpkgTun. Выбор домашних устройств и маршрутов остаётся в настройках роутера. Веб-панель Alpha отвечает за профили, выдачу и отзыв доступа, состояние и управление процессами. Установка не меняет прошивку, маршрут по умолчанию и доступ к локальной сети.

Этапы идут отдельными PR. Сначала проверяем запуск и интеграцию с KeeneticOS, затем хранение профилей и выдачу доступа, управление процессами, защищённый вход, интерфейс панели и сборку для разных процессоров. Проверка в сетевых пространствах Linux дополняет проверку на роутере. [Инструкция](docs/keenetic.md).

### T-31. Обновление клиентов и выпуск пакетов для роутеров

При выдаче и отзыве профиля остальные устройства должны сохранить сеансы. Проверяем повторную выдачу адреса, отказ старому ключу, порядок устройств в панели и возврат к последней сохранённой конфигурации после сбоя. Для Keenetic и OpenWrt нужны отдельные проверки на уровне сетевого интерфейса. Для выпуска проверяем сборку пакетов, установку и подлинность обновлений.

### T-33. Проверка загрузок

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-33.1 | Проверка отдельного файла выпуска по подписанному списку | T-26.1 | `crates/alpha-cli/src/update_cmd.rs`, `crates/alpha-cli/tests/update_verify.rs`, `docs/updates.md` | done (PR #447) |
| T-33.2 | Установить версию программы 0.1.5 для пакетов и установщиков | T-33.1 | `Cargo.toml`, `Cargo.lock`, `README.md`, `docs` | done (PR #452) |
| T-33.3 | Пояснить выбор и проверку пакетов для роутеров | T-32.5, T-33.2 | `README.md`, `docs` | done (PR #455) |

### T-34. Единая панель сети

Панель связывает профили со схемой сети. Состояние узла, результат проверки внешнего адреса и недавняя активность клиента — разные показатели. Если данных нет, показываем это явно. Выбор маршрута остаётся за администратором.

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-34.1 | Показать маршрут профиля и перейти из карточки клиента на схему | T-33.2 | `admin/web`, `deploy/tests`, `docs/console.md` | done (PR #459) |
| T-34.2 | Открыть из узла профили, которым он нужен для выхода | T-34.1 | `admin/web`, `deploy/tests`, `docs/console.md` | done (PR #460) |
| T-34.3 | Сравнить ручные замеры скорости на участках, основном и резервном маршрутах | T-33.2 | `admin/web`, `deploy/tests`, `docs/console.md` | done (PR #461) |
| T-34.4 | Показать историю загрузки процессора каждого узла | T-33.2 | `admin/web`, `deploy/tests`, `docs/console.md` | done (PR #462) |
| T-34.5 | Сохранить в реестре платформу роутера отдельно от группы | T-33.2 | `admin`, `deploy/tests`, `docs/console.md` | done (PR #463) |
| T-34.6 | Связать профили OpenWrt, Keenetic и MikroTik со схемой сети и управлением доступом | T-34.2, T-34.5 | `admin/web`, `deploy/tests`, `docs/console.md` | done (PR #464) |

### T-35. Наблюдение за качеством связи

В карточке участка видно, когда сосед перестал отвечать на ICMP и как менялась скорость. Уведомление о просадке должно отличаться от сообщения об обрыве. Для проверки используем отчёты узлов, без дополнительной нагрузки на соединение.

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-35.1 | Показать на графике долю запросов ICMP без ответа | T-34.4 | `admin/web/topology.mjs`, `deploy/tests`, `docs/console.md` | done (PR #465) |
| T-35.2 | Уведомлять о падении скорости при признаках проблем со связью | T-35.1 | `admin/web`, `deploy/tests`, `docs/console.md` | done (PR #466) |

### T-36. Сверка внешнего адреса устройства

Администратор сравнивает результат с устройства с последними проверками узлов. Адрес, который увидел внешний сервис, зависит от семейства IP и назначения запроса. Совпадения с одним из узлов недостаточно, чтобы восстановить весь путь.

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-36.1 | Сверить IP устройства с адресами узлов в единой панели | T-35.2 | `admin/web`, `deploy/tests`, `docs/console.md` | done (PR #467) |
| T-36.2 | Проверить выход активного клиента OpenWrt и Keenetic по команде на роутере | T-36.1 | `platform`, `docs` | done (PR #468) |
| T-36.3 | Запустить проверку выхода роутера из LuCI | T-36.2 | `openwrt`, `platform/openwrt`, `docs/openwrt.md` | done (PR #469) |
| T-36.4 | Запустить проверку выхода роутера из панели Keenetic | T-36.2 | `platform/keenetic`, `keenetic/tests`, `docs/keenetic.md` | done (PR #470) |

### T-37. Версии узлов и состояние отката

В карточке сервера видны версия программы, установленная сборка и сохранённая копия. Для управляемого узла сведения запрашиваем вручную. Если узел не передал данные или маршрут успел измениться, панель не подставляет версию соседнего сервера.

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-37.1 | Показать сборку локального сервера и наличие копии для отката | T-36.1 | `admin`, `deploy/tests`, `docs/console.md` | done (PR #471) |
| T-37.2 | Запросить версию выбранного узла по управляемой цепочке | T-37.1 | `admin`, `fuzz` | done (PR #472) |
| T-37.3 | Передать результат проверки в панель без блокировки остальных запросов | T-37.2 | `admin`, `fuzz` | done (PR #473) |
| T-37.4 | Показать версию и копию для отката в карточке удалённого узла | T-37.3 | `admin/web`, `deploy/tests`, `docs/console.md` | done (PR #474) |

### T-38. Установка подготовленной сборки

Администратор готовит пакет на самом сервере. Панель может применить только эту копию после подтверждения. При ошибке запуска установщик возвращает прежнюю версию. Обновление одного узла не даёт прав на другие серверы.

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-38.1 | Подготовить и отменить установку проверенной копии пакета на сервере | T-37.1 | `deploy`, `docs/console.md` | done (PR #475) |
| T-38.2 | Передать панели сведения о подготовленном пакете | T-38.1 | `admin` | done (PR #476) |
| T-38.3 | Принять подтверждение и запустить штатное обновление сервера | T-38.2 | `admin`, `fuzz` | done (PR #477) |
| T-38.4 | Подтвердить обновление в панели и проверить установленную сборку | T-38.3 | `admin/web`, `deploy/tests`, `docs/console.md` | done (PR #478) |
| T-38.5 | Показать права, с которыми запускается локальная проверка пакета, и проверить отмену | T-38.1 | `deploy`, `docs/console.md` | done (PR #479) |

### T-39. Результат установки после входа в панель

При обновлении веб-служба перезапускается. После повторного входа администратор должен видеть, установилась ли выбранная сборка, удалось ли восстановить предыдущую или нужна помощь. Сведения о последней попытке хранятся на сервере отдельно от пакетов и реестра клиентов.

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-39.1 | Сохранить исход последней установки подготовленного пакета | T-38.1 | `deploy/upgrade.sh`, `deploy/tests` | done (PR #480) |
| T-39.2 | Передать панели время и исход попытки установки на этом сервере | T-38.3, T-39.1 | `admin` | done (PR #481) |
| T-39.3 | Показать исход установки после повторного входа и отличить его от текущей версии | T-38.4, T-39.2 | `admin/web`, `deploy/tests`, `docs/console.md` | done (PR #482) |

### T-40. Сверка выхода по профилю роутера

Клиентский контейнер MikroTik может проверить, какой адрес виден через его туннель. В панели администратор открывает профиль и видит инструкцию для выбранной платформы. Метка профиля не меняет настройки роутера.

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-40.1 | Проверить внешний IPv4 или IPv6 из клиентского контейнера RouterOS ARM64 | T-36.2 | `alpha-cli`, `openwrt/compile.sh`, `routeros`, `docs/routeros.md` | done (PR #483) |
| T-40.2 | В карточке профиля подсказать, где проверить внешний IP роутера | T-36.1, T-36.3, T-36.4, T-40.1 | `admin/web`, `deploy/tests`, `docs/console.md` | done (PR #484) |

### T-41. Сравнение основного маршрута и резерва

Администратор сопоставляет результаты двух ручных проверок. Панель считает разницу в каждом направлении по фактическим объёмам и времени передачи. Короткий замер отдельного участка не заменяет проверку всего пути.

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-41.1 | Сравнить скорость основного маршрута и резерва в истории проверок | T-34.3 | `admin/web`, `deploy/tests`, `docs/console.md` | done (PR #485) |

### T-42. Подготовка выпуска 0.1.6

Общий номер версии используют консольные программы, приложения и пакеты для роутеров. Перед тегом проверьте сборки на последнем коммите `main` по [списку проверок](docs/release-checklist.md).

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-42.1 | Установить версию программ и обновить примеры в документации | T-39.3, T-40.2, T-41.1 | `Cargo.toml`, `Cargo.lock`, `README.md`, `docs` | done (PR #486) |

### T-43. Диагностика нагрузки на ретранслятор

Для замеров на промежуточном узле нужны счётчики обоих направлений. Они включаются только по запросу. В отчёте нет адресов, содержимого пакетов и параметров профиля. Сравнивать стоимость обработки трафика можно только при одинаковых размерах буферов сокета.

| ID | Задача | Зависит от | Файлы | Статус |
|---|---|---|---|---|
| T-43.1 | По запросу показывать число чтений UDP, групп GRO, принятых и отклонённых очередью HTTPS сообщений и ошибок отправки | T-29.27e | `bin/alpha-relay`, `docs/transit.md` | done (PR #487) |
| T-43.2 | Показывать размер буферов UDP, который назначило ядро при запуске ретранслятора | T-43.1, T-29.31 | `bin/alpha-relay`, `docs/transit.md` | done (PR #488) |
| T-43.3 | Отличать переполнение очереди HTTPS от других отказов и видеть повторы TCP между узлами | T-43.2 | `bin/alpha-relay`, `docs/transit.md` | done (PR #489) |

## После версии 0.1

Эти пункты не берутся без решения владельца (см. SPEC.md, раздел 9):

- Режим маскировки под QUIC (TLS через HTTPS вынесен в T-13).
- Cookie-механизм против DoS.
