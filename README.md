# Protocol Alpha

[![CI](https://github.com/Asofwar/Protocol-alpha/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Asofwar/Protocol-alpha/actions/workflows/ci.yml)
[![Лицензия: MIT или Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#лицензия)

Протокол туннелирования на Rust с постквантовой криптографией и маскировкой трафика. В режиме UDP пакеты выглядят как случайные байты. Сервер отбрасывает без ответа пакеты, которые не прошли проверку. Если сеть блокирует незнакомый UDP-трафик, протокол может работать поверх HTTPS.

> **Статус: экспериментальный.** Спецификация версии 0.2.1, программа 0.1.5. [Готовые сборки](docs/install.md#готовые-сборки) пробные, независимого аудита криптографии ещё не было. Не используйте Protocol Alpha там, где от защиты трафика зависит безопасность людей, пока аудит не пройден.

## Возможности

- **Шифрование.** Пакеты шифруются ChaCha20-Poly1305. Ключи сеанса получаются из гибридного обмена X25519 + ML-KEM-768, поэтому записанный сегодня трафик не расшифровать и квантовым компьютером в будущем. Ключи меняются каждые 2 минуты, кража постоянного ключа не раскрывает прошлые сеансы.
- **Постквантовая аутентификация** (по желанию). С ключами ML-KEM-768 у сервера и клиента (рукопожатие v0.2) квантовый компьютер не поможет выдать себя за одну из сторон. Клиенты без этих ключей работают по v0.1 на том же сервере.
- **Маскировка.** Рукопожатие и заголовки пакетов неотличимы от случайных байт, длины выравниваются паддингом. Сервер молчит в ответ на любой пакет, который не прошёл проверку.
- **Транспорт HTTPS.** TLS 1.3 с WebSocket или HTTP/2 на вашем домене с обычным сертификатом. Посторонним сервер показывает сайт-заглушку. Клиент сам переходит с UDP на HTTPS, когда UDP режут, и возвращается обратно.
- **Скорость.** На тестовом стенде 5.4–6.2 Гбит/с на одном TCP-потоке против 3.8–4.4 у `wireguard-go` на той же машине; сервер раскладывает клиентов по ядрам процессора.
- **Диагностика.** `alpha diagnose` отличает блокировку адреса сервера от блокировки протокола и подсказывает, что делать.

Как всё это устроено: [Как устроен протокол](docs/how-it-works.md). Полное описание формата: [SPEC.md](SPEC.md).

## Платформы

| Платформа | Что есть |
|---|---|
| Linux | клиент и сервер, UDP и HTTPS; настольное приложение |
| [OpenWrt 24.10 и 25.12](docs/openwrt.md) | клиент и сервер в LuCI, управление через netifd и UCI, подбор пакетов APK и IPK по архитектуре роутера |
| [Keenetic с Entware](docs/keenetic.md) | клиент и сервер, панель с QR-кодами и журналом, интерфейсы OpkgTun для штатных политик KeeneticOS 5.0 и новее |
| [MikroTik ARM64](docs/routeros.md) | образы клиента и сервера для RouterOS 7 с контейнерами и TUN |
| Windows | клиент через Wintun, UDP и HTTPS; настольное приложение |
| macOS | клиент через `utun`, UDP и HTTPS; настольное приложение (Apple silicon) |
| [Android](docs/android.md#7-приложение-app) | приложение со списком туннелей, автовключением и виджетом. Подписанный APK входит в релизы после v0.1.0 |
| [iPhone с iOS 17 и новее](docs/ios.md) | клиент с UDP и HTTPS. Приложение и расширение нужно собрать и подписать на Mac. На iPhone туннель пока не проверяли |

[Установка на компьютере и телефоне](docs/install.md) · [Выбор и проверка пакета для роутера](docs/routers.md)

## Сервер с панелью управления

[Мастер установки для Linux](docs/console.md) настраивает один сервер или каскад из нескольких узлов. В панели можно выдать профиль для телефона, компьютера или OpenWrt, приостановить доступ и посмотреть трафик каждого клиента. С доменом панель работает по HTTPS, без домена открывается через SSH.

## Быстрый старт

Сборка из исходников (нужны `git`, компилятор C и [rustup](https://rustup.rs); нужную версию Rust rustup поставит сам по `rust-toolchain.toml`):

```bash
git clone https://github.com/Asofwar/Protocol-alpha.git
cd Protocol-alpha
cargo build --release --locked --bin alpha
sudo install -m 0755 target/release/alpha /usr/local/bin/alpha
```

Ключи на сервере (на клиенте так же, с файлом `client.key`):

```bash
sudo install -d -m 0700 /etc/alpha
sudo alpha genkey --output /etc/alpha/server.key   # закрытый ключ, права 0600
sudo cat /etc/alpha/server.key | alpha pubkey      # открытый ключ, его отдают клиенту
sudo alpha genpsk --output /etc/alpha/client1.psk  # общий ключ для этого клиента, копия кладётся на клиента
```

Сервер, `/etc/alpha/server.toml`:

```toml
[interface]
private_key_file = "/etc/alpha/server.key"
listen_port = 51820
address = ["10.77.0.1/24"]

[[peer]]
public_key = "<открытый ключ клиента>"
psk_file = "/etc/alpha/client1.psk"
allowed_ips = ["10.77.0.2/32"]
```

Клиент, `/etc/alpha/client.toml`:

```toml
[interface]
private_key_file = "/etc/alpha/client.key"
address = ["10.77.0.2/32"]

[[peer]]
public_key = "<открытый ключ сервера>"
psk_file = "/etc/alpha/client.psk"
allowed_ips = ["0.0.0.0/0"]       # весь IPv4-трафик через туннель
endpoint = "203.0.113.10:51820"
keepalive = 25
```

Запуск (сначала на сервере, на нём же нужно включить пересылку пакетов и NAT, см. [Быстрый старт](docs/quickstart.md)):

```bash
sudo alpha check-config /etc/alpha/server.toml
sudo alpha up /etc/alpha/server.toml     # интерфейс alpha0, Ctrl+C или `sudo alpha down` останавливает
```

Пошагово, с NAT, проверкой и постквантовыми ключами: [Быстрый старт](docs/quickstart.md). Если туннель не поднимается: `sudo alpha diagnose /etc/alpha/client.toml` и [Диагностика](docs/troubleshooting.md).

## Документация

Вся документация на русском лежит в [docs/](docs/README.md):

- **Начало:** [Что такое Protocol Alpha](docs/overview.md), [Быстрый старт](docs/quickstart.md), [Установка](docs/install.md).
- **Руководства:** [сервер](docs/server-setup.md), клиенты на [Linux](docs/linux-client.md), [Windows](docs/windows.md) и [macOS](docs/macos.md), [настольное приложение](docs/desktop-app.md), приложения для [Android](docs/android.md#7-приложение-app) и [iPhone](docs/ios.md), [транспорт HTTPS](docs/https-transport.md), [диагностика](docs/troubleshooting.md).
- **Справочник:** [конфигурация](docs/configuration.md), [команды `alpha`](docs/cli.md), [частые вопросы](docs/faq.md), [словарь терминов](docs/glossary.md).
- **Как это работает:** [протокол](docs/how-it-works.md), [безопасность](docs/security.md), [производительность](docs/benchmarks.md), [спецификация](SPEC.md).
- **Разработка:** [устройство кода](docs/architecture.md), [разработка и участие](docs/development.md), [ядро для Android](docs/android.md), [план работ](ROADMAP.md).

## Известные ограничения

- `alpha` не меняет настройки DNS: при полном туннеле DNS нужно направить через туннель самостоятельно.
- Сервер работает только на Linux; работы за обратным прокси или CDN нет.

## Безопасность

Что протокол защищает и чего не защищает, какие библиотеки использует и как защищён сам код: [docs/security.md](docs/security.md). Об уязвимостях сообщайте закрыто, по [SECURITY.md](SECURITY.md).

## Участие

Ошибки, проверка на реальных устройствах, ревью криптографии и PR приветствуются: [CONTRIBUTING.md](CONTRIBUTING.md). Правила репозитория для людей и ИИ-агентов: [CLAUDE.md](CLAUDE.md), задачи: [ROADMAP.md](ROADMAP.md).

## Лицензия

Protocol Alpha распространяется на условиях лицензии MIT или Apache License 2.0, на ваш выбор: [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE).

Если вы явно не указали иное, любой вклад, который вы намеренно отправляете в проект, лицензируется на тех же условиях (MIT или Apache-2.0), без дополнительных условий.

## In English

Protocol Alpha is an experimental tunneling protocol written in Rust: ChaCha20-Poly1305 data packets, a hybrid X25519 + ML-KEM-768 handshake (optionally with post-quantum authentication via static ML-KEM keys), traffic that looks like random bytes with a silent server, and a fallback transport inside real HTTPS (TLS 1.3 with WebSocket or HTTP/2) for networks that block UDP. It has not been audited yet. The server runs on Linux. Clients for Linux, Windows and macOS run from the command line or as desktop apps. There are also mobile clients for [Android](docs/android.md#7-приложение-app) and [iPhone](docs/ios.md) (iOS 17 or later). To install on an iPhone, build and sign the app and its extension on a Mac. CI runs tests in the iOS Simulator. The tunnel remains untested on a physical iPhone. The specification ([SPEC.md](SPEC.md)) and documentation ([docs/](docs/README.md)) are in Russian. Licensed under MIT or Apache-2.0, at your option.
