# Клиент Protocol Alpha на macOS

`alpha up` на macOS работает на интерфейсе `utun` (через `tun-rs`), адреса и маршруты настраивает командами `ifconfig` и `route`. Пакетный цикл общий с Windows (`alpha_cli::client::run_threaded`, на потоках ОС): UDP, HTTPS-транспорт и автопереход UDP → HTTPS (SPEC.md, раздел 12.8). Приложения с Network Extension пока нет.

## Сборка

Нужны Xcode Command Line Tools (`xcode-select --install`) и rustup; версию Rust из `rust-toolchain.toml` rustup поставит сам.

```bash
cargo build --release -p alpha-cli
sudo install -m 0755 target/release/alpha /usr/local/bin/alpha
```

Когда выйдет релиз, для Mac на Apple silicon можно взять готовый `alpha` из архива `alpha-vX.Y.Z-aarch64-apple-darwin.tar.gz` ([Установка](install.md#готовые-сборки)); Gatekeeper не пропускает неподписанный файл из интернета, поэтому после проверки суммы снимите с него метку карантина: `xattr -d com.apple.quarantine alpha`.

## Ключи и конфигурация

Ключи и конфиг такие же, как на Linux (см. [README](../README.md)):

```bash
sudo mkdir -p /etc/alpha
sudo alpha genkey --output /etc/alpha/client.key
sudo sh -c 'alpha pubkey < /etc/alpha/client.key'   # открытый ключ для сервера
sudo alpha check-config /etc/alpha/client.toml
```

## Запуск и остановка

```bash
sudo alpha up /etc/alpha/client.toml              # Ctrl+C останавливает
sudo alpha up /etc/alpha/client.toml -i utun7     # конкретный utun
sudo alpha down                                   # из другого терминала
```

Имя интерфейса на macOS всегда `utunN`. Если `--interface` не имеет вида `utunN` (по умолчанию `alpha0`), ядро выбирает свободный номер, а имя из `--interface` служит только меткой экземпляра: по нему `alpha down` находит файл `/var/run/alpha-<имя>.pid` и посылает процессу SIGTERM. Поэтому `alpha down` вызывается с тем же `--interface`, что и `alpha up`. Выбранный `utunN` печатается в журнале при запуске.

Туннель останавливается по SIGINT (Ctrl+C), SIGTERM (`alpha down`) и SIGHUP (закрытый терминал) и при этом убирает свои маршруты.

## Что меняется в системе

- Новый интерфейс `utunN` с MTU из конфига и адресами из `address`. У IPv4-адреса на `utun` (интерфейс точка-точка) адрес назначения равен самому адресу, как в `wg-quick`.
- Маршрут в `utunN` для сети каждого адреса, если префикс короче /32 (/128), как на Linux и Windows.
- Только у клиента (нет `listen_port`):
  - если в `allowed_ips` есть `0.0.0.0/0`: маршруты `0.0.0.0/1` и `128.0.0.0/1` в `utunN` и маршрут к каждому адресу сервера (`endpoint` и адреса `https_endpoint`) через прежний шлюз по умолчанию из `route -n get default`; маршрут по умолчанию системы не трогается;
  - то же для `::/0`: `::/1`, `8000::/1` и маршруты к IPv6-адресам сервера через шлюз из `route -n get -inet6 default`;
  - остальные префиксы `allowed_ips` идут в `utunN`.

При смене сети (другой Wi-Fi, кабель) клиент сам находит новый шлюз, заменяет маршруты к серверу и заново выполняет рукопожатие. Шлюз он берёт из `netstat -nr`: пока работает полный туннель, `route get default` может ответить половиной, которая ведёт в туннель. На настоящем Mac это пока не проверялось.

Все добавленные маршруты удаляются при остановке и при ошибке запуска. Посмотреть их можно командой `netstat -rn`.

## Ограничения

- **`alpha up` не меняет DNS**, как на Linux и Windows. DNS из профиля ставит [служба настольного приложения](desktop-service.md#dns-профиля). При полном туннеле запросы к DNS-серверу из локальной сети (например, роутеру) идут мимо туннеля. Чтобы этого избежать, задайте DNS вручную: `networksetup -setdnsservers Wi-Fi 1.1.1.1` (вернуть: `networksetup -setdnsservers Wi-Fi empty`).
- Сервер HTTPS-транспорта (секция `[https]`) работает только на Linux. Сервер на UDP (`listen_port`) запустится, но NAT и пересылку пакетов на macOS программа не настраивает.
- Нужны права root (`sudo`).
- Если процесс убит без возможности убрать за собой (`kill -9`, аварийное завершение), `utunN` и маршруты в него исчезают вместе с процессом, но маршрут к серверу через шлюз и файл `/var/run/alpha-<имя>.pid` остаются. Следующий запуск с полным туннелем заменит этот маршрут своим и при остановке удалит. Убрать его вручную: `sudo route -n delete -host <адрес сервера>` (для IPv6 `sudo route -n delete -inet6 -host <адрес>`). PID-файл мешать не будет: его никто не держит, поэтому `alpha down` не пошлёт сигнал по номеру из него, а следующий `alpha up` его перезапишет.
- В CI на `macos-latest` проверяются сборка, clippy и unit-тесты. Сквозного теста с `utun` в CI нет: нужны права root.
