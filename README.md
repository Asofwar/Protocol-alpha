# Protocol Alpha

VPN-протокол на Rust с постквантовым обменом ключами и маскировкой трафика.

- **Шифрование**: ChaCha20-Poly1305, ключи сеанса из гибридного обмена X25519 + ML-KEM-768. Перехваченный сегодня трафик не расшифровать и с квантовым компьютером в будущем.
- **Постквантовая аутентификация** (с версии 0.2, по желанию): у сервера и клиента есть ещё и постоянные ключи ML-KEM-768, и выдать себя за одну из сторон можно, только взломав и X25519, и ML-KEM (SPEC.md, раздел 4.7).
- **Маскировка**: рукопожатие и заголовки пакетов выглядят как случайные байты, длины выравниваются паддингом. Сервер молчит в ответ на любой пакет, который не прошёл проверку, поэтому его не найти сканированием.
- **Транспорт**: UDP, интерфейс TUN (L3). Linux (клиент и сервер), Windows (клиент через Wintun) и macOS (клиент через utun).

Протокол описан в [SPEC.md](SPEC.md), план работ в [ROADMAP.md](ROADMAP.md). Версия спецификации 0.2, внешнего аудита ещё не было.

## Установка

Готовые бинарники для Linux x86_64 и Windows x86_64 будут прикладываться к [релизам](https://github.com/Asofwar/Protocol-alpha/releases) по тегу `v*`. Сборка из исходников:

```bash
git clone https://github.com/Asofwar/Protocol-alpha.git
cd Protocol-alpha
cargo build --release --bin alpha
sudo install -m 0755 target/release/alpha /usr/local/bin/alpha
```

Нужен Rust, версию из `rust-toolchain.toml` rustup поставит сам. На Linux нужен `iproute2` (команда `ip`), запуск туннеля требует root или `CAP_NET_ADMIN`.

## Ключи

```bash
sudo mkdir -p /etc/alpha
sudo alpha genkey --output /etc/alpha/server.key     # закрытый ключ, права 0600
sudo alpha pubkey < /etc/alpha/server.key            # открытый ключ, его отдают клиентам
sudo alpha genpsk --output /etc/alpha/client1.psk    # общий ключ PSK для пары сервер-клиент
```

PSK необязателен. Один и тот же файл PSK кладётся на сервер и на клиента.

### Постквантовые ключи (v0.2)

Чтобы аутентификация сторон выдерживала и квантового противника, дайте серверу и клиенту ещё по ключу ML-KEM-768:

```bash
sudo alpha genpqkey --output /etc/alpha/server.pqkey  # закрытый ключ ML-KEM (зерно 64 байта), права 0600
sudo alpha pqpubkey < /etc/alpha/server.pqkey         # открытый ключ ML-KEM (1184 байта в base64), его отдают клиентам
```

Закрытый ключ указывается в `[interface]` как `pq_private_key_file`, открытый ключ собеседника в его `[[peer]]` как `pq_public_key`. Если у собеседника задан `pq_public_key`, рукопожатие с ним всегда идёт по версии 0.2: каждое сообщение уходит двумя UDP-пакетами, а старую версию 0.1 сервер от такого клиента не примет. Клиенты без ключей ML-KEM продолжают работать по версии 0.1, поэтому переходить можно по одному клиенту: сначала ключ серверу, затем ключ клиенту и его `pq_public_key` в конфиг сервера. Ключ ML-KEM, заданный только на одной стороне, означает, что рукопожатие не пройдёт; `alpha check-config` не пропустит `pq_public_key` без своего `pq_private_key_file`.

Без ключей ML-KEM от квантового противника аутентификацию защищает только PSK (SPEC.md, раздел 4.6).

## Конфигурация сервера

`/etc/alpha/server.toml`:

```toml
[interface]
private_key_file = "/etc/alpha/server.key"
listen_port = 51820
address = ["10.77.0.1/24"]
mtu = 1380
padding = "bucket"          # none | bucket | random

[[peer]]
public_key = "<открытый ключ клиента>"
psk_file = "/etc/alpha/client1.psk"
allowed_ips = ["10.77.0.2/32"]
```

С постквантовыми ключами добавьте в `[interface]` строку `pq_private_key_file = "/etc/alpha/server.pqkey"`, а в `[[peer]]` клиента его открытый ключ: `pq_public_key = "<открытый ключ ML-KEM клиента>"`.

Пересылка пакетов и NAT на сервере описаны в [docs/server-setup.md](docs/server-setup.md).

## Конфигурация клиента

`/etc/alpha/client.toml`:

```toml
[interface]
private_key_file = "/etc/alpha/client.key"
address = ["10.77.0.2/32"]
mtu = 1380
padding = "bucket"

[[peer]]
public_key = "<открытый ключ сервера>"
psk_file = "/etc/alpha/client1.psk"
allowed_ips = ["0.0.0.0/0", "::/0"]   # весь трафик через туннель
endpoint = "203.0.113.10:51820"
keepalive = 25
```

С постквантовыми ключами: `pq_private_key_file = "/etc/alpha/client.pqkey"` в `[interface]` и `pq_public_key = "<открытый ключ ML-KEM сервера>"` в `[[peer]]`.

`allowed_ips = ["0.0.0.0/0"]` заворачивает в туннель весь трафик, маршрут до самого сервера при этом идёт мимо туннеля. Чтобы пускать в туннель только сеть VPN, укажите `["10.77.0.0/24"]`.

### Запасной транспорт HTTPS

Если сервер настроен с секцией `[https]` (SPEC.md, раздел 12), клиент на Linux может ходить к нему через настоящий HTTPS (TLS 1.3, внутри HTTP/2 или WebSocket) там, где UDP режут. Секция `[https]` в конфиге сервера на Linux:

```toml
[https]
cert_file = "/etc/alpha/tls/fullchain.pem"
key_file = "/etc/alpha/tls/privkey.pem"
# listen = "0.0.0.0:443"                 # по умолчанию 0.0.0.0:443
# site_dir = "/var/www/site"             # свой сайт-заглушка вместо встроенной страницы
# path = "/my-secret-path"               # свой секретный путь вместо выведенного из ключа
# http2 = true                           # HTTP/2 вместе с HTTP/1.1 (по умолчанию включено)
```

С `http2 = true` сервер объявляет в ALPN `h2, http/1.1`, как обычный веб-сервер, и отдаёт по HTTP/2 и сайт-заглушку, и туннель. `http2 = false` оставляет только `http/1.1` и WebSocket.

В секцию `[[peer]]` клиента добавляются:

```toml
https_endpoint = "vpn.example.com:443"   # домен сервера с его сертификатом; порт по умолчанию 443
# https_path = "/my-secret-path"         # только если на сервере задан https.path
# transport = "auto"                     # udp | https | auto
# https_framing = "auto"                 # auto | h2 | websocket
# https_ca_file = "/etc/alpha/ca.pem"    # дополнительные корневые сертификаты (PEM)
```

`https_ca_file` нужен только для тестов и для сервера с сертификатом своего УЦ. Сертификаты из файла добавляются к обычным корням `webpki-roots`, проверка цепочки и имени остаётся прежней. Для сервера с сертификатом публичного УЦ (например Let's Encrypt) параметр не задаётся: клиент, который доверяет лишнему корню, отличается от обычного HTTPS-клиента при перехвате TLS.

- `transport = "auto"` (по умолчанию, когда заданы и `endpoint`, и `https_endpoint`): клиент начинает с UDP, после двух оставшихся без ответа Init переходит на HTTPS и раз в 5 минут пробует вернуться на UDP. Когда UDP снова работает, HTTPS-соединение закрывается.
- `transport = "https"` (по умолчанию, когда задан только `https_endpoint`): только HTTPS.
- `transport = "udp"`: только UDP, `https_endpoint` не используется.

Внутри TLS туннель идёт одним потоком HTTP/2 (`POST` на секретный путь) или через WebSocket. Выбор делает ALPN:

- `https_framing = "auto"` (по умолчанию): клиент, как браузер, предлагает `h2, http/1.1` и работает по HTTP/2, если сервер выбрал `h2`, иначе по WebSocket. Так клиент работает и с сервером без HTTP/2 (`http2 = false` или старая версия).
- `https_framing = "h2"`: только HTTP/2; к серверу без HTTP/2 клиент не подключится.
- `https_framing = "websocket"`: клиент предлагает только `http/1.1` и работает по WebSocket, как до появления HTTP/2. Запасной вариант для сетей, где HTTP/2 работает плохо.

Имя из `https_endpoint` разрешается один раз при запуске, и маршрут до полученных адресов идёт мимо туннеля, как и до `endpoint`; если IP сервера сменился, клиента нужно перезапустить. HTTPS обходит блокировку UDP, но не блокировку адреса сервера, и работает медленнее UDP. На Windows клиент поддерживает все три режима (`udp`, `https`, `auto`), сервер HTTPS работает только на Linux.

## Запуск

```bash
sudo alpha check-config /etc/alpha/client.toml
sudo alpha up /etc/alpha/client.toml            # интерфейс alpha0, Ctrl+C останавливает
sudo alpha up /etc/alpha/client.toml -i alpha1  # другое имя интерфейса
sudo alpha down                                  # остановить запущенный туннель
```

Журнал пишется в stderr, уровень задаётся `RUST_LOG` (по умолчанию `info`, подробнее `RUST_LOG=debug`). Ключи и содержимое пакетов в журнал не попадают.

Если туннель не поднимается, `alpha diagnose` подскажет, что именно блокируют: адрес сервера или протокол. Команде не нужны права root и TUN:

```bash
alpha diagnose /etc/alpha/client.toml --https vpn.example.com:443
```

Команда по очереди проверяет DNS, TCP-соединение, TLS-рукопожатие и загрузку сайта-заглушки по обычному HTTPS, затем рукопожатие протокола по UDP и по HTTPS, и печатает таблицу с временем каждого шага. На шаге TLS команда предлагает `h2, http/1.1` и показывает выбор сервера: `ALPN h2` значит, что на сервере включён HTTP/2. Рукопожатие по HTTPS идёт с `https_framing` из конфига, а строка таблицы называет, что его несло: `HTTP/2 stream` или `WebSocket`. `--https-framing auto|h2|websocket` заменяет значение из конфига, `--path` задаёт свой секретный путь, `--url` дополнительно загружает указанный адрес напрямую, `--timeout-secs` меняет лимит шага (по умолчанию 10 с). Итоговая строка: «UDP looks blocked» значит, что режут протокол, и поможет `transport = auto` или `https`; «address or route looks blocked» значит, что недоступен сам сервер, и смена транспорта не поможет; «tunnel handshake failed» значит, что сервер доступен, но не совпадают ключи (в том числе ключи ML-KEM), путь, `https_framing` или секция `[https]` сервера. Строка `Handshake:` и строки рукопожатий показывают, по какой версии шла проверка: v0.2 (постквантовая) или v0.1. Код выхода 0, если сработало хотя бы одно рукопожатие. Ключи, PSK и секретный путь команда не печатает.

## systemd

`/etc/systemd/system/alpha@.service`:

```ini
[Unit]
Description=Protocol Alpha tunnel %i
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/alpha up /etc/alpha/%i.toml --interface alpha-%i
Restart=on-failure
RestartSec=5
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/run
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now alpha@server   # читает /etc/alpha/server.toml
journalctl -u alpha@server -f
```

## Windows

Клиент для Windows и установка `wintun.dll`: [docs/windows.md](docs/windows.md).

## macOS

Клиент для macOS на `utun`, какие маршруты он ставит и его ограничения: [docs/macos.md](docs/macos.md).

## Производительность

Около 1.5 Гбит/с на одном TCP-потоке на 4-ядерной машине, это 35–50% от `wireguard-go` на том же стенде. Методика и цифры: [docs/benchmarks.md](docs/benchmarks.md).

## Разработка

Правила для людей и агентов: [CLAUDE.md](CLAUDE.md). Перед каждым push:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Сквозные тесты в сетевых пространствах имён (нужен root): `scripts/netns-test.sh`, `scripts/obfs-probe-test.sh`.

## Лицензия

MIT или Apache-2.0 на выбор (поле `license` в `Cargo.toml`).
