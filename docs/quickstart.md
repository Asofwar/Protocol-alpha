# Быстрый старт

Самый короткий путь от нуля до работающего туннеля: один сервер на Linux (обычно арендованный VPS) и один клиент на Linux, весь IPv4-трафик клиента идёт через сервер. Займёт около 10 минут. Подробности и варианты вынесены на отдельные страницы, ссылки на них есть в каждом шаге.

## Что понадобится

- Сервер на Linux x86_64 с публичным IPv4-адресом и доступом root. В примерах адрес сервера `203.0.113.10`.
- Клиент на Linux с доступом root. Клиент на Windows настраивается по странице [Windows](windows.md), на macOS по странице [macOS](macos.md); серверная часть та же.
- Открытый для входящих пакетов UDP-порт `51820` на сервере. Если у провайдера VPS есть свой межсетевой экран в панели управления, откройте порт и там.
- Верные часы на обеих машинах (расхождение не больше 3 минут, [SPEC.md](../SPEC.md), раздел 4.4). Обычно их держит NTP: команда `timedatectl` должна показать `System clock synchronized: yes`.
- Программа `alpha` на обеих машинах, см. следующий шаг.

## Шаг 1. Установите `alpha`

Готовый `alpha` для Linux x86_64 есть в архиве со страницы [Releases](https://github.com/Asofwar/Protocol-alpha/releases) ([Готовые сборки](install.md#готовые-сборки)). Ниже сборка из исходников (нужны `git`, компилятор C и [rustup](https://rustup.rs)). Это делается на обеих машинах, или один раз, после чего бинарник копируется на вторую машину той же архитектуры:

```bash
git clone https://github.com/Asofwar/Protocol-alpha.git
cd Protocol-alpha
cargo build --release --locked --bin alpha
sudo install -m 0755 target/release/alpha /usr/local/bin/alpha
alpha --version
```

Подробнее, в том числе про зависимости и обновление: [Установка](install.md).

## Шаг 2. Ключи сервера

На сервере:

```bash
sudo install -d -m 0700 /etc/alpha
sudo alpha genkey --output /etc/alpha/server.key
sudo cat /etc/alpha/server.key | alpha pubkey
```

Последняя команда печатает открытый ключ сервера. Он не секретный, сохраните его: он понадобится клиенту.

Там же создайте общий ключ (PSK, pre-shared key) для этого клиента:

```bash
sudo alpha genpsk --output /etc/alpha/client1.psk
```

PSK необязателен, но рекомендуется: без ключей ML-KEM туннель работает по рукопожатию v0.1, и тогда только PSK делает аутентификацию сторон стойкой к квантовому компьютеру ([SPEC.md](../SPEC.md), раздел 4.6). Постквантовые ключи ML-KEM можно добавить позже, см. раздел «Необязательно: постквантовые ключи» в конце страницы.

## Шаг 3. Ключи клиента

На клиенте:

```bash
sudo install -d -m 0700 /etc/alpha
sudo alpha genkey --output /etc/alpha/client.key
sudo cat /etc/alpha/client.key | alpha pubkey
```

Открытый ключ клиента нужен серверу. Закрытый ключ никуда не копируйте.

Теперь перенесите PSK с сервера на клиента. На сервере выведите его командой `sudo cat /etc/alpha/client1.psk`, на клиенте выполните команду ниже, вставьте строку, нажмите Enter и затем Ctrl+D:

```bash
sudo sh -c 'umask 077; cat > /etc/alpha/client.psk'
```

`umask 077` создаёт файл с правами `0600`, как у файлов от `alpha genkey`. PSK секретный: передавайте его только по защищённому каналу, например в сессии SSH.

## Шаг 4. Конфигурация сервера

Создайте на сервере `/etc/alpha/server.toml`:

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

Проверьте его:

```bash
sudo alpha check-config /etc/alpha/server.toml
```

Ответ `config OK (1 peer(s), 0 post-quantum, mtu=1380, padding=Bucket(128))` значит, что файл и ключи в порядке.

## Шаг 5. Пересылка пакетов и NAT на сервере

`alpha` сам не включает пересылку пакетов и NAT (трансляцию адресов, благодаря которой клиенты выходят в интернет с адресом сервера). Сначала узнайте имя внешнего интерфейса сервера:

```bash
ip -4 route show default
```

В ответе вида `default via 203.0.113.1 dev eth0` это слово после `dev`, в примерах `eth0`. Включите пересылку IPv4:

```bash
echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/99-alpha.conf
sudo sysctl --system
```

Создайте `/etc/alpha/alpha.nft`, заменив `eth0` на своё имя:

```nft
table inet alpha
delete table inet alpha

table inet alpha {
    chain forward {
        type filter hook forward priority 0; policy accept;
        iifname "alpha*" accept
        oifname "alpha*" ct state established,related accept
        oifname "alpha*" drop
    }

    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        oifname "eth0" ip saddr 10.77.0.0/24 masquerade
    }
}
```

и примените его:

```bash
sudo nft -f /etc/alpha/alpha.nft
```

Правила разрешают пересылку из туннеля и ответы в него (`alpha*` подходит к любому интерфейсу, имя которого начинается с `alpha`), а `masquerade` подменяет адрес клиентов `10.77.0.0/24` на адрес сервера. Если на сервере включён `ufw`, разрешите в нём порт и пересылку: `sudo ufw allow 51820/udp` и `sudo ufw route allow in on alpha0 out on eth0`. Как сохранить правила после перезагрузки и что делать с другими межсетевыми экранами, написано в [Настройке сервера](server-setup.md).

## Шаг 6. Запуск сервера

```bash
sudo alpha up /etc/alpha/server.toml
```

Программа работает на переднем плане и пишет журнал в терминал. Оставьте её запущенной. Как сделать из неё службу systemd, описано в [Настройке сервера](server-setup.md).

## Шаг 7. Конфигурация клиента

Создайте на клиенте `/etc/alpha/client.toml`:

```toml
[interface]
private_key_file = "/etc/alpha/client.key"
address = ["10.77.0.2/32"]

[[peer]]
public_key = "<открытый ключ сервера>"
psk_file = "/etc/alpha/client.psk"
allowed_ips = ["0.0.0.0/0"]
endpoint = "203.0.113.10:51820"
keepalive = 25
```

`allowed_ips = ["0.0.0.0/0"]` отправляет в туннель весь IPv4-трафик (полный туннель). IPv6 через туннель настраивается отдельно, на сервере ([Настройка сервера](server-setup.md), раздел «IPv6 внутри туннеля»). В `endpoint` нужен IP-адрес сервера с портом (адрес IPv6 пишется в квадратных скобках, `[2001:db8::10]:51820`): доменное имя здесь не принимается. Проверьте файл:

```bash
sudo alpha check-config /etc/alpha/client.toml
```

## Шаг 8. Запуск клиента

```bash
sudo alpha up /etc/alpha/client.toml
```

Программа создаёт интерфейс `alpha0`, добавляет маршруты и работает, пока её не остановят.

## Шаг 9. Проверка

Во втором терминале на клиенте:

```bash
ping -c 3 10.77.0.1
curl -4 https://ifconfig.me
```

`ping` до адреса сервера внутри туннеля должен проходить, а сервис, который показывает ваш внешний адрес (`ifconfig.me` или любой похожий), должен показать адрес сервера `203.0.113.10`.

Если `ping` не проходит, сначала запустите на клиенте `sudo alpha diagnose /etc/alpha/client.toml`: команда не поднимает туннель, а только проверяет, отвечает ли сервер на рукопожатие (`sudo` здесь нужен лишь для чтения файлов ключей). Дальше смотрите [Решение проблем](troubleshooting.md). Журнал `alpha up` не сообщает об удачном рукопожатии, поэтому проверяйте работу именно `ping`.

## Шаг 10. Остановка

Нажмите Ctrl+C в терминале с `alpha up` или выполните в другом терминале:

```bash
sudo alpha down
```

При остановке программа удаляет свои маршруты и интерфейс `alpha0`.

## Необязательно: постквантовые ключи

Чтобы аутентификация сторон выдерживала квантового противника и без PSK, дайте серверу и клиенту ещё по ключу ML-KEM-768. Тогда рукопожатие идёт по версии v0.2 ([SPEC.md](../SPEC.md), раздел 4.7). PSK при этом можно оставить как дополнительный слой.

На сервере создайте ключ и выведите его открытую часть, на клиенте сделайте то же самое с файлом `/etc/alpha/client.pqkey`:

```bash
sudo alpha genpqkey --output /etc/alpha/server.pqkey
sudo cat /etc/alpha/server.pqkey | alpha pqpubkey
```

Открытый ключ ML-KEM это длинная строка base64 (около 1580 символов). Он не секретный: обменяйтесь открытыми ключами так же, как ключами из шагов 2 и 3. Затем допишите в конфиги по две строки:

- на сервере: `pq_private_key_file = "/etc/alpha/server.pqkey"` в `[interface]` и `pq_public_key = "<открытый ключ ML-KEM клиента>"` в `[[peer]]` клиента;
- на клиенте: `pq_private_key_file = "/etc/alpha/client.pqkey"` в `[interface]` и `pq_public_key = "<открытый ключ ML-KEM сервера>"` в `[[peer]]`.

`check-config` сервера теперь ответит `config OK (1 peer(s), 1 post-quantum, …)`. Перезапустите сервер и клиента. Команда `sudo alpha diagnose /etc/alpha/client.toml` напечатает строку `Handshake: v0.2 (post-quantum, SPEC.md §4.7)` и проверит рукопожатие именно этой версии.

Ключи нужны с обеих сторон сразу: если `pq_public_key` есть только у одной стороны, рукопожатие молча не проходит. Как переводить на v0.2 клиентов по одному, написано в [Настройке сервера](server-setup.md), раздел «Постквантовые ключи (v0.2)».

## Что дальше

- DNS: `alpha` не меняет настройки DNS, и запросы могут идти мимо туннеля. Как это исправить: [Клиент на Linux](linux-client.md), раздел «DNS».
- Автозапуск через systemd, новые клиенты, постквантовые ключи, IPv6, резервные копии: [Настройка сервера](server-setup.md).
- Раздельный туннель, маршруты, служба на клиенте: [Клиент на Linux](linux-client.md).
- Клиент на Windows: [Windows](windows.md). Клиент на macOS: [macOS](macos.md).
- Сети, где режут UDP: [Транспорт HTTPS](https-transport.md).

## См. также

- [Установка](install.md)
- [Настройка сервера](server-setup.md)
- [Клиент на Linux](linux-client.md)
- [Справочник по конфигурации](configuration.md)
- [Команды `alpha`](cli.md)
- [Решение проблем](troubleshooting.md)
