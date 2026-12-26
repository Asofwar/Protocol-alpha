# Диагностика и решение проблем

Что делать, когда туннель не поднимается, поднимается без интернета или работает медленно: подробный разбор `alpha diagnose`, список «симптом, причина, решение» и как собрать журналы для сообщения об ошибке, не раскрыв ключей. Страница для администраторов сервера и пользователей клиента.

## С чего начать

1. **Конфиг.** `sudo alpha check-config <файл>` на обеих сторонах. Ошибка конфига всегда видна сразу и точно ([Справочник по конфигурации](configuration.md)).
2. **Путь до сервера.** `alpha diagnose <конфиг клиента>` с клиента (если в конфиге нет `https_endpoint`, добавьте `--https <домен>`). Команда скажет, проходит ли рукопожатие по UDP и по HTTPS и что блокируют.
3. **Журнал.** `RUST_LOG=debug` для `alpha up` на той стороне, где проблема ([Команды alpha](cli.md)).
4. **Данные.** Если рукопожатие проходит: `ping 10.77.0.1` с клиента, затем адрес в интернете, затем имя.

## `alpha diagnose` подробно

`alpha diagnose` проверяет путь от клиента до сервера по шагам и делает вывод, что блокируют: адрес сервера или сам протокол ([SPEC.md](../SPEC.md), раздел 12.9). Туннель она не поднимает, поэтому ей не нужны TUN и root, но нужен доступ на чтение к закрытым ключам клиента (X25519 и ML-KEM, если он задан) и PSK. Версию рукопожатия она выбирает так же, как туннель: v0.2, если у сервера в конфиге клиента есть `pq_public_key`, иначе v0.1. Вместо загрузки данных через туннель команда выполняет настоящее рукопожатие протокола по каждому транспорту. Подтверждающий пакет она не отправляет, поэтому сеанс на сервере остаётся неподтверждённым и истекает сам, а уже работающий туннель с тем же ключом не страдает.

```bash
alpha diagnose /etc/alpha/client.toml
alpha diagnose /etc/alpha/client.toml --https alpha.example.com   # если в конфиге нет https_endpoint
```

Флаги описаны на странице [Команды alpha](cli.md). Сервер HTTPS, свой путь, кадрирование и сертификат своего УЦ команда берёт из конфига (`https_endpoint`, `https_path`, `https_framing`, `https_ca_file`), флаги `--https`, `--path` и `--https-framing` их заменяют. Если сервера HTTPS нет ни в конфиге, ни во флаге, шаги HTTPS пропускаются.

### Вывод

Сначала две строки о цели, затем таблица, затем итог. Пример, когда имя сервера не разрешается (снят с настоящего запуска, адреса заменены на примерные):

```text
UDP endpoint: 203.0.113.10:51820
Handshake: v0.1
HTTPS server: alpha.example.com:443 (path derived, framing auto)

STEP              RESULT      TIME  DETAILS
dns               FAIL        1 ms  cannot resolve: failed to lookup address information: Name or service not known
tcp connect       skip           -  needs dns
tls handshake     skip           -  needs tcp
decoy GET /       skip           -  needs tls
udp handshake     FAIL    10001 ms  no valid answer to 2 Init message(s)
https handshake   skip           -  needs tls

Verdict: The server name does not resolve: check the name and DNS (DNS may be filtered).
```

- `UDP endpoint:` адрес из `endpoint` или `none`, если его нет.
- `Handshake:` версия рукопожатия: `v0.1` или `v0.2 (post-quantum, SPEC.md §4.7)`, если у первого `[[peer]]` задан `pq_public_key`.
- `HTTPS server:` адрес из `--https` или `https_endpoint`, какой путь используется (`derived`, выведенный из ключа, или `custom` из `--path` или `https_path`) и кадрирование; если сервера HTTPS нет, строка `none (no https_endpoint in the config, no --https)`.
- `RESULT`: `ok`, `FAIL` или `skip` (шаг не запускался, причина в `DETAILS`). `TIME` это длительность шага.

Код выхода 0, если удалось хотя бы одно рукопожатие, иначе 1.

### Шаги

Каждый шаг ограничен `--timeout-secs` (по умолчанию 10 секунд). Шаги `dns`, `tcp connect`, `tls handshake`, `decoy GET /` и `https handshake` выполняются, только если есть сервер HTTPS (`https_endpoint` или `--https`); иначе они пропускаются с причиной `no https server`.

| Шаг | Что делает | Удачный `DETAILS` |
|---|---|---|
| `dns` | разрешает имя сервера HTTPS | до трёх адресов: `203.0.113.10` |
| `tcp connect` | TCP-соединение на порт HTTPS, адреса по очереди | `203.0.113.10:443` |
| `tls handshake` | TLS с ALPN `h2, http/1.1`, как браузер | `TLS 1.3, ALPN h2` |
| `decoy GET /` | обычный запрос `GET /` к сайту-заглушке по HTTP/1.1 | `HTTP 200, 371 bytes` |
| `udp handshake` | Init по UDP на `endpoint`, через 5 с повтор | `203.0.113.10:51820: session after 1 Init(s), v0.1, 35 ms` |
| `https handshake` | туннель на секретном пути, Init и Resp внутри | `HTTP/2 stream up in 66 ms, session after 1 Init(s), v0.1, 34 ms, framing auto, path (derived)` |
| `url download` | только с `--url`: прямая загрузка адреса | `HTTP 200, TTFB 80 ms, 1048576 bytes in 0.9 s (1.17 MB/s)` |

Неудачи и что они значат:

| Шаг и текст | Что значит | Что делать |
|---|---|---|
| `dns`: `cannot resolve: …`, `no addresses`, `timed out` | имя не разрешается | проверить запись A, опечатку в имени; если в другой сети имя разрешается, DNS фильтруют: сменить резолвер |
| `tcp connect`: `…: Connection refused (os error 111)` | на порту никто не слушает или экран отвечает отказом | запущен ли сервер, есть ли `[https]`, тот ли порт, открыт ли TCP 443 |
| `tcp connect`: `…: timed out` | пакеты теряются по пути | межсетевой экран сервера или блокировка адреса; сравнить из другой сети |
| `tls handshake`: `tls handshake failed: invalid peer certificate: …` | сертификат не прошёл проверку: истёк, выпущен на другое имя, нет промежуточного (`cert.pem` вместо `fullchain.pem`), выпущен своим УЦ, которого нет в `https_ca_file` | исправить сертификат; для своего УЦ указать его в `https_ca_file` |
| `tls handshake`: `tls handshake failed: …` с обрывом соединения, `tls handshake timed out` | соединение рвут посреди TLS | частый признак блокировки по SNI или адресу; сравнить из другой сети |
| `decoy GET /`: `request timed out`, `connection closed without a response`, `malformed HTTP response` | сайт-заглушка отвечает не так, как обычный сайт | на порту не `alpha` или его что-то подменяет; на итог не влияет, но заметно для цензора |
| `udp handshake`: `no valid answer to 2 Init message(s)` | на два Init не пришло ни одного корректного ответа | см. [Рукопожатие не проходит](#рукопожатие-не-проходит) |
| `udp handshake`: `port unreachable (ICMP)` | пришёл ответ ICMP «порт недоступен» (обычно видно на Windows) | на сервере никто не слушает этот UDP-порт: сервер не запущен или другой `listen_port` |
| `udp handshake`: `no valid answer to 1 Init message(s)` | лимит шага меньше 5 секунд, повтор не успел | увеличить `--timeout-secs` |
| `https handshake`: `WebSocket not connected (wrong path or no [https] on the server?)` или `HTTP/2 stream not connected …` | TLS проходит, но туннель на секретном пути не открылся | разные пути на сервере и клиенте (`path` сервера и `https_path` или `--path` клиента), на порту не `alpha`, ключ сервера в конфиге клиента не тот (путь выводится из него) |
| `https handshake`: `the server did not pick ALPN h2 (http2 off in its [https]?)` | задано `h2`, а сервер не предлагает HTTP/2 | `http2 = true` на сервере или `https_framing = "auto"` у клиента |
| `https handshake`: `no valid answer to 2 Init message(s), …` | туннель открыт, но сервер молчит на Init | ключи, PSK, часы: см. [Рукопожатие не проходит](#рукопожатие-не-проходит) |
| `url download`: статус не 2xx или 3xx, ошибки DNS, TCP, TLS | обычный HTTPS к этому адресу тоже не работает | для сравнения со скоростью и доступностью сервера; на итог не влияет |

Шаги `decoy GET /` и `url download` на итог не влияют: итог строится только из DNS, TCP, TLS и двух рукопожатий.

### Итоговая строка

| `Verdict:` | Значит | Что делать |
|---|---|---|
| `Both transports work.` | работают оба транспорта | если `alpha up` всё равно не работает, проблема дальше: маршруты, NAT, DNS (ниже) |
| `The UDP transport works (HTTPS was not tested: the peer has no https_endpoint; pass --https HOST:PORT).` | UDP работает, HTTPS не проверялся | ничего, или повторить с `--https` |
| `UDP works but the HTTPS transport does not; keep transport = udp or auto, and check https_framing, the server's [https] section and port.` | UDP работает, HTTPS нет | оставить `udp` или `auto`; разобраться с `[https]` по строке `https handshake` |
| `The HTTPS transport works (UDP was not tested: the peer has no endpoint).` | HTTPS работает, UDP не проверялся | ничего, или добавить `endpoint` |
| `UDP looks blocked; use transport = auto or https.` | HTTPS проходит, UDP нет: режут протокол, а не адрес | `transport = "auto"` или `"https"` ([Транспорт HTTPS](https-transport.md)) |
| `The server address or route looks blocked; changing the transport will not help.` | ни одно рукопожатие не прошло, и не прошло TCP или TLS | см. ниже: это может быть и блокировка, и просто выключенный сервер |
| `The server name does not resolve: check the name and DNS (DNS may be filtered).` | имя сервера HTTPS не разрешается | проверить имя и DNS |
| `Server reachable, but the tunnel handshake failed: check the keys, the path, https_framing and the server's [https] section.` | TLS проходит, но рукопожатия нет | ключи, PSK, путь, часы, `https_framing` |
| `The UDP handshake failed and HTTPS was not tested; set https_endpoint or run again with --https HOST:PORT to tell a blocked protocol from a blocked address.` | UDP не прошёл, а без HTTPS нельзя понять, режут протокол или адрес | повторить с `--https`; без настроенного `[https]` проверить сервер с другой сети |
| `Nothing was tested: the peer has neither endpoint nor https_endpoint, and --https was not given.` | проверять нечего | добавить `--https` |

Итог `The server address or route looks blocked` строится по факту «TCP или TLS не прошли». Отказ `Connection refused` в шаге `tcp connect` чаще значит, что на порту HTTPS ничего не слушает (сервер остановлен или без `[https]`), чем блокировку. Прежде чем делать вывод о блокировке, проверьте сервер из другой сети.

## Что пишут журналы и чего не пишут

Журнал `alpha up` идёт в stderr (под systemd в `journalctl -u <юнит>`), уровень задаёт `RUST_LOG` ([Команды alpha](cli.md)).

**Сервер** на уровне `info` пишет только запуск и остановку: UDP-сокет, буферы, листенер HTTPS, поднятый интерфейс. С `RUST_LOG=debug` добавляются события соединений HTTPS: `https tls handshake failed`, `https tunnel opened`, `websocket idle timeout, closing`, `https tunnel idle timeout, closing` и подобные. **Рукопожатия сервер не журналирует вовсе**: ни удачные, ни отклонённые. Нет записей «неверный ключ», «неверный PSK», «метка времени вне допуска». Это следствие правила «молчать на невалидный ввод» и того, что ядро `alpha-core` журнала не ведёт.

**Клиент на Linux** с одним UDP тоже не пишет об успешном рукопожатии. С транспортом HTTPS он пишет переключения (`enabling HTTPS transport`, `moving tunnel to HTTPS transport`, `tunnel transport addr=…`, `probing UDP transport`). **Клиенты на Windows и macOS** с `RUST_LOG=debug` пишут события `tunnel event`: `Connecting`, `Up { transport: Udp }`, `HandshakeRetry { attempt: 2 }`, `TransportChanged`.

На любой стороне при запуске видно, включено ли постквантовое рукопожатие: строка `post-quantum handshake v0.2 enabled peers=N` появляется, только если в конфиге есть собеседники с `pq_public_key`.

**Настольное приложение.** Служба `alpha service` ведёт отдельный журнал подключений: какие адреса пробовала, ответил ли сервер, чем закончилась попытка HTTPS, когда пропала сеть. Он не зависит от `RUST_LOG`, см. [Журнал подключений](desktop-service.md#журнал-подключений).

У `alpha up` «работает ли туннель» проверяют не по журналу, а так:

```bash
ping -c 3 10.77.0.1                # адрес сервера в туннеле
ip -s link show alpha0             # счётчики RX и TX интерфейса растут
```

## Симптомы и решения

### Ошибки конфига

Полный список сообщений с правилами: [Справочник по конфигурации](configuration.md). Самые частые:

| Сообщение | Причина | Решение |
|---|---|---|
| ``unknown field `private_key` `` или `` `psk` `` | ключ вписан прямо в конфиг | положить ключ в файл и указать `private_key_file` или `psk_file` |
| `invalid socket address syntax` в `endpoint` | в `endpoint` имя DNS вместо IP | указать IP; имя можно использовать только в `https_endpoint` |
| `peer[N].public_key: invalid public key: expected 32-byte base64` | ключ обрезан при копировании или это не ключ | заново скопировать вывод `alpha pubkey` (44 символа) |
| `key error: I/O error: Permission denied (os error 13)` | нет прав читать файл ключа `0600` | запускать с `sudo` |
| `key error: I/O error: No such file or directory (os error 2)` | неверный путь к ключу или PSK | исправить путь |
| `peer[N].https_endpoint, https_path, … are client settings; the server uses [https]` | клиентские настройки HTTPS в конфиге сервера | убрать их, на сервере настраивается `[https]` |
| `[https] is a server setting and needs interface.listen_port` | `[https]` в конфиге клиента | убрать секцию, у клиента `https_endpoint` |
| `peer[N].transport = "auto" needs both endpoint and https_endpoint` | для `auto` не хватает адреса | добавить адрес или выбрать `udp` или `https` |
| `I/O error: File exists (os error 17)` у `genkey` или `genpsk` | файл уже есть, команда его не перезаписывает | выбрать другое имя или удалить старый файл, если ключ действительно меняется |

### `alpha up` не запускается

| Сообщение | Причина | Решение |
|---|---|---|
| ``another `alpha up` with this --interface is running (pid N, …)`` | туннель с этим интерфейсом уже запущен процессом N | остановить его `sudo alpha down -i <интерфейс>` или запустить новый с другим `-i` |
| `File exists (os error 17)` | сборка до T-23.2: остался PID-файл `/run/alpha-alpha0.pid` от аварийно завершённого процесса | обновить `alpha`; или `pgrep -a alpha`, и если процесса нет, `sudo rm /run/alpha-alpha0.pid` |
| ``cannot bind UDP [::]:51820: Address already in use (os error 98) (is another server using this listen_port?)`` | порт `listen_port` уже занят: работает другой сервер `alpha` (например, служба) или другая программа | `sudo ss -ulpn 'sport = :51820'` покажет, кто держит порт; остановить его или выбрать другой `listen_port` |
| `` `ip route add …` exited with exit status: 2 `` и выше `RTNETLINK answers: File exists` | такой маршрут уже есть: сеть из `address` клиента совпадает с `allowed_ips`, или остался маршрут от прошлого запуска | у клиента `address` с `/32`; удалить лишний маршрут `ip route del …` |
| `cannot resolve outside route to <адрес>` | Linux: до сервера нет маршрута, чаще всего нет сети | проверить `ip route get <адрес сервера>` |
| `full tunnel 0.0.0.0/0 requested, but no IPv4 default gateway found` | Windows: нет активного маршрута по умолчанию с адресом шлюза | проверить `route PRINT 0.0.0.0`; маршрут `On-link` не подходит |
| `full tunnel ::/0 requested, but no IPv6 default gateway found` | Windows: `::/0` в `allowed_ips`, сервер указан IPv6-адресом, а шлюза IPv6 у машины нет; в сборках до T-24.1 и с IPv4-адресом сервера | указать сервер IPv4-адресом; или обновить `alpha`. Убирать `::/0` не стоит: в сети с IPv6 его трафик пойдёт мимо туннеля |
| ``error: `ip route add -6 ::/1 dev alpha0` exited with exit status: 1`` и выше `Error: any valid prefix is expected rather than "-6".` | ошибка старых сборок на Linux (до T-23.1): `alpha up` передавал `iproute2` аргументы IPv6-маршрута в неверном порядке, на любом префиксе IPv6 в `allowed_ips` клиента | обновить `alpha`. Уже проложенные маршруты `alpha up` при этой ошибке убирает сам |
| `Address already in use (os error 98)` | UDP-порт занят (другой `alpha`, WireGuard) или TCP 443 занят веб-сервером | `ss -ulpn`, `ss -tlpn`; см. [Транспорт HTTPS](https-transport.md) про порт 443. Учтите: второй сервер `alpha` на том же `listen_port` на многоядерной машине этой ошибки не даст, его сокеты войдут в ту же группу `SO_REUSEPORT`, и клиенты разделятся между процессами. Если клиенты то подключаются, то нет, проверьте `ss -ulpn` на лишний `alpha` |
| `Operation not permitted`, `Permission denied` | запуск не от root, или служба без нужных прав (`CAP_NET_BIND_SERVICE` для порта 443) | `sudo`; поправить юнит systemd |
| `No such file or directory (os error 2)` сразу после создания интерфейса | нет программы `ip` | установить `iproute2` |
| `cannot resolve https_endpoint host: …`, `https_endpoint host resolves to no address` | имя из `https_endpoint` не разрешилось при запуске с `transport = "https"` | проверить DNS и запустить снова. В режиме `auto` это не ошибка: туннель работает по UDP, а имя клиент ищет дальше сам |
| `invalid interface name` | имя интерфейса длиннее 15 символов или с недопустимыми символами | буквы, цифры, `-`, `_`, до 15 символов |
| `the HTTPS transport server ([https]) runs on Linux only` | конфиг сервера с `[https]` на Windows или macOS | сервер HTTPS только на Linux |
| `key error: invalid ML-KEM private key: expected 64-byte base64` | в `pq_private_key_file` указан не тот файл, например ключ X25519 | указать файл от `alpha genpqkey` |

На macOS сообщения о маршрутах и интерфейсе другие (команды `ifconfig` и `route`, PID-файл в `/var/run`), а после аварийного завершения может остаться маршрут к серверу через шлюз. Как это убрать: [Клиент на macOS](macos.md).

### Windows: нет `wintun.dll`

Если `alpha.exe up` сразу завершается ошибкой загрузки библиотеки (в тексте обычно упоминается `LoadLibraryExW` или `wintun.dll`), рядом с `alpha.exe` нет `wintun.dll` или она не той архитектуры. Скачайте официальный архив с [wintun.net](https://www.wintun.net/), положите `bin/amd64/wintun.dll` рядом с `alpha.exe` (или в `C:\Windows\System32`) и запускайте PowerShell от имени администратора. Подробно: [Клиент на Windows](windows.md).

### Рукопожатие не проходит

Признаки: `alpha diagnose` пишет `no valid answer to 2 Init message(s)`, `ping 10.77.0.1` не отвечает. Причины в порядке частоты:

1. **Сервер недоступен по UDP.** Сервер не запущен, другой порт, порт закрыт межсетевым экраном сервера или облачного провайдера. На сервере: `sudo ss -ulpn | grep 51820`.
2. **Перепутаны ключи.** У клиента в `public_key` должен быть открытый ключ **сервера**, у сервера в `[[peer]]` открытый ключ **клиента**. Сверьте: `sudo cat /etc/alpha/server.key | alpha pubkey` на сервере и `public_key` в конфиге клиента, и наоборот. Частая ошибка: вписан открытый ключ самого себя или закрытый ключ вместо открытого.
3. **PSK не совпадает.** PSK задан только на одной стороне или файлы разные. Содержимое файлов должно совпадать байт в байт: `sudo sha256sum /etc/alpha/client1.psk` на обеих сторонах.
4. **Часы.** Метка времени в Init должна отличаться от часов сервера не больше чем на 180 секунд (SPEC.md, раздел 4.4) и быть строго больше последней принятой от этого клиента. Проверьте синхронизацию на обеих сторонах: `timedatectl` (строка `System clock synchronized: yes`). Если часы клиента уходили вперёд и их вернули назад, сервер отклоняет Init этого клиента, пока реальное время не догонит последнюю принятую метку (до 3 минут), или до перезапуска сервера.
5. **Путь не пропускает большие UDP-пакеты.** Пакеты рукопожатия занимают до 1400 байт полезной нагрузки UDP (до 1428 байт по IPv4 или 1448 байт по IPv6 без дополнительных заголовков) независимо от `mtu`. В сетях с MTU меньше (мобильные сети, туннель в туннеле) рукопожатие то проходит, то нет. Помогает транспорт HTTPS, внутри TCP этой проблемы нет.
6. **Ключи ML-KEM не сходятся.** Если хотя бы у одной стороны задан `pq_public_key`, работают правила рукопожатия v0.2, и ошибки в них тоже молчаливые. Разбор: [Постквантовые ключи (v0.2)](#постквантовые-ключи-v02).
7. **Один ключ на двух устройствах.** Сервер переключает адрес клиента на того, кто прислал пакет последним, и устройства мешают друг другу. У каждого устройства свой ключ и своя секция `[[peer]]`.
8. **Много клиентов за одним адресом** после перезапуска сервера могут ненадолго упереться в лимит 5 рукопожатий в секунду с одного IP (SPEC.md, раздел 8). Клиенты повторяют Init через 5 секунд, проблема проходит сама.

### Сервер молчит: так задумано

Сервер **никогда** не отвечает на пакет, который не прошёл проверку (SPEC.md, раздел 6.6): ни ошибкой, ни отказом. Иначе сервер можно было бы найти сканированием. Обратная сторона: клиент не узнает, почему его не пустили, а сервер, как сказано выше, отклонённые рукопожатия не журналирует. `RUST_LOG=debug` на сервере помогает только с соединениями HTTPS (ошибки TLS, открытие и закрытие туннеля), но не с ключами.

Поэтому проблему ищут снаружи. Посмотрите, доходят ли пакеты клиента до сервера:

```bash
sudo tcpdump -ni eth0 udp port 51820
```

- **Пакетов от клиента нет.** Их режут по дороге или межсетевой экран сервера. Проверьте экран сервера и запустите `alpha diagnose` с клиента.
- **Пакеты приходят, ответов нет.** Init v0.1 это один пакет длиной 1339–1400 байт, Init v0.2 это два пакета подряд по 1239–1400 байт. Сервер отклоняет Init: ключи, PSK, часы или ключи ML-KEM, пункты 2–4 и 6 выше.
- **Ответы уходят, но клиент их не получает.** Режут обратное направление или NAT на стороне клиента. Есть и случай без всякой сети: у сервера записан неверный `pq_public_key` этого клиента. Сервер тогда отвечает на Init v0.2, но клиент не может открыть ответ и молча его отбрасывает (см. ниже).

### Постквантовые ключи (v0.2)

С собеседником, у которого в конфиге есть `pq_public_key`, рукопожатие идёт по версии v0.2 ([SPEC.md](../SPEC.md), раздел 4.7). Ошибки в ключах ML-KEM, как и любые другие ошибки рукопожатия, молчаливые: сервер, как правило, ничего не отвечает и ничего не пишет в журнал. Сначала убедитесь, что каждая сторона видит свои ключи:

- `sudo alpha check-config` печатает `config OK (… N post-quantum, …)`: у клиента должно быть `1 post-quantum`, у сервера столько, сколько клиентов уже перешли на v0.2;
- при запуске `alpha up` пишет в журнал `post-quantum handshake v0.2 enabled peers=N`; нет строки, значит нет и постквантовых собеседников;
- `alpha diagnose` в шапке пишет `Handshake: v0.2 (post-quantum, SPEC.md §4.7)` или `Handshake: v0.1`.

| Ситуация | Что видно | Решение |
|---|---|---|
| у собеседника задан `pq_public_key`, а своего `pq_private_key_file` нет | `check-config`: ``config validation error: peer[N].pq_public_key needs interface.pq_private_key_file (generate one with `alpha genpqkey`)`` | создать ключ `alpha genpqkey --output …` и указать его в `[interface]` |
| ключ ML-KEM только у клиента: в его конфиге есть `pq_public_key` сервера, а на сервере нет `pq_public_key` этого клиента (или у сервера нет своего `pq_private_key_file`) | у клиента `Handshake: v0.2` и `no valid answer to 2 Init message(s)`; на сервере `tcpdump` видит пары пакетов без ответа | вписать на сервере `pq_public_key` клиента в его `[[peer]]` (и `pq_private_key_file` серверу), перезапустить сервер |
| ключ ML-KEM только на сервере: в `[[peer]]` клиента на сервере записан `pq_public_key`, а клиент приходит без ключей ML-KEM (старый конфиг, версия `alpha` без поддержки ML-KEM, профиль Android без `pq_private_key` и `pq_public_key`) | у клиента `Handshake: v0.1` и `no valid answer to 2 Init message(s)`. Так работает защита от отката: v0.1 от такого клиента сервер молча отклоняет | добавить клиенту `pq_private_key_file` и `pq_public_key` сервера; или, если клиент пока не может перейти, убрать его `pq_public_key` на сервере |
| у клиента неверный `pq_public_key` сервера: ключ сервера пересоздан, скопирован чужой | `Handshake: v0.2`, ответа нет; сервер не может открыть Init и молчит | заново скопировать вывод `alpha pqpubkey` сервера, сверить отпечатки (ниже) |
| на сервере неверный `pq_public_key` клиента: перепутаны ключи двух клиентов | `Handshake: v0.2`, ответа нет, но `tcpdump` на сервере видит, что ответы (пары пакетов по 1163–1400 байт) уходят: клиент не может их открыть и отбрасывает | сверить отпечатки, исправить ключ в `[[peer]]` клиента на сервере |
| в `pq_public_key` вставлен закрытый ключ, ключ X25519 или обрезанная строка | `config validation error: peer[N].pq_public_key: invalid ML-KEM public key: expected 1184-byte base64 of a valid key` | скопировать вывод `alpha pqpubkey` целиком: одна строка из 1580 символов |

Сверить ключи удобнее всего по отпечаткам SHA-256: строки длинные, на глаз их не сравнить.

```bash
# на сервере: отпечаток своего открытого ключа ML-KEM
sudo cat /etc/alpha/server.pqkey | alpha pqpubkey | sha256sum
# на клиенте: отпечаток pq_public_key сервера из конфига, должен совпасть
sudo grep -o 'pq_public_key = "[^"]*"' /etc/alpha/client.toml | cut -d'"' -f2 | sha256sum

# в обратную сторону: на клиенте свой ключ
sudo cat /etc/alpha/client.pqkey | alpha pqpubkey | sha256sum
# на сервере: по отпечатку на каждый pq_public_key, в порядке секций [[peer]]
sudo grep -o 'pq_public_key = "[^"]*"' /etc/alpha/server.toml | cut -d'"' -f2 |
    while read -r k; do echo "$k" | sha256sum; done
```

Отпечатки открытых ключей можно пересылать по любому каналу, закрытые ключи никуда не пересылаются.

### Туннель поднят, но нет интернета

Сначала проверьте `ping 10.77.0.1` с клиента.

**Сервер в туннеле не отвечает**, хотя рукопожатие проходит (`diagnose` пишет `session after …`):

- на сервере в `allowed_ips` этого клиента нет его адреса из `address` клиента: пакеты с «чужим» адресом источника сервер молча отбрасывает;
- у клиента в `allowed_ips` нет адреса сервера в туннеле (для раздельного туннеля нужна хотя бы `10.77.0.0/24`).

**Сервер отвечает, интернет нет:** не настроены пересылка и NAT на сервере. `alpha` их не включает. Проверьте по странице [Настройка сервера](server-setup.md):

```bash
sysctl net.ipv4.ip_forward          # должно быть 1
sudo nft list ruleset | grep -A3 masquerade
```

Имя внешнего интерфейса в правилах (`eth0`) и сеть туннеля (`10.77.0.0/24`) должны совпадать с настоящими. Если сервер в облаке, разрешите исходящий трафик в группе безопасности провайдера.

**`ping 1.1.1.1` работает, имена не разрешаются:** `alpha` не настраивает DNS ни на Linux, ни на Windows. Если резолвер в локальной сети (например `192.168.1.1`), запросы к нему идут напрямую, минуя туннель. Если резолвер недоступен или вы хотите DNS через туннель, задайте его для интерфейса туннеля вручную:

```bash
# Linux с systemd-resolved
sudo resolvectl dns alpha0 1.1.1.1
sudo resolvectl domain alpha0 '~.'
```

Настройки живут, пока существует интерфейс, и после каждого `alpha up` их нужно повторить; другие способы описаны на странице [Клиент на Linux](linux-client.md). На Windows DNS для адаптера `alpha0` задаётся в его свойствах или через `netsh interface ipv4 set dnsservers`. На macOS DNS задают для сетевой службы (`networksetup -setdnsservers Wi-Fi 1.1.1.1`), см. [Клиент на macOS](macos.md).

**Сайты открываются с задержкой в несколько секунд, IPv4 работает:** у клиента в `allowed_ips` есть `::/0`, а на сервере не настроены IPv6 и NAT для него. Трафик IPv6 уходит в туннель и пропадает, браузер ждёт и переключается на IPv4. Уберите `::/0` или настройте IPv6 на сервере.

### Медленно или зависают большие передачи: MTU

Признаки: `ping` работает, SSH работает, мелкие страницы открываются, но большие страницы, загрузки и некоторые сайты с HTTPS зависают. Это значит, что большие пакеты туннеля не проходят по пути до сервера.

Для UDP важен адрес сервера снаружи туннеля. При `mtu = 1380` максимальный размер внешнего пакета составляет 1438 байт по IPv4 и 1458 байт по IPv6. Если путь между клиентом и сервером проходит через другие туннели, доступный MTU может быть меньше.

В Linux проверьте путь до своего сервера. Подставьте его внешний адрес и выберите соответствующую команду.

```bash
ping -4 -M do -s 1472 -c 3 203.0.113.10
ping -6 -M do -s 1452 -c 3 2001:db8::10
```

Уменьшайте `-s`, пока ответы не станут стабильными. К наибольшему прошедшему значению прибавьте 28 для IPv4 или 48 для IPv6. Это оценка MTU пути `M`, если нет дополнительных заголовков. Потеря всех ответов возможна и при блокировке ICMP.

| Адрес сервера | Верхняя граница `mtu` для данных | Минимум `M` для всех размеров рукопожатия |
|---|---|---|
| IPv4 | `M − 58` | 1428 байт |
| IPv6 | `M − 78` | 1448 байт |

Например, если по IPv6 проходит 1448 байт, задайте `mtu = 1370` или меньше. При передаче IPv6 внутри туннеля оставьте как минимум 1280 байт. Примените значение на обеих сторонах и перезапустите туннель.

Если через сеть не проходит рукопожатие UDP, уменьшение `mtu` не поможет. Попробуйте HTTPS. Там сообщения передаются через поток TCP, а `check-config` ограничивает MTU туннеля значением 2018.

### Транспорт HTTPS не включается

- **Режим не `auto`.** `auto` включается сам, только если есть и `endpoint`, и `https_endpoint`, а `transport` не задан или равен `"auto"`. `transport = "udp"` отключает HTTPS. Проверьте конфиг клиента.
- **UDP отвечает.** `auto` переходит на HTTPS, только когда два Init по UDP остались без ответа. Если рукопожатия по UDP проходят, а данные потом режут или душат, `auto` останется на UDP. Ставьте `transport = "https"`.
- **Нужно подождать.** При запуске переход занимает около 5–7 секунд, посреди сеанса с данными 20–25 секунд, в туннеле без данных около 2 минут ([Транспорт HTTPS](https-transport.md)).
- **HTTPS-соединение не устанавливается.** С `RUST_LOG=debug` в журнале клиента видно `https transport connect failed` с причиной. Проверьте сервер командой `alpha diagnose <конфиг клиента>`: строки `tls handshake` и `https handshake` покажут, что не так (сертификат, путь, `https_framing`).
- **Сменился IP сервера.** Адреса `https_endpoint`, найденные один раз, клиент не меняет. Перезапустите `alpha up`.

### `alpha down` ничего не находит

`alpha down` на Linux ищет PID-файл `/run/alpha-<интерфейс>.pid` и шлёт SIGTERM процессу, который держит этот файл ([Команды alpha](cli.md)).

| Сообщение | Причина | Решение |
|---|---|---|
| ``cannot read /run/alpha-alpha0.pid: No such file or directory (os error 2) (is `alpha up` with this --interface running?)`` | туннеля с этим интерфейсом нет, или он запущен с другим `-i`, или ещё не закончил запуск | `ls /run/alpha-*.pid` и `alpha down -i <имя>`; служба `alpha@.service` из [Настройки сервера](server-setup.md) называет интерфейс `alpha-<экземпляр>`, её останавливают `systemctl stop alpha@<экземпляр>` |
| ``… is left over from an `alpha up` that no longer runs, so nothing was stopped`` | процесс, записавший файл, завершился аварийно (`kill -9`, сбой); номер из файла мог достаться другой программе, поэтому сигнал не послан | ничего: следующий `alpha up` с этим интерфейсом перезапишет файл. Если `alpha up` запущен сборкой до T-23.2, остановите его `Ctrl+C` или `kill -TERM <pid>` |
| `invalid PID file contents in …` | файл держит работающий процесс, но содержимое испорчено | `pgrep -a alpha` и остановить процесс `kill -TERM <pid>` |

Номер процесса `alpha down` берёт только из файла, на котором работающий `alpha up` держит блокировку. Файл, оставшийся после сбоя, никто не держит, поэтому сигнал случайно не уйдёт другой программе, получившей тот же номер.

На macOS PID-файл лежит в `/var/run/alpha-<имя>.pid`, где `<имя>` это `--interface` у `alpha up` (по умолчанию `alpha0`), а не номер `utunN`. Если его нет, ошибка такая: ``cannot read /var/run/alpha-alpha0.pid: No such file or directory (os error 2) (is `alpha up` with this --interface running?)``. Что убрать вручную после аварийного завершения: [Клиент на macOS](macos.md).

На Windows `alpha down` не работает: остановите `alpha up` нажатием `Ctrl+C` в его окне.

## Как собрать журналы для сообщения об ошибке

Соберите:

1. `alpha --version`, ОС и её версию, как установлен `alpha` (релиз или сборка из исходников, коммит).
2. Вывод `alpha check-config` для конфигов обеих сторон.
3. Вывод `alpha diagnose <конфиг клиента>` (с `--https <домен>`, если в конфиге нет `https_endpoint`). В нём нет ключей, PSK и секретного пути.
4. Журнал `alpha up` с `RUST_LOG=debug` со стороны, где проблема, от запуска до сбоя. Ключей, PSK и содержимого пакетов в журнале нет по правилам проекта, но в нём есть IP-адреса.
5. Конфиги **с вычищенными** чувствительными полями.

Чего не прикладывать никогда:

- файлы `*.key`, `*.pqkey` (закрытые ключи ML-KEM), `*.psk`, `privkey.pem` и их содержимое;
- **открытый ключ сервера** в публичном сообщении. Он не даёт расшифровать трафик, но из него выводятся ключ обфускации и секретный путь HTTPS (SPEC.md, разделы 6.1 и 12.3). Зная его, цензор сможет опознать и зондировать сервер. Замените на `<скрыто>`;
- свой `path` или `https_path`;
- дампы трафика с интерфейса туннеля (`alpha0`): в них открытый текст ваших соединений. Дамп с внешнего интерфейса прикладывайте, только если об этом попросили, и не в публичное сообщение.

Быстро вычистить конфиг:

```bash
sed -E 's/^([[:space:]]*(public_key|pq_public_key|https_path|path)[[:space:]]*=).*/\1 "<скрыто>"/' \
    /etc/alpha/client.toml > client-redacted.toml
```

По желанию замените и адреса (`203.0.113.10`, домен). Если проблема похожа на уязвимость (сервер отвечает на неверный пакет, падает от чужих данных, ключ попал в журнал), не открывайте публичное сообщение, а следуйте [SECURITY.md](../SECURITY.md).

## См. также

- [Команды alpha](cli.md)
- [Справочник по конфигурации](configuration.md)
- [Транспорт HTTPS (скрытный режим)](https-transport.md)
- [Настройка сервера](server-setup.md)
- [Клиент на Linux](linux-client.md)
- [Клиент на Windows](windows.md)
- [Клиент на macOS](macos.md)
- [Частые вопросы](faq.md)
- [SPEC.md](../SPEC.md): разделы 4.4, 4.7, 6.6, 7, 12.8 и 12.9
