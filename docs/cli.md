# Команды alpha

Справочник по программе `alpha`: все подкоманды и флаги, что они печатают, коды выхода, какие права нужны на каждой ОС и где `alpha down` ищет запущенный туннель. Страница для тех, кто ставит и обслуживает сервер или клиент. Формат конфига описан отдельно: [Справочник по конфигурации](configuration.md).

## Обзор

```text
$ alpha --help
Protocol Alpha CLI

Usage: alpha <COMMAND>

Commands:
  genkey        Generate a new X25519 private key in base64
  pubkey        Derive the public key from a base64 private key read from stdin
  genpsk        Generate a new 32-byte preshared key (PSK) in base64
  genpqkey      Generate a new ML-KEM-768 private key (its 64-byte seed) in base64, for the post-quantum handshake (SPEC.md §4.7)
  pqpubkey      Derive the ML-KEM-768 public key from a base64 ML-KEM private key read from stdin
  check-config  Parse and validate a TOML configuration file and its referenced key files
  up            Bring up a TUN interface and run the Protocol Alpha tunnel
  down          Stop a running `alpha up` tunnel instance
  diagnose      Check the way to the server: tell a blocked address or route from a blocked protocol (SPEC.md §12.9). Needs no root and no TUN
  service       The background service of the desktop app: keeps the profiles and runs the tunnel the app asks for (docs/desktop-service.md)
  update        Look for a new version, or check a signed update file (docs/updates.md)
  help          Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
```

Справка по одной команде: `alpha <команда> --help` или `alpha help <команда>`. Версия: `alpha --version` (например `alpha 0.1.3`).

В пакете [для OpenWrt](openwrt.md) доступна дополнительная команда `alpha openwrt check alpha0`. Она проверяет настройки UCI и файлы ключей без запуска туннеля. Подкоманды `openwrt run` и `openwrt rpc` вызывают netifd и rpcd. Для запуска и остановки интерфейса используйте `ifup alpha0` и `ifdown alpha0`.

| Команда | Что делает | Linux и macOS | Windows |
|---|---|---|---|
| `genkey` | новый закрытый ключ X25519 | без прав (права на запись в каталог для `--output`) | обычный пользователь |
| `pubkey` | открытый ключ из закрытого | без прав | обычный пользователь |
| `genpsk` | новый общий ключ PSK | без прав (права на запись для `--output`) | обычный пользователь |
| `genpqkey` | новый закрытый ключ ML-KEM-768 | без прав (права на запись для `--output`) | обычный пользователь |
| `pqpubkey` | открытый ключ ML-KEM из закрытого | без прав | обычный пользователь |
| `check-config` | проверка конфига и файлов ключей | права на чтение ключей, обычно `sudo` | обычный пользователь с доступом к ключам |
| `up` | поднять туннель (интерфейс TUN, виртуальную сетевую карту) | root (`sudo`) | администратор и `wintun.dll` |
| `down` | остановить туннель | root (`sudo`) | не поддерживается, `Ctrl+C` |
| `diagnose` | проверка пути до сервера | без root, но с правом читать ключи клиента | обычный пользователь |
| `update` | есть ли новая версия, проверка файла обновления | без прав | обычный пользователь |

`alpha up` и `alpha down` работают на Linux (клиент и сервер), Windows (клиент) и macOS (клиент на интерфейсе `utun`, см. [Клиент на macOS](macos.md)). На других ОС они отвечают ошибкой `` `alpha up` is currently supported on Linux, Windows and macOS only `` (для `down` такой же текст со словом `down`). Остальные команды работают везде, где собирается `alpha`.

### Вывод и коды выхода

- Результат команды (ключ, `config OK`, таблица `diagnose`) печатается в стандартный вывод (stdout).
- Ошибки печатаются в стандартный поток ошибок (stderr) одной строкой `error: <текст>`. В тексте ошибок никогда нет ключей и PSK.
- Журнал `alpha up` тоже идёт в stderr (см. [Журнал и RUST_LOG](#журнал-и-rust_log)).

| Код | Когда |
|---|---|
| `0` | команда выполнена; для `up` это штатная остановка по `Ctrl+C`, сигналу завершения SIGTERM или `alpha down`; для `diagnose` хотя бы одно рукопожатие удалось |
| `1` | ошибка выполнения (`error: …`): конфиг, ключ, сеть, права; для `diagnose` ни одно рукопожатие не удалось |
| `2` | ошибка в аргументах командной строки: неизвестная команда или флаг, значение вне диапазона |
| `141` | читатель вывода ушёл раньше, чем команда допечатала (`alpha diagnose … \| head`): команда молча заканчивает работу, как программа, остановленная сигналом SIGPIPE. Сборки до T-23.6 в этом случае падали с `failed printing to stdout: Broken pipe` и кодом 101 |

## `alpha genkey`

```text
Usage: alpha genkey [OPTIONS]

Options:
  -o, --output <OUTPUT>  Write the key to a file (mode 0600 on Unix) instead of stdout
```

Создаёт новый закрытый ключ X25519 из системного генератора случайных чисел и печатает его в base64 (44 символа). С `--output` ключ записывается в файл, а не на экран.

```bash
sudo alpha genkey --output /etc/alpha/server.key
```

- На Linux файл создаётся с правами `0600`. На Windows таких прав нет, доступ ограничивают через `icacls` ([Клиент на Windows](windows.md)).
- Существующий файл не перезаписывается: `error: I/O error: File exists (os error 17)`. Это защита от случайной потери ключа; старый файл удаляют вручную, если ключ действительно нужно сменить.
- Без `--output` ключ окажется на экране и, возможно, в истории терминала. Предпочитайте `--output`.

## `alpha pubkey`

```text
Usage: alpha pubkey
```

Читает закрытый ключ X25519 в base64 из стандартного ввода до конца ввода и печатает соответствующий открытый ключ. Пробелы и перевод строки по краям не мешают.

```bash
sudo cat /etc/alpha/server.key | alpha pubkey
```

```powershell
Get-Content C:\alpha\client.key | .\alpha.exe pubkey
```

Файл ключа, созданный через `sudo`, принадлежит root и имеет права `0600`, поэтому его читают через `sudo cat`. Вариант `sudo alpha pubkey < файл` от обычного пользователя не сработает: перенаправление `<` выполняет ещё ваша оболочка, без прав root. Открытый ключ вписывают в `public_key` у другой стороны; расшифровать трафик он не позволяет, но открытый ключ сервера всё же не публикуйте ([Справочник по конфигурации](configuration.md)). Если на входе не 32 байта в base64: `error: invalid private key: expected 32-byte base64`. Без перенаправления команда ждёт ввода с клавиатуры (закончить ввод: `Ctrl+D` на Linux).

## `alpha genpsk`

```text
Usage: alpha genpsk [OPTIONS]

Options:
  -o, --output <OUTPUT>  Write the PSK to a file (mode 0600 on Unix) instead of stdout
```

Создаёт общий ключ PSK: 32 случайных байта в base64. Правила те же, что у `genkey`: права `0600`, отказ перезаписывать файл. Один и тот же файл PSK нужен обеим сторонам пары: на сервере он указывается в `[[peer]]` клиента, на клиенте в `[[peer]]` сервера. Передавайте его по защищённому каналу.

```bash
sudo alpha genpsk --output /etc/alpha/client1.psk
```

## `alpha genpqkey`

```text
Usage: alpha genpqkey [OPTIONS]

Options:
  -o, --output <OUTPUT>  Write the key to a file (mode 0600 on Unix) instead of stdout
  -h, --help             Print help
```

Создаёт закрытый ключ ML-KEM-768 для постквантового рукопожатия v0.2 ([SPEC.md](../SPEC.md), раздел 4.7). В файл пишется 64-байтное зерно, из которого выводится пара ключей, в base64: 88 символов и перевод строки. Правила те же, что у `genkey`: права `0600` на Unix, отказ перезаписывать существующий файл (`error: I/O error: File exists (os error 17)`), без `--output` ключ печатается на экран.

```bash
sudo alpha genpqkey --output /etc/alpha/server.pqkey
```

Путь к файлу указывают в `[interface]` как `pq_private_key_file`. Ключ ML-KEM дополняет ключ X25519, а не заменяет его: `genkey` нужен всё равно. Когда и как переходить на v0.2: [Справочник по конфигурации](configuration.md).

## `alpha pqpubkey`

```text
Usage: alpha pqpubkey

Options:
  -h, --help  Print help
```

Читает закрытый ключ ML-KEM в base64 из стандартного ввода и печатает открытый ключ ML-KEM-768: 1184 байта в base64, одна строка из 1580 символов. Её вписывают другой стороне в `[[peer]]` как `pq_public_key`.

```bash
sudo cat /etc/alpha/server.pqkey | alpha pqpubkey
```

Как и у `pubkey`, вариант `sudo alpha pqpubkey < файл` из обычной оболочки не сработает: перенаправление выполняет оболочка без прав root. Если на входе не 64 байта в base64 (например, ключ X25519 вместо ключа ML-KEM): `error: invalid ML-KEM private key: expected 64-byte base64`.

## `alpha check-config`

```text
Usage: alpha check-config [OPTIONS] <FILE>
```

Проверяет конфиг без запуска туннеля: синтаксис TOML, неизвестные ключи, все правила из [справочника по конфигурации](configuration.md), а также читает файлы ключей (X25519 и ML-KEM), PSK, `https_ca_file` и сертификат с ключом из `[https]`. При успехе печатает одну строку:

```text
$ sudo alpha check-config /etc/alpha/server.toml
config OK (2 peer(s), 1 post-quantum, mtu=1380, padding=Bucket(128))
```

`peer(s)` это число секций `[[peer]]`, `post-quantum` это сколько из них имеют `pq_public_key`, то есть работают по рукопожатию v0.2. `padding` печатается так, как его понимает ядро: `Bucket(128)`, `Random(128)` или `None`. При ошибке печатается первая найденная проблема и код выхода 1; список сообщений есть в [справочнике по конфигурации](configuration.md).

`check-config` не проверяет того, что зависит от сети и системы: разрешается ли имя из `https_endpoint`, свободен ли порт, можно ли создать интерфейс. Это выяснится при `alpha up`.

В Linux можно проверить сразу несколько профилей для одного участка HTTP/2.

```bash
sudo alpha check-config server.toml --channels balanced
sudo alpha check-config client1.toml --channels balanced --channel client2.toml
```

По умолчанию действует `--channels standard`. Для `balanced` нужны два канала, для `performance` и `adaptive` нужны четыре. На сервере укажите в одном файле ровно столько секций `[[peer]]` и включите HTTP/2. На клиенте укажите первый профиль и повторите `--channel ФАЙЛ` для каждого дополнительного. В каждом профиле должен быть один и тот же сервер, транспорт `https` и `https_framing = "h2"`.

Все каналы одного участка должны вести в одни и те же подсети. Для каждого нужны собственные ключи клиента. Проверка отклонит повторный ключ, даже если его скопировали в другой файл. Настройки ML-KEM и наличие PSK должны совпадать на всех каналах. Файлы сервера и клиента проверяйте по отдельности. При успехе команда покажет число каналов HTTP/2, MTU и режим дополнения пакетов. Соответствие ключей на разных машинах проверяется при подключении.

## `alpha up`

```text
Usage: alpha up [OPTIONS] <FILE>

Arguments:
  <FILE>  Path to the TOML configuration file

Options:
  -i, --interface <INTERFACE>  TUN interface name (defaults to `alpha0`) [default: alpha0]
      --channels <CHANNELS>    Parallel HTTP/2 link (experimental): one, two, four or adaptive lanes [default: standard] [possible values: standard, balanced, performance, adaptive]
      --channel <FILE>         Additional client profile on this link. Repeat once per extra lane
```

Поднимает туннель по конфигу и работает на переднем плане, пока его не остановят. Роль (сервер или клиент) берётся из конфига: есть `listen_port`, значит сервер.

```bash
sudo alpha up /etc/alpha/client.toml              # интерфейс alpha0
sudo alpha up /etc/alpha/client.toml -i alpha1    # второй туннель на той же машине
```

Группу каналов нужно явно включить на обоих узлах Linux. Она работает только по HTTP/2. Сначала проверьте каждый конец участка командой `check-config`, затем запустите `up` с теми же файлами и параметрами. Для двух соединений HTTP/2 команды выглядят так.

```bash
sudo alpha up server.toml --channels balanced                         # на сервере
sudo alpha up client1.toml --channels balanced --channel client2.toml   # на клиенте
```

По умолчанию действует `standard`. В режимах `balanced`, `performance` и `adaptive` все каналы используют один интерфейс TUN и один набор маршрутов. Клиент не переключается на UDP. Сервер резервирует один UDP-порт из `listen_port`, но не принимает через него пакеты. В режиме `adaptive` клиент поддерживает четыре соединения и распределяет данные между ними по мере появления новых потоков.

Имя интерфейса: от 1 до 15 символов, только латинские буквы, цифры, `-` и `_`, иначе `error: invalid interface name`.

Чтобы распределять потоки между несколькими TCP-соединениями, [настройте каналы HTTP/2](channels.md) на обоих узлах Linux.

### Что происходит на Linux

1. Конфиг проверяется так же, как в `check-config`, читаются ключи, в том числе ключ ML-KEM. Если есть постквантовые собеседники, в журнале появляется `post-quantum handshake v0.2 enabled peers=N`.
2. Если у клиента есть `https_endpoint` (и транспорт `https` или `auto`), имя сервера разрешается один раз.
3. Открываются UDP-сокеты. Клиент открывает один сокет на случайном порту, в семействе адреса сервера из `endpoint` (`0.0.0.0` или `[::]`). Сервер открывает сокеты на `[::]`, которые принимают клиентов и по IPv4, и по IPv6 (в системе без IPv6 на `0.0.0.0`, с предупреждением `no IPv6 on this host, listening on IPv4 only`), по сокету на каждый конвейер обработки пакетов: конвейеров столько, сколько ядер процессора, но не больше 8, и все сокеты слушают один `listen_port` (группа `SO_REUSEPORT`, ядро само раскладывает клиентов по сокетам). Если ядро не даёт открыть столько сокетов, сервер работает с меньшим числом. `alpha` пытается увеличить буферы каждого сокета до 4 МиБ. Число конвейеров настройкой не задаётся.
4. Сервер с `[https]` открывает TLS-листенер; клиент с HTTPS готовит клиента транспорта (пока выключенного, если режим `auto`).
5. Создаётся интерфейс TUN с указанным MTU (у сервера с несколькими очередями, по одной на конвейер), ему назначаются адреса из `address` (`ip addr add`), интерфейс включается.
6. Создаётся PID-файл `/run/alpha-<интерфейс>.pid`, и процесс держит на нём блокировку (`flock`), пока работает. Если файл остался от процесса, убитого принудительно, `alpha up` его перезаписывает. Если файл держит работающий `alpha up` с тем же интерфейсом, запуск останавливается с ошибкой ``another `alpha up` with this --interface is running (pid N, /run/alpha-alpha0.pid)``.
7. **Только клиент**: прокладываются маршруты из `allowed_ips` (`ip route add`). Для `0.0.0.0/0` добавляются половины `/1` и маршрут до сервера мимо туннеля через прежний шлюз. Маршрут по умолчанию системы не трогается. Для `::/0` так же: половины `::/1` и `8000::/1` (`ip -6 route add`) и маршрут до сервера через прежний шлюз IPv6.
8. Запускаются потоки обработки пакетов.

При остановке (`Ctrl+C`, SIGTERM, `alpha down`) маршруты удаляются в обратном порядке, PID-файл стирается, интерфейс исчезает. Если поток обработки пакетов упал, `alpha up` тоже завершается с ошибкой `packet thread <имя> stopped, shutting the tunnel down` и прибирает маршруты, чтобы машина с полным туннелем не осталась с маршрутами в мёртвый интерфейс.

`alpha up` не включает пересылку пакетов и NAT на сервере и не настраивает DNS на клиенте. Это делает администратор: [Настройка сервера](server-setup.md), [Диагностика и решение проблем](troubleshooting.md).

### Что происходит на Windows

Порядок тот же, но через Wintun и системные команды: адреса назначаются через `netsh interface ipv4|ipv6 add address`, маршруты через `netsh … add route` и `route ADD`. Нужны:

- права администратора (PowerShell «Запуск от имени администратора»);
- `wintun.dll` рядом с `alpha.exe` или в `C:\Windows\System32` ([Клиент на Windows](windows.md)).

На Windows поддерживается клиент с транспортами `udp`, `https` и `auto` и с ключами ML-KEM (рукопожатие v0.2). Конфиг с `[https]` отклоняется: `the HTTPS transport server ([https]) runs on Linux only`. Работа сервера по UDP на Windows не документирована и не проверялась.

### Что происходит на macOS

Клиент на macOS работает на интерфейсе `utun` и использует переносимый цикл обработки пакетов `alpha_cli::client` (пока его вариант на `tokio`, Windows уже перешёл на вариант с потоками ОС): транспорты `udp`, `https`, `auto` и ключи ML-KEM поддерживаются. Адреса назначаются командой `ifconfig`, маршруты прокладываются командой `route` (для полного туннеля так же, как на Linux: половины `/1` и маршрут до сервера через прежний шлюз). Конфиг с `[https]` отклоняется так же, как на Windows.

- Нужны права root: `sudo alpha up /etc/alpha/client.toml`.
- Имя интерфейса на macOS всегда `utunN`. Если `--interface` имеет вид `utunN`, `alpha` просит именно этот номер; иначе (в том числе по умолчанию, `alpha0`) номер выбирает ядро, а `--interface` служит только меткой экземпляра для PID-файла `/var/run/alpha-<имя>.pid`. Выбранный `utunN` печатается в журнале строкой `macOS utun interface is up`.
- Туннель останавливается по `Ctrl+C`, SIGTERM (`alpha down`) и SIGHUP (закрытый терминал) и убирает свои маршруты.

DNS, маршруты, что остаётся после `kill -9` и другие подробности: [Клиент на macOS](macos.md).

### Права на Linux

`alpha up` запускают от root (`sudo` или служба systemd от root): создание TUN и вызовы `ip` требуют `CAP_NET_ADMIN`, PID-файл пишется в `/run`, а сервер с `[https]` на порту 443 ещё и `CAP_NET_BIND_SERVICE`. Запуск от обычного пользователя с правами на файле (`setcap`) не поддерживается: дочерний процесс `ip` их не унаследует, а `/run` закрыт на запись. Юнит systemd описан в [Настройке сервера](server-setup.md): он запускает `alpha` от root с ограниченным `CapabilityBoundingSet`, и для `[https]` на порту ниже 1024 туда нужно добавить `CAP_NET_BIND_SERVICE`.

### Журнал и `RUST_LOG`

`alpha up` пишет журнал в stderr через `tracing`. Уровень задаёт переменная окружения `RUST_LOG`, по умолчанию `info`:

```bash
sudo RUST_LOG=debug alpha up /etc/alpha/server.toml
# только свои модули подробно, библиотеки (hyper, rustls) на info:
sudo RUST_LOG=info,alpha=debug,alpha_cli=debug alpha up /etc/alpha/server.toml
```

Модули программы называются `alpha` (запуск, данные на Linux, запуск на Windows и macOS) и `alpha_cli` (транспорт HTTPS, выбор транспорта, переносимый клиент Windows и macOS). Под systemd журнал читают через `journalctl -u <юнит>`.

На уровне `info` видно: открытые UDP-сокеты (`UDP socket bound`, на Linux с полем `sockets=N`: у клиента всегда 1, у сервера по числу конвейеров) и размер их буферов, включено ли рукопожатие v0.2 (`post-quantum handshake v0.2 enabled peers=N`, только если есть постквантовые собеседники), запуск листенера HTTPS (`HTTPS transport listening`) или клиента HTTPS, поднятый интерфейс (`tunnel interface is up` на Linux, с числом конвейеров `pipelines=N`), переключения транспорта у клиента (`enabling HTTPS transport`, `moving tunnel to HTTPS transport`, `probing UDP transport`, `tunnel works over UDP again, closing HTTPS transport`) и остановку. На `debug` добавляются события соединений HTTPS: ошибки TLS, открытие и закрытие туннеля, таймауты. Чего в журнале **нет**: ключей, PSK, содержимого пакетов, а также сообщений о каждом рукопожатии и о каждом отброшенном пакете. Почему и как с этим жить: [Диагностика и решение проблем](troubleshooting.md).

`RUST_LOG` влияет только на `alpha up`. Остальные команды журнал не ведут.

## `alpha down`

```text
Usage: alpha down [OPTIONS]

Options:
  -i, --interface <INTERFACE>  TUN interface name (defaults to `alpha0`) [default: alpha0]
```

Останавливает туннель, запущенный командой `alpha up` на этой машине.

На **Linux** команда открывает PID-файл `/run/alpha-<интерфейс>.pid` (для интерфейса по умолчанию `/run/alpha-alpha0.pid`), проверяет, что его держит работающий `alpha up` (блокировка `flock`), читает номер процесса и отправляет ему сигнал SIGTERM (`kill -TERM`). Номер из файла, который никто не держит, она не трогает: процесс, записавший его, уже завершился, и номер мог достаться другой программе. Завершения она не ждёт: запущенный `alpha up` сам удалит маршруты, PID-файл и интерфейс за доли секунды. Поэтому:

- для туннеля с другим интерфейсом нужен тот же `-i`: `sudo alpha down -i alpha1`;
- для службы `alpha@.service` из [Настройки сервера](server-setup.md) (она запускает `--interface alpha-%i`) интерфейс называется `alpha-server`, `alpha-client` и так далее; службу лучше останавливать через `sudo systemctl stop alpha@server`;
- ошибки: ``cannot read /run/alpha-alpha0.pid: No such file or directory (os error 2) (is `alpha up` with this --interface running?)`` значит, что PID-файла нет (туннель с таким интерфейсом не запущен или имя другое); ``/run/alpha-alpha0.pid is left over from an `alpha up` that no longer runs, so nothing was stopped`` значит, что файл остался после аварийного завершения и сигнал никому не послан; `invalid PID file contents` значит, что файл испорчен. Что делать в каждом случае: [Диагностика и решение проблем](troubleshooting.md).
- `alpha up` из сборок до T-23.2 блокировку не держит, и новый `alpha down` его не остановит (ответит, что файл остался от завершённого процесса). Такой процесс останавливают `Ctrl+C`, `systemctl stop` или `kill -TERM <pid>`.

На **macOS** порядок и проверка те же, но PID-файл лежит в `/var/run/alpha-<имя>.pid`, где `<имя>` это значение `--interface` у `alpha up`, а не номер `utunN`. Поэтому `alpha down` вызывают с тем же `-i`, что и `alpha up` (по умолчанию оба используют `alpha0`). Если файла нет: ``cannot read /var/run/alpha-alpha0.pid: No such file or directory (os error 2) (is `alpha up` with this --interface running?)``.

На **Windows** `alpha down` не работает и отвечает ``on Windows, stop the running `alpha up` process with Ctrl+C``. Остановите `alpha up` нажатием `Ctrl+C` в его окне.

## `alpha diagnose`

```text
Usage: alpha diagnose [OPTIONS] <FILE>

Arguments:
  <FILE>
          Path to the client TOML configuration file (first [[peer]] is the server)

Options:
      --https <HOST:PORT>
          HTTPS transport server, for example alpha.example.com:443 (defaults to https_endpoint of the peer)
      --path <PATH>
          Custom secret path of the WebSocket and the HTTP/2 stream (defaults to https_path of the peer, else the one derived from the server key)
      --https-framing <FRAMING>
          Framing of the HTTPS handshake: auto, h2 or websocket (defaults to https_framing of the peer, else auto)
      --url <URL>
          An https:// URL to download directly, for comparison
      --timeout-secs <N>
          Time limit of each step in seconds
          [default: 10]
```

Проверяет путь до сервера и отвечает, что именно блокируют: адрес сервера или протокол ([SPEC.md](../SPEC.md), раздел 12.9). Туннель не поднимает, TUN и root ей не нужны, но нужен доступ на чтение к закрытым ключам клиента (X25519 и, если задан, ML-KEM) и PSK. Если у сервера в конфиге клиента есть `pq_public_key`, команда проверяет рукопожатие v0.2, как настоящий туннель.

```bash
alpha diagnose /etc/alpha/client.toml                              # HTTPS-сервер из https_endpoint
alpha diagnose /etc/alpha/client.toml --https alpha.example.com      # или другой сервер
```

| Аргумент | Значение |
|---|---|
| `FILE` | конфиг **клиента** (без `listen_port`); сервером считается первая секция `[[peer]]` |
| `--https HOST[:PORT]` | сервер HTTPS; по умолчанию `https_endpoint` из конфига, а если нет и его, шаги HTTPS пропускаются. Формы: `alpha.example.com`, `alpha.example.com:8443`, `[2001:db8::1]:443`; порт по умолчанию 443 |
| `--path PATH` | свой секретный путь, если на сервере задан `https.path`; по умолчанию `https_path` из конфига, иначе путь, выведенный из ключа сервера; нужен сервер HTTPS (`--https` или `https_endpoint`) |
| `--https-framing auto\|h2\|websocket` | кадрирование для рукопожатия по HTTPS; по умолчанию `https_framing` из конфига, иначе `auto`; нужен сервер HTTPS (`--https` или `https_endpoint`) |
| `--url URL` | дополнительно скачать этот адрес `https://` напрямую и измерить скорость |
| `--timeout-secs N` | лимит каждого шага, 1–300 секунд, по умолчанию 10 |

Из конфига команда берёт то же, что туннель: ключи (в том числе `pq_private_key_file` и `pq_public_key`), PSK, `endpoint`, сервер HTTPS (`https_endpoint`), свой путь (`https_path`), кадрирование (`https_framing`) и сертификат своего УЦ (`https_ca_file`, он добавляется к публичным). Флаги `--https`, `--path` и `--https-framing` заменяют значения из конфига. Сервер HTTPS проверяется, даже если `transport = "udp"`: так видно, поможет ли переход на HTTPS. Сборки до T-23.3 брали сервер HTTPS только из `--https` и не читали `https_path` и `https_ca_file`.

Рукопожатие отправляет первый Init, а через 5 секунд без ответа ещё один. При `--timeout-secs` меньше 5 успевает уйти только один Init.

Вывод: строки `UDP endpoint:`, `Handshake:` и `HTTPS server:` с целью проверки, таблица `STEP RESULT TIME DETAILS` по строке на шаг (`dns`, `tcp connect`, `tls handshake`, `decoy GET /`, `udp handshake`, `https handshake` и с `--url` ещё `url download`) и последняя строка `Verdict: …` с выводом. Пример удачной проверки есть на странице [Транспорт HTTPS](https-transport.md).

Строка `Handshake:` говорит, какую версию рукопожатия команда будет пробовать: `Handshake: v0.2 (post-quantum, SPEC.md §4.7)`, если у первого `[[peer]]` задан `pq_public_key`, иначе `Handshake: v0.1`. Удачный шаг рукопожатия тоже называет версию: `session after 1 Init(s), v0.2, 35 ms`. Init v0.2 уходит двумя UDP-пакетами, но в счётчике `Init(s)` считается одним.

`RESULT` бывает `ok`, `FAIL` или `skip` (шаг не запускался). Разбор каждого шага, все варианты итоговой строки и что с ними делать: [Диагностика и решение проблем](troubleshooting.md). Ключей, PSK, секретного пути и байтов пакетов команда не печатает, её вывод можно прикладывать к сообщению об ошибке.

Ошибки в аргументах до запуска шагов (код 1): `alpha diagnose needs a client config (one without interface.listen_port)`, `the config has no [[peer]]`, `--path needs --https or https_endpoint in the config`, `--https-framing needs --https or https_endpoint in the config`, `--path must start with '/' and use only letters, digits and -_.~/`, `--https: invalid port`, `--https: invalid host`, `--https: put an IPv6 address in brackets: [ADDR]:PORT`. Неизвестное значение `--https-framing` или `--timeout-secs` вне 1–300 даёт ошибку разбора аргументов с кодом 2.

## `alpha service`

Служба для настольного приложения: хранит профили и по запросу приложения поднимает и снимает один туннель. Подробно, с моделью безопасности и путями файлов: [Служба для настольного приложения](desktop-service.md).

| Команда | Что делает |
|---|---|
| `alpha service install` | ставит службу в автозапуск системы (служба Windows, launchd, systemd) и запускает её. Нужны права администратора |
| `alpha service uninstall` | останавливает и удаляет службу; профили остаются |
| `alpha service run` | сама служба: так её запускает systemd, launchd или диспетчер служб Windows. Вручную её запускают для отладки |

Флаги `install` и `run`:

- `--group <NAME>` (Linux и macOS): группа, которой разрешён канал службы. По умолчанию `alpha` на Linux (`install` создаёт её и добавляет пользователя, вызвавшего `sudo`) и `admin` на macOS.
- `--allow-sid <SID>` (Windows, можно повторять): пользователь или группа, которым разрешён канал. По умолчанию при установке это пользователь, который её запустил.
- `--allow-unsafe-binary` (только `install`): ставить, даже если файл `alpha` может подменить обычный пользователь. Служба запускает его от SYSTEM или root, поэтому без флага установка отказывается.
- `--console` (Windows, только `run`): работать в окне до Ctrl+C, а не под диспетчером служб.

## `alpha update`

Узнаёт о новой версии и проверяет подписанные файлы обновления. Ничего не ставит. Формат файла и ключ описаны на странице [Обновления клиентов](updates.md).

| Команда | Что делает |
|---|---|
| `alpha update check` | скачивает файл обновления, проверяет подпись и печатает `version X.Y.Z is out, …` со ссылкой на выпуск или `this is the newest version, X.Y.Z`. Код выхода в обоих случаях `0` |
| `alpha update verify <FILE>` | проверяет подпись файла и печатает, что в нём: версию, можно ли ставить её без вопроса, пакеты |

Флаги `verify`:

- `--public-key <BASE64>`: проверять подпись этим ключом вместо встроенного (32 байта Ed25519 в base64).
- `--packages <DIR>`: сверить размер и SHA-256 каждого пакета из файла с тем, что лежит в папке под тем же именем.

## См. также

- [Справочник по конфигурации](configuration.md)
- [Диагностика и решение проблем](troubleshooting.md)
- [Транспорт HTTPS (скрытный режим)](https-transport.md)
- [Настройка сервера](server-setup.md)
- [Клиент на Linux](linux-client.md)
- [Клиент на Windows](windows.md)
- [Клиент на macOS](macos.md)
- [SPEC.md](../SPEC.md): разделы 4.7 и 12.9
