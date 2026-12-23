# Клиент на Windows

Как установить и запускать клиент Protocol Alpha на Windows: `wintun.dll`, ключи и права на них, конфиг, транспорт HTTPS, запуск и остановка, маршруты, DNS, автозапуск и удаление. Страница для пользователя Windows, у которого уже есть настроенный сервер ([Настройка сервера](server-setup.md)).

## Что поддерживается

- Windows 10 и 11, x86_64.
- Только клиент. Сервер на Windows не поддерживается: с секцией `[https]` в конфиге `alpha up` сразу завершается ошибкой `the HTTPS transport server ([https]) runs on Linux only`, а UDP-сервер на Windows не проверялся.
- Транспорт `udp`, `https` и `auto` с автоматическим переходом между ними, как на Linux.
- Постквантовые ключи ML-KEM (рукопожатие v0.2): `pq_private_key_file` и `pq_public_key` клиент на Windows читает и применяет так же, как на Linux (см. «Постквантовые ключи» ниже).
- Туннель держит запущенный в консоли процесс `alpha.exe`. Если нужен туннель без консоли, поставьте [настольное приложение](desktop-app.md): его установщик сам ставит службу Windows и `wintun.dll`. Как запускать при загрузке `alpha up`, описано в разделе «Автозапуск».

Интерфейс TUN на Windows создаёт драйвер **Wintun** (тот же, что у WireGuard), программа работает с ним через crate `tun-rs`. Пакеты обрабатывает переносимый цикл `alpha_cli::client` на потоках ОС ([ROADMAP](../ROADMAP.md), T-14.7): чтение из TUN с шифрованием и приём UDP и HTTPS с расшифровкой идут в отдельных потоках, кольцо Wintun 8 МиБ. От конвейера Linux он отличается тем, что обрабатывает по пакету на системный вызов, без пачек. На самом Windows скорость пока не измерялась, замеры этого цикла на Linux есть в [Производительности](benchmarks.md), раздел T-14.7.

## Установка

Все команды на этой странице выполняются в PowerShell, **запущенном от имени администратора**.

### 1. Папка программы и права на неё

Создайте папку и оставьте доступ к ней только администраторам и системе:

```powershell
New-Item -ItemType Directory C:\alpha
icacls C:\alpha /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"
```

- `/inheritance:r` убирает права, унаследованные от `C:\`. По умолчанию папка в корне диска доступна на запись всем вошедшим пользователям.
- `*S-1-5-32-544` это группа «Администраторы», `*S-1-5-18` это «СИСТЕМА». Идентификаторы SID вместо имён работают на Windows с любым языком.
- `(OI)(CI)` передаёт эти права файлам и папкам, которые появятся внутри.

Права важны дважды. Закрытый ключ и PSK не должен прочитать обычный пользователь или программа, работающая от его имени: на Windows `alpha genkey` не выставляет права сам, файл получает права папки. А `alpha.exe` и `wintun.dll` не должен подменить никто, кроме администратора, ведь их запускают с правами администратора или системы.

### 2. `alpha.exe`

Скачайте со страницы [Releases](https://github.com/Asofwar/Protocol-alpha/releases) архив `alpha-vX.Y.Z-x86_64-pc-windows-msvc.zip`, сверьте его сумму с `SHA256SUMS` ([Готовые сборки](install.md#готовые-сборки)) и скопируйте из него `alpha.exe` в `C:\alpha`. Можно собрать программу и [из исходников](install.md#сборка-из-исходников), тогда файл лежит в `target\release\alpha.exe`.

### 3. `wintun.dll`

1. Скачайте архив Wintun с официального сайта <https://www.wintun.net/>.
2. Скопируйте из него `wintun\bin\amd64\wintun.dll` в `C:\alpha`, рядом с `alpha.exe`. Подойдёт и `C:\Windows\System32`, но отдельная папка программы проще в обслуживании.
3. Проверьте цифровую подпись файла: в свойствах файла, вкладка «Цифровые подписи», должна быть подпись WireGuard LLC.

В релизный архив `alpha` библиотека `wintun.dll` не входит.

Если файлы были перемещены в `C:\alpha`, а не скопированы, они могли сохранить старые права. Сбросьте их на права папки:

```powershell
icacls C:\alpha\* /reset
```

Проверка: `icacls C:\alpha\alpha.exe` должна показать только «Администраторы» и «СИСТЕМА» с пометкой `(I)` (унаследовано).

## Ключи

```powershell
cd C:\alpha
.\alpha.exe genkey --output C:\alpha\client.key
Get-Content C:\alpha\client.key | .\alpha.exe pubkey | Set-Content C:\alpha\client.pub
Get-Content C:\alpha\client.pub
```

Открытый ключ из `client.pub` отдайте администратору сервера. Если сервер использует PSK, администратор передаст вам строку PSK. Сохраните её так, чтобы она не попала в историю команд PowerShell:

```powershell
Read-Host "PSK" | Set-Content C:\alpha\client.psk
```

Ключи записывайте только через `--output` или `Set-Content`. Перенаправление `>` в Windows PowerShell 5.1 пишет файл в UTF-16, и `alpha` не сможет его прочитать.

### Постквантовые ключи

Если сервер переводит вас на рукопожатие v0.2 ([SPEC.md](../SPEC.md), раздел 4.7), создайте ещё ключ ML-KEM-768:

```powershell
.\alpha.exe genpqkey --output C:\alpha\client.pqkey
Get-Content C:\alpha\client.pqkey | .\alpha.exe pqpubkey | Set-Content C:\alpha\client.pqpub
```

Открытый ключ ML-KEM из `client.pqpub` (строка около 1580 символов) отдайте администратору сервера, а от него получите открытый ключ ML-KEM сервера. В конфиг добавляются две строки (см. пример ниже). Включать их нужно вместе с сервером: если ключ ML-KEM задан только на одной стороне, рукопожатие молча не проходит. Порядок перехода: [Настройка сервера](server-setup.md), раздел «Постквантовые ключи (v0.2)».

## Конфигурация

Пример `C:\alpha\client.toml`:

```toml
[interface]
private_key_file = 'C:\alpha\client.key'
address = ["10.77.0.2/32"]
# mtu = 1380                    # по умолчанию 1380
# padding = "bucket"            # none | bucket | random, по умолчанию bucket
# pq_private_key_file = 'C:\alpha\client.pqkey'   # только с постквантовыми ключами

[[peer]]
public_key = "<открытый ключ сервера>"
# pq_public_key = "<открытый ключ ML-KEM сервера>"   # только с постквантовыми ключами
psk_file = 'C:\alpha\client.psk'
allowed_ips = ["0.0.0.0/0"]     # весь IPv4-трафик через туннель
endpoint = "203.0.113.10:51820"
# keepalive = 25                # по умолчанию 25 секунд
```

- Пути в одинарных кавычках это «буквальные» строки TOML: обратная косая черта в них не требует удвоения. В двойных кавычках путь пишется так: `"C:\\alpha\\client.key"`.
- `endpoint` это IP-адрес и порт сервера, IPv6 в квадратных скобках (`[2001:db8::10]:51820`). Доменное имя не принимается.
- `listen_port` у клиента не пишется: по нему программа отличает сервер от клиента.
- Только сеть туннеля вместо маршрута по умолчанию: `allowed_ips = ["10.77.0.0/24"]`. Подробнее о выборе `allowed_ips` и keepalive: [Клиент на Linux](linux-client.md), разделы «Полный и раздельный туннель» и «Keepalive», там всё так же.

Проверка конфига и ключей:

```powershell
.\alpha.exe check-config C:\alpha\client.toml
```

Ответ `config OK (1 peer(s), 0 post-quantum, mtu=1380, padding=Bucket(128))` значит, что конфиг и ключи в порядке. С постквантовыми ключами там будет `1 post-quantum`. Все ключи конфига: [Справочник по конфигурации](configuration.md).

### Транспорт HTTPS

Если в сети режут UDP, клиент может ходить к серверу через настоящий HTTPS (TLS 1.3, внутри поток HTTP/2 или WebSocket, [SPEC.md](../SPEC.md), раздел 12). Сервер HTTPS работает только на Linux, а клиент на Windows поддерживает все те же настройки, что и на Linux:

```toml
[[peer]]
# ...
endpoint = "203.0.113.10:51820"
https_endpoint = "alpha.example.com"     # порт по умолчанию 443
# transport = "auto"                   # udp | https | auto
# https_framing = "auto"               # auto | h2 | websocket
# https_path = "/my-secret-path"       # только если на сервере задан https.path
# https_ca_file = 'C:\alpha\ca.pem'    # только для своего УЦ или тестового сертификата
```

- `transport = "auto"` (по умолчанию, когда заданы и `endpoint`, и `https_endpoint`): клиент начинает с UDP, после двух рукопожатий без ответа переходит на HTTPS и раз в 5 минут проверяет, не заработал ли UDP снова. `transport = "https"` (по умолчанию, когда задан только `https_endpoint`) работает только по HTTPS, `transport = "udp"` только по UDP.
- `https_framing = "auto"` (по умолчанию) работает по HTTP/2, если сервер его предлагает, иначе по WebSocket. `"h2"` требует HTTP/2, `"websocket"` предлагает серверу только HTTP/1.1 и подходит для сетей, где HTTP/2 работает плохо.
- Имя из `https_endpoint` разрешается при запуске, и маршрут до полученных адресов идёт мимо туннеля. В режиме `auto` имя без ответа не мешает запуску по UDP, клиент повторяет запрос позже ([Клиент на Linux](linux-client.md)). Если IP-адрес сервера сменился, перезапустите клиента.

Подробности и настройка сервера: [Транспорт HTTPS](https-transport.md).

## Запуск и остановка

В PowerShell от имени администратора:

```powershell
cd C:\alpha
.\alpha.exe up C:\alpha\client.toml
```

Программа создаёт адаптер Wintun `alpha0`, назначает адрес, ставит маршруты и работает, пока её не остановят. Другое имя адаптера задаёт `--interface` (или `-i`): от 1 до 15 символов, латинские буквы, цифры, `-` и `_`.

**Остановка: Ctrl+C в этом окне.** Программа закончит работу цикла и удалит свои маршруты. Не закрывайте окно крестиком и не завершайте процесс через Диспетчер задач: тогда программа не успеет убрать маршруты.

`alpha down` на Windows не работает: команда отвечает ``on Windows, stop the running `alpha up` process with Ctrl+C`` и ничего не останавливает. На Linux она находит процесс по PID-файлу, на Windows такого механизма пока нет.

Если процесс всё же был завершён принудительно, маршрут до сервера остаётся до перезагрузки. Следующий запуск с полным туннелем заменит его своим и при остановке удалит. Проверить и убрать его вручную:

```powershell
route PRINT 203.0.113.10
route DELETE 203.0.113.10
```

Если в системе остался адаптер `alpha0`, удалите и его маршруты: `netsh interface ipv4 delete route 0.0.0.0/1 alpha0` и `netsh interface ipv4 delete route 128.0.0.0/1 alpha0`.

## Как ставятся маршруты

Программа настраивает адрес и маршруты командами `netsh` и `route`. Для конфига выше это равносильно:

```powershell
netsh interface ipv4 set interface interface=alpha0 dadtransmits=0 store=active
netsh interface ipv4 add address name=alpha0 address=10.77.0.2 mask=255.255.255.255
route ADD 203.0.113.10 MASK 255.255.255.255 192.168.1.1      # до сервера мимо туннеля
netsh interface ipv4 add route 0.0.0.0/1 alpha0 store=active
netsh interface ipv4 add route 128.0.0.0/1 alpha0 store=active
```

Первая команда выключает поиск такого же адреса в сети: в туннеле других узлов нет, а Windows несколько секунд не давала бы пользоваться адресом.

Без `store=active` команда `netsh` сохраняет маршрут и после перезагрузки, а шлюз к тому времени может быть другим.

- **Маршрут по умолчанию не меняется.** Вместо `0.0.0.0/0` ставятся две половины `/1`: они точнее и перекрывают его, а локальная сеть остаётся доступной напрямую.
- **Маршрут до сервера мимо туннеля.** Шлюз (`192.168.1.1` в примере) программа берёт из вывода `route PRINT 0.0.0.0`: активный маршрут `0.0.0.0 0.0.0.0 <шлюз>` с наименьшей метрикой, то есть тот, которым пользуется сама Windows. Маршруты без адреса шлюза (`On-link`) не подходят. Если нужного маршрута нет, а сервер указан IPv4-адресом, полный туннель не запустится с ошибкой `full tunnel 0.0.0.0/0 requested, but no IPv4 default gateway found`. Такой же маршрут ставится для каждого адреса `https_endpoint`.
- **IPv6.** С `::/0` в `allowed_ips` в туннель идут `::/1` и `8000::/1` (`netsh interface ipv6 add route ::/1 alpha0 store=active`). Своего IPv6 у сети может не быть: шлюз IPv6 нужен, только если сервер указан IPv6-адресом. Тогда программа находит IPv6-маршрут по умолчанию в выводе `netsh interface ipv6 show route` и запоминает его шлюз и номер физического интерфейса. Маршрут до IPv6-адреса сервера ставится явно через этот интерфейс: `netsh interface ipv6 add route prefix=<адрес>/128 interface=<номер> nexthop=<шлюз>`. Это важно, потому что IPv6-шлюз обычно адрес вида `fe80::1`, который имеет смысл только на своём интерфейсе. Маршрут по умолчанию без шлюза (только с именем интерфейса) не подходит; если другого нет, `alpha up` завершится ошибкой `full tunnel ::/0 requested, but no IPv6 default gateway found`. Сборки до T-24.1 требовали шлюз IPv6 всегда и в сети без IPv6 не запускались с `::/0`.
- **Остальные префиксы** из `allowed_ips` добавляются как `netsh interface ipv4 add route <префикс> alpha0 store=active` (или `ipv6` для IPv6).

Адреса, маршруты для `0.0.0.0/0` и `::/0`, DNS и их снятие CI проверяет на настоящей Windows с драйвером Wintun (`scripts/service-test.ps1`, см. «Сборка и проверка в CI»). У машины CI нет своего IPv6, поэтому сервер с IPv6-адресом и выбор шлюза из нескольких сетей проверены только unit-тестами в `platform/windows_net.rs`. Кроме того:

- IPv6-адрес из `address` назначается командой `netsh interface ipv6 add address interface=alpha0 address=<адрес>/<длина>`, с длиной префикса из конфига (например `fd77::2/128`). Без длины `netsh` считает адрес частью сети `/64`, так делали сборки до T-23.7. Если `netsh` откажется принять длину, программа пишет в журнал предупреждение `netsh refused the IPv6 prefix length` и назначает адрес по-старому, без длины.
- Внешний UDP-сокет открывается в семействе адреса `endpoint`, так что сервер можно указать и IPv6-адресом. Цикл с IPv6-сокетом проверяют тесты на `::1`, но не сквозной тест с Wintun.
- На сервере для IPv6 нужна своя настройка: [Настройка сервера](server-setup.md), раздел «IPv6 внутри туннеля».

При остановке по Ctrl+C маршруты удаляются в обратном порядке.

При смене сети (другой Wi-Fi, кабель) клиент сам находит новый шлюз теми же командами, заменяет обходной маршрут и заново выполняет рукопожатие, перезапускать его не нужно. На настоящей Windows это пока не проверялось.

Проверить маршруты во время работы: `route PRINT` или `Get-NetRoute -InterfaceAlias alpha0`.

## DNS

`alpha up` **не меняет настройки DNS**. DNS из профиля ставит [служба настольного приложения](desktop-service.md#dns-профиля). При полном туннеле Windows продолжает спрашивать прежние DNS-серверы; если это роутер в локальной сети, запросы идут к нему напрямую, мимо туннеля.

Проще всего указать на физическом адаптере публичные DNS-серверы. При полном туннеле запросы к ним пойдут через сервер Protocol Alpha:

```powershell
Get-NetAdapter                                                # имя адаптера, например "Wi-Fi"
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ServerAddresses 1.1.1.1,9.9.9.9
# вернуть DNS от DHCP:
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses
```

Если сеть раздаёт IPv6, у адаптера могут остаться IPv6-адреса DNS-серверов, и IPv6-трафик без `::/0` в `allowed_ips` пойдёт мимо туннеля. Если в туннеле нет IPv6, проще отключить IPv6 на этом адаптере: `Disable-NetAdapterBinding -Name "Wi-Fi" -ComponentID ms_tcpip6` (вернуть: `Enable-NetAdapterBinding` с теми же параметрами).

## Журнал

`alpha up` пишет журнал в окно консоли (stderr). Подробность задаёт переменная `RUST_LOG`, по умолчанию `info`:

```powershell
$env:RUST_LOG = "info,alpha_cli=debug"
.\alpha.exe up C:\alpha\client.toml
```

На уровне `info` видно, что открыт UDP-сокет и поднят адаптер (`Windows wintun interface is up`), с постквантовыми ключами строка `post-quantum handshake v0.2 enabled`, а при HTTPS ещё запуск клиента HTTPS и смена транспорта (`tunnel transport`). С `alpha_cli=debug` журнал показывает и события туннеля: `Connecting`, `Up` с транспортом, `HandshakeRetry` с номером попытки, `TransportChanged`. Просто `RUST_LOG=debug` тоже работает, но добавит много строк из библиотек. Ключи, PSK и содержимое пакетов в журнал не попадают.

## Диагностика

Если туннель не работает, `alpha diagnose` проверит путь до сервера без запуска туннеля и без Wintun:

```powershell
.\alpha.exe diagnose C:\alpha\client.toml
.\alpha.exe diagnose C:\alpha\client.toml --https alpha.example.com:443
```

Команда пробует рукопожатие с сервером по UDP и, если есть сервер HTTPS, по HTTPS, печатает таблицу шагов и вывод: блокируют ли протокол, сам сервер или не совпадают ключи. Ключи (в том числе ML-KEM) и настройки HTTPS (`https_endpoint`, `https_path`, `https_framing`, `https_ca_file`) она берёт из конфига; флаг `--https` нужен, только если `https_endpoint` в конфиге нет или нужно проверить другой сервер. Строка `Handshake:` показывает версию рукопожатия, `v0.1` или `v0.2 (post-quantum, SPEC.md §4.7)`. Код выхода 0, если хотя бы одно рукопожатие удалось. Права администратора ей нужны только потому, что ключи лежат в закрытой папке. Флаги `--https-framing`, `--path`, `--url`, `--timeout-secs`: [Команды `alpha`](cli.md); разбор выводов: [Решение проблем](troubleshooting.md).

## Автозапуск

Туннель из [настольного приложения](desktop-app.md) после перезагрузки поднимает его служба, для него ничего настраивать не нужно. Команду `alpha up` при загрузке запускает Планировщик заданий от имени системы. В PowerShell от имени администратора:

```powershell
$action    = New-ScheduledTaskAction -Execute "C:\alpha\alpha.exe" -Argument 'up C:\alpha\client.toml' -WorkingDirectory "C:\alpha"
$trigger   = New-ScheduledTaskTrigger -AtStartup
$trigger.Delay = "PT30S"
$settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName "Protocol Alpha" -Action $action -Trigger $trigger -Settings $settings -Principal $principal
```

- Задержка 30 секунд даёт сети подняться: без маршрута по умолчанию полный туннель не запустится.
- `-ExecutionTimeLimit ([TimeSpan]::Zero)` снимает ограничение времени работы задачи. По умолчанию Планировщик останавливает задачу через 72 часа.
- Ключи `-AllowStartIfOnBatteries` и `-DontStopIfGoingOnBatteries` нужны ноутбукам: по умолчанию задача не стартует и останавливается при работе от батареи.
- Задача работает от имени «СИСТЕМА», у которой есть доступ к `C:\alpha` по правам из раздела «Установка».

Управление:

```powershell
Start-ScheduledTask -TaskName "Protocol Alpha"     # запустить сейчас
Stop-ScheduledTask -TaskName "Protocol Alpha"      # остановить
Get-ScheduledTaskInfo -TaskName "Protocol Alpha"   # LastTaskResult: код выхода
```

Ограничения этого способа: окна консоли нет, поэтому журнал не виден (для отладки запускайте `alpha up` вручную), а `Stop-ScheduledTask` завершает процесс принудительно, без уборки маршрутов (см. «Запуск и остановка»).

## Удаление

В PowerShell от имени администратора:

```powershell
Stop-ScheduledTask -TaskName "Protocol Alpha"
Unregister-ScheduledTask -TaskName "Protocol Alpha" -Confirm:$false
route DELETE 203.0.113.10        # если остался маршрут до сервера
Remove-Item -Recurse -Force C:\alpha
```

Перед удалением папки сохраните ключи, если они ещё понадобятся. Если вы клали `wintun.dll` в `C:\Windows\System32`, удалите его оттуда, только если им не пользуется другая программа (например WireGuard). DNS, изменённый по разделу «DNS», верните командой `Set-DnsClientServerAddress … -ResetServerAddresses`.

## Сборка и проверка в CI

CI на каждый PR собирает проект на `windows-latest` и запускает там `cargo clippy --workspace --all-targets -- -D warnings` и `cargo test --workspace` (job `windows` в `.github/workflows/ci.yml`). Туннель с настоящим Wintun проверяет `scripts/service-test.ps1` (job `wintun` в `.github/workflows/e2e.yml`): он ставит службу настольного приложения, поднимает через неё туннель и сверяет адаптер, адреса, маршруты и DNS. Смену сети и сон на Windows проверяют вручную. Сборка из исходников на Windows описана в [Установке](install.md).

## См. также

- [Установка](install.md)
- [Быстрый старт](quickstart.md)
- [Клиент на Linux](linux-client.md)
- [macOS](macos.md)
- [Служба для настольного приложения](desktop-service.md)
- [Транспорт HTTPS](https-transport.md)
- [Справочник по конфигурации](configuration.md)
- [Команды `alpha`](cli.md)
- [Решение проблем](troubleshooting.md)
