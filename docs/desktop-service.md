# Служба `alpha service` для настольного приложения

Настольное приложение (ROADMAP.md, T-20) работает без прав администратора, а туннелю они нужны: создать адаптер, поставить маршруты и DNS. Поэтому туннель держит служба `alpha service`. Она работает от root (Linux, macOS) или SYSTEM (Windows), хранит профили с ключами и по запросу приложения запускает и останавливает один туннель. Приложение говорит с ней по локальному каналу: Unix-сокет на Linux и macOS, named pipe на Windows.

Протокол канала: один JSON-объект на строку, методы `hello`, `status`, `subscribe`, `up`, `down`, `store_list`, `store_get`, `store_put`, `store_delete`. Описание и форматы лежат в `crates/alpha-cli/src/service/protocol.rs`. Профиль в `up` и `store_put` имеет тот же формат, что на Android ([android.md](android.md)): конфиг клиента с ключами `private_key` и `psk` прямо в файле.

## Модель безопасности

### Кто может подключиться

Служба доверяет каждому, кто дошёл до канала: такой клиент запускает и останавливает туннель и читает и пишет **все** профили в хранилище. Поэтому доступ к каналу закрыт правами ОС, а допустить пользователя значит дать ему все профили службы. На общем компьютере допускайте только тех, кому можно доверить все туннели.

| ОС | Канал | Кто может подключиться |
|---|---|---|
| Linux | `/run/alpha/control.sock` | root и группа `alpha` |
| macOS | `/var/run/alpha/control.sock` | root и группа `admin` |
| Windows | `\\.\pipe\ProtocolAlpha\control` | SYSTEM, администраторы (из процесса с повышенными правами) и пользователи из `--allow-sid` |

**Linux и macOS.** Каталог сокета принадлежит root и группе службы, права `0750`, у сокета `0660`. Группу задаёт `--group`. Если группы по умолчанию нет, служба пишет предупреждение и пускает только root; если нет группы, заданной через `--group`, служба не запускается. Служба не заменяет сокет, на котором уже слушает другая служба. Две службы, запущенные одновременно, проверяют и создают сокет по очереди через файл блокировки рядом с ним (`.control.sock.lock`), поэтому сокет всегда остаётся за одной из них.

**Почему на macOS группа `admin`.** Это сознательный выбор: в группу `admin` входят администраторы Mac, а они и так могут стать root через `sudo` и прочитать профили. Значит, доступ к службе не даёт им ничего нового, зато приложение работает без дополнительной настройки. Обычные пользователи Mac к службе не допускаются. Чтобы допустить их, создайте отдельную группу, добавьте в неё нужных пользователей и передайте её службе через `--group`.

**Windows.** DACL канала: полный доступ у SYSTEM и группы Administrators, у пользователей из `--allow-sid` только чтение и запись. Права создавать экземпляры канала (`FILE_CREATE_PIPE_INSTANCE`) у пользователей нет: с ним пользователь мог бы отвечать другим клиентам вместо службы и получать их профили. Удалённые клиенты отклоняются. Первый экземпляр канала служба создаёт с флагом `FILE_FLAG_FIRST_PIPE_INSTANCE`: если имя уже занято (другая служба или чужая программа), служба не запускается. Пока служба работает, один экземпляр всегда ждёт клиента, так что имя не освобождается.

SID в `--allow-sid` проверяется строго: только вид `S-1-5-21-...` без пробелов и лишних символов, затем его проверяет Windows. Так в описание безопасности ничего нельзя подмешать. SID «Все» (`S-1-1-0`), NETWORK, ANONYMOUS LOGON, Guests и NULL SID служба не принимает. Свой SID показывает `whoami /user`.

Администратор без повышения прав (обычное окно при включённом UAC) в группу Administrators на канале не попадает. Поэтому установка по умолчанию допускает SID пользователя, который её запустил.

### Требования к клиенту на Windows

- Открывать канал с правами `GENERIC_READ | FILE_WRITE_DATA`. `GENERIC_WRITE` тоже сработает: Windows убирает из открытия клиентом бит `FILE_APPEND_DATA` (у канала это `FILE_CREATE_PIPE_INSTANCE`) и проверяет его только при создании экземпляра сервера. Но просить лишнего не нужно.
- Открывать через `CreateFileW` (JNA или Foreign Function API), а не через `RandomAccessFile` в Java: только так можно задать флаги ниже и проверить владельца канала.
- Открывать с `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`: тогда сервер канала не сможет действовать от имени пользователя.
- До первой отправки профиля проверить владельца канала: `GetSecurityInfo(handle, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, ...)`. Владелец должен быть SYSTEM (`S-1-5-18`) или Administrators (`S-1-5-32-544`). Иной владелец значит, что канал создала чужая программа, пока служба не работала. Такому каналу ничего не отправлять.

На Linux и macOS такая проверка не нужна: каталоги `/run` и `/var/run` может менять только root.

### Где лежат профили

| ОС | Каталог | Права |
|---|---|---|
| Linux | `/var/lib/alpha/profiles` | `0700` root, файлы `0600` |
| macOS | `/Library/Application Support/ProtocolAlpha/profiles` | `0700` root, файлы `0600` |
| Windows | `%ProgramData%\ProtocolAlpha\profiles` | только SYSTEM и Administrators |

На Windows оба каталога, `ProtocolAlpha` и `profiles`, получают защищённый DACL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`: полный доступ у SYSTEM и администраторов, ничего не наследуется от `ProgramData`. Файлы профилей наследуют эти две записи. Обычный пользователь может создавать папки в `ProgramData`, то есть может создать `ProtocolAlpha` заранее со своими правами и потом читать профили. Поэтому существующий каталог служба берёт, только если его владелец SYSTEM, Administrators или учётная запись самой службы, и тогда заново ставит защищённый DACL. Иначе служба не запускается, и администратор должен удалить каталог или сменить владельца. Ссылку или junction вместо каталога служба тоже не принимает. Пока служба проверяет и защищает каталоги, они открыты без права удаления, так что подменить их в это время нельзя.

Профили на диске не шифруются: их защищают только права ОС, и администратор может их прочитать. Ключи в памяти службы затираются после использования и не попадают в логи и сообщения об ошибках (CLAUDE.md, раздел 6).

### Сам файл службы

Служба запускает `alpha` от root или SYSTEM. Если пользователь может заменить файл `alpha` или папку над ним, он получит права root или SYSTEM. Поэтому:

- на Windows кладите `alpha.exe` и `wintun.dll` в `C:\Program Files\Protocol Alpha\`. `alpha service install` предупреждает, если `alpha.exe` лежит вне Program Files и папки Windows;
- на macOS и Linux кладите `alpha` в каталог, который может менять только root. `alpha service install` на macOS предупреждает, если файл или папку над ним может изменить кто-то кроме root. `/Applications` для этого не подходит: её могут менять все администраторы без `sudo`.

## Установка и запуск

### Windows

PowerShell от имени администратора:

```powershell
mkdir "C:\Program Files\Protocol Alpha"
copy alpha.exe, wintun.dll "C:\Program Files\Protocol Alpha\"
cd "C:\Program Files\Protocol Alpha"

.\alpha.exe service install                       # допускает пользователя, который запустил установку
.\alpha.exe service install --allow-sid S-1-5-21-1111-2222-3333-1001 --allow-sid S-1-5-21-1111-2222-3333-1002
.\alpha.exe service uninstall                     # останавливает и удаляет службу, профили остаются
```

`install` создаёт службу `ProtocolAlpha` («Protocol Alpha» в `services.msc`): отдельный процесс от LocalSystem, запуск вместе с Windows, перезапуск после сбоя через 5, 30 и 60 секунд. Затем служба сразу запускается. Список допущенных пользователей хранится в параметрах запуска службы. Чтобы его поменять, выполните `uninstall` и `install` с новым списком; профили при этом не теряются.

Полезные команды:

```powershell
sc.exe query ProtocolAlpha                        # состояние
sc.exe stop ProtocolAlpha                         # остановить (туннель снимает маршруты)
.\alpha.exe service run --console --allow-sid S-1-5-21-...   # запуск в окне для отладки, Ctrl+C останавливает
```

Перед `run --console` остановите установленную службу: канал может держать только одна служба.

Лог службы: `%ProgramData%\ProtocolAlpha\service.log`, читают только администраторы. Когда файл больше 1 МиБ, при следующем запуске он начинается заново. В режиме `--console` лог идёт в окно.

### macOS

```bash
sudo mkdir -p "/Library/Application Support/ProtocolAlpha/bin"
sudo install -m 0755 -o root -g wheel target/release/alpha "/Library/Application Support/ProtocolAlpha/bin/alpha"
cd "/Library/Application Support/ProtocolAlpha/bin"

sudo ./alpha service install                      # группа admin
sudo ./alpha service install --group staff        # другая группа
sudo ./alpha service uninstall                    # профили остаются
```

`install` пишет `/Library/LaunchDaemons/io.github.asofwar.protocolalpha.plist` (запуск при загрузке, перезапуск после выхода) и загружает его через `launchctl bootstrap system`. `uninstall` выполняет `launchctl bootout`: служба получает SIGTERM, туннель снимает маршруты, затем файл удаляется. Лог пишется в `/var/log/alpha-service.log`; сам он не обрезается.

### Linux

`alpha service install` на Linux пока не работает, unit для systemd ставится вручную, `/etc/systemd/system/alpha-service.service`:

```ini
[Unit]
Description=Protocol Alpha desktop service
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/alpha service run
Restart=on-failure
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
```

```bash
sudo groupadd --system alpha
sudo usermod -aG alpha "$USER"                    # затем выйти и войти снова
sudo systemctl daemon-reload
sudo systemctl enable --now alpha-service
journalctl -u alpha-service -f
```

## Текущие ограничения

- **Linux:** служба хранит профили и отвечает приложению, но туннели не запускает. На запрос `up` приходит ошибка `tunnels from the service run on Windows and macOS for now`. Туннель на Linux запускает `alpha up`.
- **macOS:** DNS-серверы из профиля пока не применяются, в логе остаётся предупреждение.
- **Windows:** DNS-серверы профиля ставятся на адаптер туннеля через `netsh`. Защиты от утечки DNS-запросов через другие интерфейсы нет.
- Туннель один на всю службу. Его интерфейс называется `alpha-gui` (на Windows так называется адаптер Wintun), так что он не мешает `alpha up` с `alpha0`.
- Профили пока без ключа ML-KEM, рукопожатие v0.1 (SPEC.md, раздел 4.7.4).
- Профили на диске не шифруются, их защищают только права ОС.
- Список допущенных пользователей задаётся при установке. Чтобы его поменять, службу нужно переустановить.
- Тесты в CI проверяют протокол, хранилище, права канала и каталогов на Windows и сокет на Linux и macOS. Установку службы и туннель через службу CI не проверяет, это делается вручную на настоящей машине.
