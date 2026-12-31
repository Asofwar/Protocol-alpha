# Установка

Как получить программу `alpha` на Linux, Windows и macOS: готовые сборки, сборка из исходников, что нужно системе, как обновить и удалить. Страница для тех, кто ставит Protocol Alpha впервые; настройка туннеля описана в [Быстром старте](quickstart.md).

Для сервера с управлением клиентами есть [отдельный мастер](console.md). Он настраивает службы, маршруты и панель для одного сервера или каскада.

## Что поддерживается

В командной строке программа `alpha` (`alpha.exe` на Windows) создаёт ключи, проверяет конфиг, поднимает туннель и проверяет связь с сервером. На телефоне используйте приложение для [Android](android.md#7-приложение-app) или [iPhone](ios.md).

| Платформа | Клиент | Сервер (UDP) | Сервер HTTPS | Состояние |
|---|---|---|---|---|
| Linux x86_64 | да | да | да | готово, входит в релизный workflow |
| Linux на других архитектурах | да | да | да | только сборка из исходников, в CI не проверяется |
| [OpenWrt 24.10 и 25.12 с LuCI](openwrt.md) | да | да | да | `alpha-openwrt` для архитектуры роутера и общий модуль `luci-proto-alpha`, форматы IPK и APK |
| [Keenetic с Entware](keenetic.md) | да | да | да | комплект для MIPS, MIPSel и ARM64 с установщиком и веб-панелью |
| [MikroTik ARM64](routeros.md) | да | да | да | Linux CLI в контейнере RouterOS 7, нужен TUN. Запуск на оборудовании пока не проверен |
| Windows 10 и 11, x86_64 | да, через Wintun; транспорт `udp`, `https`, `auto` | нет | нет | готово, входит в релизный workflow |
| macOS | да, через `utun`, запуск `sudo alpha up`; транспорт `udp`, `https`, `auto` | нет | нет | готово, архив для Apple silicon входит в релизный workflow; для Mac на Intel только сборка из исходников: [macOS](macos.md) |
| Android 8.0 и новее, ARM64 или x86-64 | да, приложение ([Android](android.md#7-приложение-app)) | нет | нет | готово, подписанный APK входит в релизы после v0.1.0 |
| iPhone с iOS 17 и новее | да, через Packet Tunnel, режимы `udp`, `https` и `auto` | нет | нет | [Сборка на Mac](ios.md#сборка-на-mac). Для [установки на телефон](ios.md#установка-на-телефон) подпишите приложение и расширение. В App Store приложения пока нет |
| Настольное приложение для Windows, macOS и Linux | да, через службу `alpha service` | нет | нет | готово ([Настольное приложение](desktop-app.md)); установщики MSI, PKG, DEB и RPM входят в релизный workflow, без подписи |

Сервер HTTPS это секция `[https]` в конфиге сервера ([Транспорт HTTPS](https-transport.md)). На Windows и macOS `alpha up` с такой секцией завершается ошибкой `the HTTPS transport server ([https]) runs on Linux only`.

Постквантовые ключи ML-KEM (`alpha genpqkey`, рукопожатие v0.2) поддерживаются на Linux, Windows и macOS и в профиле Android.

## Готовые сборки

Готовые сборки лежат на странице [Releases](https://github.com/Asofwar/Protocol-alpha/releases). Версии до 1.0 пробные и отмечены там как Pre-release. Если нужной версии на странице нет, соберите программу из исходников (следующий раздел).

Файлы релиза собирает workflow `.github/workflows/release.yml`:

| Файл | Что внутри |
|---|---|
| `alpha-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` | `alpha` для Linux x86_64, `README.md`, `SPEC.md`, папка `docs/` |
| `alpha-vX.Y.Z-x86_64-pc-windows-msvc.zip` | `alpha.exe` для Windows x86_64, те же документы; `wintun.dll` в архив не входит |
| `alpha-vX.Y.Z-aarch64-apple-darwin.tar.gz` | `alpha` для macOS на Apple silicon (M1 и новее), те же документы; для Mac на Intel сборки нет |
| `ProtocolAlpha-X.Y.Z-windows-x64.msi` | [Настольное приложение](desktop-app.md) для Windows x64 вместе со службой и `wintun.dll` |
| `ProtocolAlpha-X.Y.Z-macos-arm64.pkg` | Приложение и служба для Mac с Apple silicon. В старых выпусках DMG содержит только приложение. |
| `protocol-alpha_X.Y.Z-1_amd64.deb`, `protocol-alpha-X.Y.Z-1.x86_64.rpm` | Настольное приложение для Linux x86_64 (Debian и Ubuntu; Fedora, RHEL и openSUSE) |
| `ProtocolAlpha-X.Y.Z-android.apk` | Приложение для Android 8.0 и новее, ARM64 и x86-64, начиная с релиза после v0.1.0 ([установка](android.md#установка-из-релиза)) |
| `alpha-openwrt-*`, `alpha-keenetic-*`, `alpha-client-arm64.tar`, `alpha-server-arm64.tar` | [Пакеты для роутеров и проверка подписи](routers.md), начиная с 0.1.5 |
| `clients-v1` | подписанный список установщиков Windows и Android и пакетов для роутеров |
| `SHA256SUMS` | контрольные суммы SHA-256 всех файлов |

Приложение и служба `alpha service` нужны одной версии. В Windows их устанавливает MSI, на Mac — PKG. Если вы скачали старый DMG или ставите приложение на Linux, установите службу отдельно из архива того же выпуска. [Инструкция для настольного приложения](desktop-app.md#установка).

На Mac с Apple silicon закройте приложение, откройте PKG и подтвердите установку от имени администратора. Если раньше вы перенесли приложение из DMG, его можно оставить в «Программах». Установщик заменит его и запустит службу. У PKG нет подписи Developer ID Installer и нотариального заверения Apple. Если macOS блокирует установку, проверьте источник и контрольную сумму файла. [Как macOS проверяет программы и установщики](https://support.apple.com/ru-ru/102445).

Перед распаковкой сверьте контрольную сумму. На Linux, в папке со скачанными файлами:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

Должно быть `OK` напротив скачанного архива. На Windows посчитайте сумму и сравните её со строкой из `SHA256SUMS` глазами:

```powershell
Get-FileHash .\alpha-vX.Y.Z-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

Сумма ловит повреждённую загрузку и архив, подменённый по дороге или на зеркале. От подмены самого релиза на GitHub она не защищает: `SHA256SUMS` лежит там же, рядом с архивами. Цифровая подпись есть только у APK для Android, её [можно проверить](android.md#установка-из-релиза).

Установка на Linux:

```bash
tar -xzf alpha-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 0755 alpha-vX.Y.Z-x86_64-unknown-linux-gnu/alpha /usr/local/bin/alpha
alpha --version
```

Linux-сборка делается на Ubuntu 22.04, поэтому ей нужна библиотека glibc не старее той, что в Ubuntu 22.04. На более старых системах (например Debian 11 или Ubuntu 20.04) она может не запуститься; там соберите программу из исходников. Установка на Windows описана на странице [Windows](windows.md).

## Сборка из исходников

### Что нужно

- **Rust через rustup.** Версия компилятора закреплена в файле `rust-toolchain.toml` (сейчас 1.100.1), и rustup сам скачает её при первой команде `cargo` в папке проекта. Ставить нужную версию руками не надо.
- **Git**, чтобы скачать исходники.
- **Компилятор C и компоновщик.** Он нужен Rust для сборки и некоторым зависимостям (например `ring`). На Debian и Ubuntu это пакет `build-essential`, на Fedora `gcc`, на macOS Xcode Command Line Tools (`xcode-select --install`). На Windows rustup при установке предлагает поставить Visual Studio Build Tools с компонентом C++: согласитесь.

На Debian или Ubuntu всё сразу:

```bash
sudo apt install build-essential git curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

После установки rustup откройте новый терминал или выполните `source "$HOME/.cargo/env"`, чтобы `cargo` появился в `PATH`.

### Сборка

```bash
git clone https://github.com/Asofwar/Protocol-alpha.git
cd Protocol-alpha
cargo build --release --locked --bin alpha
```

`--locked` берёт версии зависимостей ровно из `Cargo.lock`, как релизная сборка. Готовый файл: `target/release/alpha` (`target\release\alpha.exe` на Windows).

Не задавайте переменную окружения `RUSTFLAGS` при сборке. Она целиком заменяет флаги из `.cargo/config.toml`, а там выбран более быстрый для пакетов туннеля вариант Poly1305 ([Производительность](benchmarks.md)). Сборка с `RUSTFLAGS` работает правильно, но медленнее, а `alpha.exe` из такой сборки требует установленный Visual C++ Redistributable. Релизный workflow по той же причине отказывается собирать, если `RUSTFLAGS` задана.

### Установка собранного файла

На Linux и macOS:

```bash
sudo install -m 0755 target/release/alpha /usr/local/bin/alpha
alpha --version
```

Ответ вида `alpha 0.1.5` значит, что всё на месте. Путь `/usr/local/bin/alpha` используют примеры в документации и юнит systemd из [Настройки сервера](server-setup.md).

Бинарник можно собрать на одной машине и скопировать на другую той же архитектуры. Это удобно, если сервер маленький и сборка на нём идёт долго. Учтите, что машине-получателю нужна glibc не старее, чем на машине сборки.

На Windows скопируйте `target\release\alpha.exe` в папку программы, например `C:\alpha`, и положите рядом `wintun.dll` ([Windows](windows.md)). Visual C++ Redistributable на компьютере, где программа будет работать, не нужен.

## Что нужно для работы

### Linux

- Ядро с поддержкой TUN (устройство `/dev/net/tun`). Оно есть в любом обычном дистрибутиве. В контейнерах (LXC, Docker, OpenVZ) устройство иногда приходится пробрасывать отдельно.
- Пакет `iproute2`, то есть команда `ip`: через неё `alpha up` назначает адреса и маршруты.
- Права root для `alpha up` и `alpha down`. Программа создаёт интерфейс TUN, вызывает `ip`, пишет PID-файл в `/run` и читает ключи с правами `0600`. Юнит systemd из [Настройки сервера](server-setup.md) запускает её от root, но оставляет процессу только возможности `CAP_NET_ADMIN` и `CAP_NET_RAW` (и `CAP_NET_BIND_SERVICE`, если транспорт HTTPS слушает порт 443).
- На сервере дополнительно `nftables` или `iptables` для NAT ([Настройка сервера](server-setup.md)).

Командам `genkey`, `pubkey`, `genpsk`, `genpqkey`, `pqpubkey`, `check-config` и `diagnose` root не нужен, но `check-config` и `diagnose` читают файлы ключей, поэтому для ключей в `/etc/alpha` их тоже запускают через `sudo`.

### Windows

- Windows 10 или 11, x86_64.
- Библиотека `wintun.dll` рядом с `alpha.exe` или в `C:\Windows\System32`.
- PowerShell или командная строка, запущенные от имени администратора, для `alpha up`.

Подробности: [Windows](windows.md).

### macOS

- Права root: `sudo alpha up`. Интерфейс `utun` есть в системе, ставить драйвер не нужно.
- Адреса и маршруты программа настраивает системными командами `ifconfig` и `route`.

Подробности: [macOS](macos.md).

## Обновление

1. Получите новую версию: скачайте релиз или обновите исходники (`git pull`) и соберите заново.
2. Замените файл: `sudo install -m 0755 target/release/alpha /usr/local/bin/alpha`. Запущенный туннель продолжает работать на старой версии.
3. Проверьте конфиги новой версией: `sudo alpha check-config /etc/alpha/server.toml`. Ключи и конфиги между версиями переносить не нужно.
4. Перезапустите туннель, например `sudo systemctl restart alpha@server`. Клиенты переподключатся сами (подробнее в [Настройке сервера](server-setup.md)).

Перед обновлением загляните в историю изменений [SPEC.md](../SPEC.md) (раздел 11). Если там сказано о несовместимости на проводе, обновляйте сервер и всех клиентов вместе.

На Windows остановите туннель (Ctrl+C или задачу в Планировщике), замените `alpha.exe` и запустите снова.

## Удаление

### Linux

Сначала сохраните ключи, если они ещё понадобятся ([резервные копии](server-setup.md)). Затем:

```bash
# служба systemd, если вы её ставили
sudo systemctl disable --now alpha@server
sudo rm /etc/systemd/system/alpha@.service
sudo rm -rf /etc/systemd/system/alpha@server.service.d
sudo systemctl daemon-reload

# программа
sudo rm /usr/local/bin/alpha

# правила NAT и пересылка на сервере
sudo nft delete table inet alpha
sudo rm /etc/sysctl.d/99-alpha.conf
sudo sysctl -w net.ipv4.ip_forward=0   # только если пересылка больше ничему не нужна

# ключи и конфиги
sudo rm -rf /etc/alpha
```

Имена `alpha@server`, `alpha.nft` и `99-alpha.conf` взяты из примеров [Настройки сервера](server-setup.md); если вы называли файлы иначе, подставьте свои.

### Windows

Остановите туннель, удалите задачу Планировщика, если она есть, и папку программы вместе с ключами. Команды: [Windows](windows.md), раздел «Удаление».

### macOS

Остановите туннель (Ctrl+C или `sudo alpha down`), сохраните ключи, если они ещё понадобятся, и удалите программу и папку с ключами: `sudo rm /usr/local/bin/alpha` и `sudo rm -rf /etc/alpha`.

## См. также

- [Быстрый старт](quickstart.md)
- [Настройка сервера](server-setup.md)
- [Клиент на Linux](linux-client.md)
- [Windows](windows.md)
- [Приложение для Android](android.md#7-приложение-app)
- [Приложение для iPhone](ios.md)
- [Команды `alpha`](cli.md)
- [Для разработчиков](development.md)
