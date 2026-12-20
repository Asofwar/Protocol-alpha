# Ядро Protocol Alpha для Android

Crate `crates/alpha-android` собирается в библиотеку `libalpha_android.so`. Её загружает модуль `:tunnel` приложений (`apps/tunnel`, ROADMAP T-16.4), объект `io.github.asofwar.protocolalpha.tunnel.NativeBridge` объявляет функции JNI из этого документа. Своего протокольного кода в crate нет: туннель это переносимый клиентский цикл `alpha_cli::client` (ROADMAP T-15) на `alpha-core`, TUN это дескриптор из `VpnService.Builder.establish()`.

## 1. Профиль

Профиль для импорта в приложение (файлом или QR-кодом) это конфиг клиента `alpha-cli` (см. [windows.md](windows.md) и [server-setup.md](server-setup.md)) с двумя отличиями:

- ключи записаны внутри в base64: `private_key` вместо `private_key_file`, `psk` вместо `psk_file` и `pq_private_key` вместо `pq_private_key_file`. Это исключение из правила T-06 «ключи только в файлах»: на телефоне нет файла ключа, на который можно сослаться;
- есть настройки Android: `dns`, `included_apps`, `excluded_apps`.

```toml
[interface]
private_key = "<приватный ключ устройства, base64>"
pq_private_key = "<зерно ML-KEM-768 устройства, 64 байта в base64>"  # необязательно
address = ["10.77.0.2/32", "fd77::2/128"]
dns = ["1.1.1.1", "2606:4700:4700::1111"]   # необязательно
mtu = 1380                                  # необязательно, по умолчанию 1380
padding = "bucket"                          # none | bucket | random, по умолчанию bucket
excluded_apps = ["com.example.bank"]        # необязательно

[[peer]]
public_key = "<публичный ключ сервера, base64>"
pq_public_key = "<открытый ключ ML-KEM-768 сервера, 1184 байта в base64>"  # необязательно
psk = "<общий ключ, base64>"                # необязательно
endpoint = "203.0.113.10:51820"
https_endpoint = "vpn.example.com:8443"     # необязательно
https_path = "/own-secret-path"             # необязательно
transport = "auto"                          # udp | https | auto
allowed_ips = ["0.0.0.0/0", "::/0"]
keepalive = 25                              # секунды, по умолчанию 25
```

Правила проверки:

- Действуют все правила `alpha check-config`: непустые `address` и `allowed_ips`, MTU от 576 до 65477 (с транспортом HTTPS до 2018), порт `endpoint` не 0, правила `https_endpoint`, `https_path` и `transport` (SPEC §12.8) и остальные.
- Ровно одна секция `[[peer]]`: сервер. У неё должен быть `endpoint` или `https_endpoint`. Её `public_key` не может совпадать с публичным ключом устройства.
- Ключи `private_key` и `psk` это ровно 32 байта в base64. `pq_private_key` это ровно 64 байта в base64 (зерно `d || z`, SPEC §3), `pq_public_key` ровно 1184 байта в base64 и проходит проверку модуля FIPS 203 (SPEC §3).
- `pq_public_key` без `pq_private_key` отклоняется: с ключом ML-KEM только на одной стороне рукопожатие никогда не проходит. `pq_private_key` без `pq_public_key` допустим, рукопожатие тогда v0.1. `pq_public_key` не может совпадать с открытым ключом ML-KEM самого устройства.
- Серверных полей нет: `listen_port` и `[https]` отклоняются, как и любое неизвестное поле. `https_ca_file` тоже нет: на телефоне нет файла с УЦ, сервер HTTPS должен иметь публичный сертификат.
- `included_apps` (туннель только для этих приложений) и `excluded_apps` (все, кроме этих) нельзя задать вместе. Элемент списка это имя пакета Android: не меньше двух сегментов через точку, каждый начинается с латинской буквы и состоит из латинских букв, цифр и `_`.

Ограничения:

| Что | Предел |
|---|---|
| Длина профиля TOML и JSON-представления | 64 КиБ |
| Серверов DNS в `dns` | 16 |
| Элементов в `included_apps` или `excluded_apps` | 1024 |
| Длина имени пакета | 255 байт |

Сообщение об ошибке называет поле и никогда не содержит ключ: значения в кавычках из сообщений разборщиков TOML и JSON вырезаются (CLAUDE.md §6.6).

### Постквантовые ключи

Ключи ML-KEM-768 дают приложению то же постквантовое рукопожатие v0.2 (SPEC §4.7), что у `alpha up` (ROADMAP T-18, T-21). Протокол при этом не меняется.

- Если в профиле есть и `pq_private_key`, и `pq_public_key` сервера, рукопожатие всегда v0.2 и никогда не откатывается на v0.1, в том числе при повторах и при переходе на HTTPS (SPEC §4.7.4).
- Без `pq_public_key` сервера рукопожатие v0.1, как у CLI без ключа ML-KEM. Зерно устройства в профиле при этом может уже быть: оно ждёт, пока сервер получит свой ключ ML-KEM.
- Сервер со своей стороны должен знать открытый ключ ML-KEM устройства (`pqPublicKeyOf`, то же, что `alpha pqpubkey`): он записывается в `pq_public_key` секции `[[peer]]` этого устройства в конфиге сервера. Сервер, который знает этот ключ, молча отклоняет рукопожатие v0.1 от устройства (защита от отката), поэтому ключ сервера в профиле и ключ устройства на сервере добавляются вместе.
- Открытый ключ ML-KEM в base64 занимает 1580 символов, зерно 88. Профиль с ключами ML-KEM весит около 2–2,5 КБ вместо примерно 0,5 КБ. В QR-код он помещается (до 2953 байт в версии 40 с уровнем коррекции L), но код получается плотным, и сканировать его с экрана труднее.

### JSON-представление

Через JNI профиль ходит без секретных ключей, как JSON. Секретные ключи (`private_key`, `psk`, `pq_private_key`) идут отдельными массивами байтов, чтобы обе стороны могли их стереть. Поля те же, что в TOML, но `address` называется `addresses`, а секция сервера это объект `peer`; открытые ключи сервера `public_key` и `pq_public_key` лежат в нём. Необязательное поле можно опустить или записать как `null`; списки `dns`, `included_apps`, `excluded_apps` можно опустить. JSON без поля `pq_public_key`, записанный до T-21, тоже читается. `parseProfile` пишет все поля:

```json
{
  "addresses": ["10.77.0.2/32"],
  "dns": ["1.1.1.1"],
  "mtu": null,
  "padding": null,
  "included_apps": [],
  "excluded_apps": ["com.example.bank"],
  "peer": {
    "public_key": "<base64>",
    "pq_public_key": null,
    "endpoint": "203.0.113.10:51820",
    "https_endpoint": null,
    "https_path": null,
    "transport": null,
    "allowed_ips": ["0.0.0.0/0"],
    "keepalive": null
  }
}
```

Неизвестные поля отклоняются. Секретных ключей в этом JSON нет и быть не может.

## 2. Функции JNI

Все функции объявлены в `object NativeBridge` как `@JvmStatic external fun`:

```kotlin
object NativeBridge {
    @JvmStatic external fun generatePrivateKey(): ByteArray
    @JvmStatic external fun publicKeyOf(privateKey: ByteArray): String
    @JvmStatic external fun generatePqPrivateKey(): ByteArray
    @JvmStatic external fun pqPublicKeyOf(pqPrivateKey: ByteArray): String
    @JvmStatic external fun parseProfile(toml: String): Array<Any?>
    @JvmStatic external fun toToml(json: String, privateKey: ByteArray, psk: ByteArray?, pqPrivateKey: ByteArray?): String

    @JvmStatic external fun startTunnel(fd: Int, profileJson: String, privateKey: ByteArray, psk: ByteArray?, pqPrivateKey: ByteArray?): Long
    @JvmStatic external fun stopTunnel(handle: Long)
    @JvmStatic external fun tunnelStats(handle: Long): String?
    @JvmStatic external fun nextEvent(handle: Long, timeoutMs: Long): String?
}
```

### Ключи и профиль

- `generatePrivateKey()`: новый приватный ключ X25519 из системного CSPRNG, 32 байта.
- `publicKeyOf(privateKey)`: публичный ключ в base64, как у `alpha pubkey`. Ключ не из 32 байт даёт `IllegalArgumentException`.
- `generatePqPrivateKey()`: новое зерно ключа ML-KEM-768 из системного CSPRNG, 64 байта.
- `pqPublicKeyOf(pqPrivateKey)`: открытый ключ ML-KEM-768 (1184 байта) в base64, как у `alpha pqpubkey`; его вписывают в конфиг сервера. Зерно не из 64 байт даёт `IllegalArgumentException`.
- `parseProfile(toml)`: проверяет профиль и возвращает массив из четырёх элементов `[json: String, privateKey: ByteArray, psk: ByteArray?, pqPrivateKey: ByteArray?]`; `pqPrivateKey` это зерно ML-KEM или `null`, если в профиле его нет.
- `toToml(json, privateKey, psk, pqPrivateKey)`: проверяет профиль и записывает его в формате импорта, с ключами (экспорт, QR-код).

### Туннель

- `startTunnel(fd, profileJson, privateKey, psk, pqPrivateKey)`: проверяет профиль и запускает туннель, возвращает его номер (`handle`, 1 и больше; номера не используются повторно). С `pqPrivateKey` и `pq_public_key` сервера в профиле рукопожатие v0.2, без `pq_public_key` сервера v0.1 (раздел 1).
  - `fd` это дескриптор из `ParcelFileDescriptor.detachFd()`. С момента вызова им владеет Rust, **что бы ни случилось**: если функция бросила исключение, дескриптор уже закрыт; если туннель запущен, дескриптор закрывается, когда туннель заканчивается (после `stopTunnel` или сам, с ошибкой). Kotlin больше не трогает и не закрывает этот номер.
  - Всё, что может не получиться, проверяется до запуска потока туннеля: профиль, ключи, дескриптор, разрешение имени `https_endpoint` (один раз при запуске, как у `alpha up`).
  - Ошибки: неверный профиль, ключ или отрицательный `fd` дают `IllegalArgumentException`; туннель, который не удалось поднять (дескриптор не годится, имя сервера не разрешилось), даёт `java.io.IOException`; не на Android (Windows, где нет дескрипторов) `UnsupportedOperationException`; сбой JNI или паника `RuntimeException`.
- `stopTunnel(handle)`: останавливает туннель и **ждёт**, пока его поток закончится и дескриптор закроется (обычно миллисекунды, не больше пары секунд с HTTPS). Номер после этого неизвестен. Для неизвестного номера ничего не делает, повторный вызов безопасен. Номер туннеля, который закончился сам, тоже освобождается этим вызовом.
- `tunnelStats(handle)`: счётчики в JSON или `null` для неизвестного номера.
- `nextEvent(handle, timeoutMs)`: **ждёт** до `timeoutMs` миллисекунд (отрицательное значение значит «не ждать») и возвращает одно событие в JSON. `null` означает: время вышло, номер неизвестен или последнее событие `stopped` уже выдано (тогда `null` возвращается сразу).

### Потоки

Функции туннеля блокируют поток: `startTunnel` может разрешать имя сервера, `stopTunnel` ждёт поток туннеля, `nextEvent` ждёт событие. Вызывайте их из фоновых потоков (`Dispatchers.IO`), не из главного. Каждый туннель работает в своём потоке со своим рантаймом `tokio` (таймеры и HTTPS), а пакеты идут по потокам цикла `run_threaded`; Java получает только номер, указателей через JNI не передаётся. Паника в Rust не уходит в JVM: в функции JNI она становится `RuntimeException`, в туннеле событием `stopped` с ошибкой, которая начинается с `"internal error"` (текст самой паники не передаётся).

Типичный цикл событий в `:tunnel`:

```kotlin
while (true) {
    val json = NativeBridge.nextEvent(handle, 1000) ?: if (stopping) break else continue
    val event = parse(json)
    publish(event)
    if (event.type == "stopped") break
}
```

После `stopTunnel` номер удалён: вызов `nextEvent`, который уже ждал, может вернуть оставшиеся события (в том числе `stopped`), следующие вернут `null`. Тот, кто сам вызвал `stopTunnel`, знает об остановке по возврату из него.

### События

| Событие | JSON |
|---|---|
| Нет сеанса с сервером (при запуске или после потери связи) | `{"type":"connecting"}` |
| Сеанс установлен | `{"type":"up","transport":"udp"}` (или `"https"`) |
| Сеанс перешёл на другой транспорт (SPEC §12.8) | `{"type":"transport_changed","from":"udp","to":"https"}` |
| Рукопожатие отправило Init номер `attempt` (2 и больше) без ответа | `{"type":"handshake_retry","attempt":2}` |
| Туннель остановлен | `{"type":"stopped","error":null}` или `{"type":"stopped","error":"TUN device failed: ..."}` |

`stopped` всегда последнее событие. `error` равен `null` после `stopTunnel` и содержит причину, если туннель закончился сам. Очередь событий держит до 64 событий; если приложение не успевает их забирать, теряются самые старые, но `stopped` доставляется всегда. Порядок полей в JSON не определён.

### Счётчики

```json
{"rx_bytes":1234,"tx_bytes":5678,"last_handshake_ms":1766188800000,"transport":"udp","endpoint":"udp://203.0.113.10:51820"}
```

- `rx_bytes`, `tx_bytes`: байты IP-пакетов, принятых из туннеля и отправленных в него.
- `last_handshake_ms`: время последнего завершённого рукопожатия, миллисекунды Unix (с точностью до секунды), или `null`.
- `transport`: `"udp"`, `"https"` или `null` без сеанса.
- `endpoint`: текущий адрес сервера (`udp://ip:port` или `https://ip:port`) или `null`.

## 3. Ключи

- Секретные ключи (ключ X25519, PSK, зерно ML-KEM) пересекают JNI только как `byte[]`. Rust сразу копирует их в буферы `Zeroizing`, которые стираются при освобождении, и дальше хранит в типах `alpha-core` с `ZeroizeOnDrop` (`PqSeed`, `PqStaticKeyPair` для ML-KEM). После запуска туннеля копия ключей в Rust есть только внутри его состояния; она стирается, когда туннель заканчивается.
- Kotlin стирает свои массивы сразу после вызова (`privateKey.fill(0)`, `psk?.fill(0)`, `pqPrivateKey?.fill(0)`), в том числе если вызов бросил исключение (`try`/`finally`).
- Профиль TOML с ключами (`parseProfile`, `toToml`) тоже копируется в стираемую строку. Строки Java стереть нельзя, поэтому приложение держит текст профиля в памяти как можно меньше.
- Ключи, PSK и содержимое пакетов не попадают в сообщения об ошибках, события и счётчики (CLAUDE.md §6.6).
- Хранение ключей на устройстве (Android Keystore) делает приложение, не ядро.

## 4. Маршрутизация собственного трафика

Сокеты UDP и HTTPS ядра открываются в процессе приложения. Чтобы они не уходили в петлю через собственный TUN, модуль `:tunnel` исключает своё приложение из VPN: `VpnService.Builder.addDisallowedApplication(packageName)`. Тогда `protect()` для каждого сокета не нужен, и ядру не надо звать Java.

В режиме `included_apps` Android не разрешает смешивать `addAllowedApplication` и `addDisallowedApplication`; там приложение и так вне туннеля, если его нет в списке. Поэтому собственное имя пакета не должно стоять в `included_apps`: это проверяет `:tunnel`, ядро имени пакета не знает.

## 5. Сборка `.so`

Нужны Android NDK и [`cargo-ndk`](https://github.com/bbqsrc/cargo-ndk):

```bash
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk --version 4.1.2 --locked
export ANDROID_NDK_HOME=/путь/к/ndk
cargo ndk -t arm64-v8a -t x86_64 -o apps/tunnel/build/rustJniLibs build --release -p alpha-android
```

`-o` раскладывает библиотеки по каталогам ABI (`arm64-v8a/libalpha_android.so`, `x86_64/libalpha_android.so`). Модуль `:tunnel` берёт их из `apps/tunnel/build/rustJniLibs/` (каталог сборки, в git не попадает). Без них модуль собирается, но в нём нет нативного кода, и `NativeBridge` упадёт при загрузке. В CI это делает job `apps`: сначала `.so` для обеих ABI, потом `./gradlew build`, потом проверка, что библиотеки попали в AAR.

На хосте (Linux, macOS) crate собирается и тестируется обычным `cargo test -p alpha-android`: тесты поднимают клиент и сервер на петле, в том числе с рукопожатием v0.2 и с отказом сервера от v0.1 для постквантового устройства, вместо дескриптора TUN используется пара `UnixDatagram` (по пакету на чтение и запись, без заголовка, как у `VpnService`). Разбор и проверка профиля лежат в `alpha_cli::profile` (`crates/alpha-cli/src/profile.rs`), их же использует служба `alpha service` для компьютеров (T-20); `alpha-android` реэкспортирует модуль как `alpha_android::profile`. Fuzz-цель разборщиков профиля: `fuzz/fuzz_targets/app_profile.rs`.

## 6. Модуль `:tunnel` для приложения

`apps/tunnel` это Android library поверх этого crate. Интерфейс для GUI (T-20) лежит в `:tunnel-api`, `:tunnel` его реализует:

- `AndroidTunnelBackend(context)` реализует `TunnelBackend`: `state`, `start(profile)`, `stop()`, `stats()`. Перед первым `start` приложение спрашивает согласие пользователя на VPN: `consentIntent()` возвращает `Intent` из `VpnService.prepare()` или `null`, если согласие уже есть.
- `NativeProfileCodec` реализует `ProfileCodec`: ключи, разбор и запись профиля через JNI.
- `AlphaTunnel.configure(provider, notification)` приложение вызывает один раз при старте. `ProfileProvider.profileForSystemStart()` отдаёт профиль, когда туннель запускает сама система (Always-on VPN, загрузка). `NotificationConfig` задаёт действие по нажатию на уведомление и кнопку «Отключить»; текст «Подключено: <имя>» сервис пишет сам.

`AlphaVpnService` это foreground service с типом `systemExempted` (так Android разрешает VPN-приложениям, у которых пользователь принял `VpnService.prepare`). Профиль с ключами передаётся сервису внутри процесса, не через `Intent`: дополнительные данные `Intent` проходят через system_server. Массивы ключей обнуляются после каждого вызова JNI. Когда ядро присылает `stopped`, сервис вызывает `stopTunnel`, чтобы освободить номер туннеля, и уходит из foreground.

Модуль на AGP 9 со встроенным Kotlin (плагин `kotlin-android` не подключается), `compileSdk 37`, `minSdk 26`. Локально без Android SDK он не собирается; чистая логика (JSON профиля, событий и счётчиков, разбиение приложений) покрыта тестами JVM в `apps/tunnel/src/test`.

## 7. Приложение `:app`

`apps/app` это приложение для Android (ROADMAP T-20.3): общие экраны `:ui` поверх туннеля `:tunnel`. Идентификатор `io.github.asofwar.protocolalpha`, Android 8.0 и новее (`minSdk 26`), `targetSdk 37`.

### Что уже работает

- Список туннелей с переключателем, состояние и счётчики, создание и правка профиля, удаление.
- Импорт профиля из файла (системный выбор файла, `ACTION_OPEN_DOCUMENT`) и из буфера обмена. Файл длиннее 64 КиБ (предел ядра, §1) или не в UTF-8 отклоняется до разбора, с сообщением.
- Экспорт профиля в файл (`ACTION_CREATE_DOCUMENT`). В файле приватный ключ, приложение предупреждает об этом перед сохранением.
- Раздельное туннелирование по приложениям: список приложений с разрешением `INTERNET`, кроме самого Protocol Alpha.
- Режим «всегда включён» и блокировка без VPN через системные настройки VPN (кнопка в настройках приложения). Когда туннель запускает сама система, приложение отдаёт туннель, запущенный последним, а если его нет, первый в списке. Экран для этого открывать не нужно.
- Имя текущей сети Wi-Fi на экране автовключения. Android показывает его только приложению с точной геолокацией и при включённой геолокации; приложение просит разрешение с этого экрана, а если оно отклонено насовсем, открывает настройки приложения.
- Разрешение на уведомления (Android 13+) приложение просит при первом запуске туннеля: уведомление показывает, что VPN работает, и даёт его отключить. Туннель работает и без него.

### Хранение

- Профили лежат в `noBackupFilesDir/tunnels`: список `tunnels.json` без ключей и по файлу `<id>.profile` на туннель. Файл профиля это TOML из §1, зашифрованный AES-256-GCM ключом из Android Keystore: байт версии `1`, nonce 12 байт, шифртекст с тегом 16 байт; байт версии входит в проверку тега как дополнительные данные. Ключ Keystore не извлекается из устройства, nonce для каждой записи выбирает Keystore. Ключ не требует разблокировки экрана, чтобы «всегда включённый» VPN поднимался и на заблокированном телефоне после перезапуска.
- Настройки лежат в `noBackupFilesDir/settings/settings.json`, без ключей.
- Запись файлов атомарная (`AtomicFile`). Резервное копирование выключено (`allowBackup="false"`), а правила `data_extraction_rules.xml` исключают все данные и из облачной копии, и из переноса на новое устройство (Android 12+).
- Открытый текст профиля в памяти стирается после использования там, где он лежит в массиве байтов (чтение файла, запись экспорта, расшифровка). Строки Java стереть нельзя (см. §3).

### Разрешения

| Разрешение | Зачем |
|---|---|
| `INTERNET`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SYSTEM_EXEMPTED`, `POST_NOTIFICATIONS` | туннель и его уведомление (из `:tunnel`) |
| `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE` | следить за сетью Wi-Fi |
| `ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION` | имя сети Wi-Fi, запрашивается во время работы |
| `QUERY_ALL_PACKAGES` | полный список приложений для раздельного туннелирования |

Почему `QUERY_ALL_PACKAGES`, а не `<queries>`: элемент `<queries>` открывает только приложения с подходящим фильтром интентов, то есть прячет службы и системные компоненты без значка. `VpnService.Builder` проверяет приложения профиля через ту же видимость пакетов, поэтому скрытое приложение из `included_apps` молча осталось бы вне туннеля. Для публикации в Google Play это разрешение придётся обосновать в консоли разработчика; если его не примут, список сузится до `<queries>` с действием `MAIN`.

### Сборка и установка

Нужны JDK 17 или новее и Android SDK с платформой 37.1 (Android Studio ставит её сама). Без `.so` из §5 приложение собирается, но импорт и запуск туннеля падают при загрузке ядра, поэтому сначала соберите библиотеку:

```bash
cargo ndk -t arm64-v8a -t x86_64 -o apps/tunnel/build/rustJniLibs build --release -p alpha-android
cd apps
./gradlew :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Отладочный APK подписан отладочным ключом Android SDK. Релизная сборка (`:app:assembleRelease`) пока без подписи и без R8: сжатие кода включит отдельный PR вместе с подписью и проверкой на устройстве. Правило, которое сохраняет мост JNI при сжатии, уже лежит в `:tunnel` (`consumer-rules.pro`).

Чистая логика приложения (формат зашифрованного файла с тестовым вектором, чтение файла профиля, имена файлов, список приложений, учёт запросов к активности, выбор туннеля для системного запуска) покрыта тестами JVM в `apps/app/src/test`, они идут в `./gradlew build`.

### Чего пока нет

- Сканирования QR-кода камерой (кнопки нет, пока нет сканера).
- Службы автовключения: правила на экране сохраняются, но туннель по ним ещё не включается и не выключается. Для неё понадобится и фоновый доступ к геолокации.
- Запуска при загрузке (переключатель скрыт; «всегда включённый» VPN уже поднимается после перезагрузки) и плитки в быстрых настройках.
- `FLAG_SECURE`: экранов, которые показывают приватный ключ, пока нет; он появится с показом профиля QR-кодом.
