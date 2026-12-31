# MikroTik с RouterOS на ARM64

| Роль | Файл для импорта | Конфигурация в контейнере |
|---|---|---|
| Клиент | `alpha-client-arm64.tar` | `/etc/alpha/client.toml` |
| Сервер | `alpha-server-arm64.tar` | `/etc/alpha/server.toml` |

Проверьте архитектуру в `/system/resource/print`. Понадобятся RouterOS 7 с пакетом `container` той же версии, разрешение на контейнеры в `device-mode`, доступ к TUN и место для распаковки. Порядок включения и импорта описан в [руководстве MikroTik](https://manual.mikrotik.com/docs/containers/). Включение контейнеров может потребовать физического доступа к устройству.

## Запуск

Проверьте обратный маршрут от сервера до клиента. Например, в общей сети `10.77.0.0/24` серверу подойдёт адрес `10.77.0.1/24`, а клиенту — `10.77.0.2/32`. У этого клиента в конфигурации сервера укажите `allowed_ips = ["10.77.0.2/32"]`. Если на сервере задан адрес с префиксом `/32`, отдельно проверьте, что маршрут к клиенту проходит через `alpha0` внутри контейнера. Иначе туннель может принять запрос, но ответ до клиента не дойдёт.

1. Выберите образ для своей роли. Для образа из выпуска на GitHub [проверьте подпись и сам файл](routers.md#проверка-до-установки) до загрузки на роутер. Распаковывать сам TAR на компьютере не нужно.
2. Подготовьте каталог с конфигурацией в формате Linux CLI. Укажите файлы ключей и сертификатов по путям внутри контейнера. Проверьте права доступа. Не копируйте на клиент закрытые ключи сервера. Для проверки файла используйте `alpha check-config client.toml` или `alpha check-config server.toml`.
3. Создайте отдельный VETH со свободной подсетью и шлюзом на RouterOS. Укажите имя TAR в поле `file`, свой VETH в `interface` и отдельную пустую папку на диске в `root-dir`. Подключите каталог с настройками в `/etc/alpha` только для чтения. Оставьте `cmd` и `entrypoint` пустыми. Дождитесь завершения распаковки.
4. Проверьте доступ к другой стороне. Клиенту нужен маршрут до сервера. Для сервера разрешите вход только на порт из конфигурации и при необходимости настройте проброс до VETH. Убедитесь, что остальная сеть контейнера закрыта для внешних подключений.
5. Запустите контейнер и проверьте журнал. При старте Alpha проверяет конфигурацию и создаёт `alpha0` внутри контейнера. При ошибке проверки в журнал попадает имя файла без содержимого. Для двух ролей на одном устройстве нужны отдельные VETH, каталоги конфигурации и корневые каталоги.

По умолчанию контейнер работает только с собственным трафиком. Чтобы маршрутизировать пакеты других устройств, укажите переменную контейнера `ALPHA_FORWARD` со значением `ipv4`, `ipv6` или `dual`. Добавьте на RouterOS маршрут только к нужной подсети через адрес контейнера и проверьте обратный путь. Переменная не меняет настройки самого RouterOS. Не используйте сетевое пространство имён хоста.

Для отката остановите новый контейнер, верните прежнюю привязку профиля и запустите сохранённый экземпляр. До проверки соединения оставьте автоматический запуск выключенным.

## Локальная сборка

Запустите из корня чистого репозитория в Linux x86-64. Нужны Docker Buildx, Python 3, GNU binutils, кросс-компилятор AArch64, QEMU user и версия Rust из `rust-toolchain.toml`. Укажите путь к GCC из распакованного инструментария musl для ARM64.

```sh
set -eu
: "${OPENWRT_TOOLCHAIN:?Set the path to the extracted mediatek/filogic toolchain}"
export STAGING_DIR="$OPENWRT_TOOLCHAIN"
set -- "$STAGING_DIR"/toolchain-*/bin/aarch64-openwrt-linux-musl-gcc
test "$#" = 1 && test -x "$1"
export CC_aarch64_unknown_linux_musl="$1"
export AR_aarch64_unknown_linux_musl="${1%gcc}ar"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$1"
export CARGO_PROFILE_RELEASE_STRIP=symbols
rustup target add aarch64-unknown-linux-musl
cargo build --release --locked -p alpha-cli --bin alpha --target aarch64-unknown-linux-musl
sh routeros/build.sh target/aarch64-unknown-linux-musl/release/alpha target/routeros
(cd target/routeros && sha256sum -c SHA256SUMS)
```

Если Buildx сообщает `Docker exporter is not supported for the docker driver`, повторите упаковку с отдельным сборщиком. Команды ниже используют уже собранный бинарный файл и удаляют временный сборщик при выходе.

```sh
(
    set -eu
    builder=$(docker buildx create --driver docker-container --bootstrap)
    trap 'docker buildx rm "$builder"' EXIT
    BUILDX_BUILDER="$builder" sh routeros/build.sh target/aarch64-unknown-linux-musl/release/alpha target/routeros
    (cd target/routeros && sha256sum -c SHA256SUMS)
)
```

Если в системе есть только `qemu-aarch64`, перед сборкой задайте `export QEMU_AARCH64=qemu-aarch64`. Скрипт запускает переданный бинарный файл для проверки версии. Используйте только свою сборку. Каталог результата должен быть новым.

Docker получает только бинарный файл, скрипт запуска, Dockerfile и лицензии. Проверка читает оба архива без распаковки на диск, сверяет роль, версию, ревизию и SHA-256 бинарного файла, ищет случайно вложенные профили и ключи. Сборка завершается ошибкой при несовпадении.

Тесты проверяют образы, упаковку и скрипт запуска. Для них не нужны Docker, сеть, QEMU и права root. Они же выполняются в CI.

```sh
python3 -B -m unittest discover -s routeros/tests
```
