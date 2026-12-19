# Установка и запуск клиента Protocol Alpha на Windows

## 1. Установка `wintun.dll`

Windows-клиент использует драйвер **Wintun** (через `tun-rs`).

1. Скачайте официальный архив Wintun с https://www.wintun.net/.
2. Распакуйте `bin/amd64/wintun.dll` (для x86_64) рядом с `alpha.exe` (либо в `C:\Windows\System32\`).
3. Проверьте цифровую подпись файла (подписан WireGuard LLC).

## 2. Генерация ключей

Откройте PowerShell:

```powershell
mkdir C:\alpha
.\alpha.exe genkey --output C:\alpha\client.key
Get-Content C:\alpha\client.key | .\alpha.exe pubkey | Set-Content C:\alpha\client.pub
```

> На Windows убедитесь, что права NTFS на `C:\alpha\client.key` ограничены только вашим пользователем/администратором (`icacls`).

## 3. Конфигурация клиента

Пример `C:\alpha\client.toml`:

```toml
[interface]
private_key_file = "C:\\alpha\\client.key"
address = ["10.77.0.2/32"]
mtu = 1380
padding = "bucket"

[[peer]]
public_key = "<server_pub_base64>"
psk_file = "C:\\alpha\\client.psk"
allowed_ips = ["0.0.0.0/0"]
endpoint = "203.0.113.10:51820"
keepalive = 25
```

### HTTPS-транспорт

Если UDP в сети режут, клиент может работать через настоящий HTTPS (TLS 1.3 + WebSocket, SPEC §12). Сервер HTTPS работает на Linux, клиент на Windows поддерживает те же настройки, что и на Linux:

```toml
[[peer]]
# ...
endpoint = "203.0.113.10:51820"
https_endpoint = "vpn.example.com"     # порт по умолчанию 443
# transport = "auto"                   # по умолчанию при endpoint + https_endpoint
# https_ca_file = "C:\\alpha\\ca.pem"   # свой УЦ, если сертификат не публичный
```

В режиме `auto` клиент начинает с UDP, после двух неотвеченных рукопожатий переходит на HTTPS и раз в 5 минут проверяет, не заработал ли UDP снова. `transport = "https"` использует только HTTPS. Имя `https_endpoint` разрешается один раз при запуске, и маршрут до этих адресов идёт мимо туннеля.

Проверка конфига:

```powershell
.\alpha.exe check-config C:\alpha\client.toml
```

## 4. Запуск и остановка

Запустите PowerShell **от имени администратора**:

```powershell
.\alpha.exe up C:\alpha\client.toml --interface alpha0
```

Для остановки и очистки маршрутов нажмите `Ctrl+C`.

## 5. Сборка и тестирование в CI

Для проверки сборки и unit-тестов на Windows в `.github/workflows/ci.yml` рекомендуется добавить задачу на `windows-latest` (`cargo clippy --workspace --all-targets -- -D warnings` и `cargo test --workspace`).
