# Настройка сервера Protocol Alpha (Linux)

Программа `alpha up` не включает пересылку пакетов и NAT автоматически — это настраивается администратором явно.

## 1. Генерация ключей

На сервере:

```bash
sudo mkdir -p /etc/alpha
sudo alpha genkey --output /etc/alpha/server.key
sudo cat /etc/alpha/server.key | alpha pubkey | sudo tee /etc/alpha/server.pub
```

Для каждого клиента (необязательно, но рекомендуется для постквантовой аутентификации):

```bash
sudo alpha genpsk --output /etc/alpha/client1.psk
```

Файлы ключей создаются с правами `0600`.

## 2. Конфигурация

Пример `/etc/alpha/server.toml`:

```toml
[interface]
private_key_file = "/etc/alpha/server.key"
listen_port = 51820
address = ["10.77.0.1/24"]
mtu = 1380
padding = "bucket"

[[peer]]
public_key = "<client1_pub_base64>"
psk_file = "/etc/alpha/client1.psk"
allowed_ips = ["10.77.0.2/32"]
keepalive = 25
```

Проверка:

```bash
sudo alpha check-config /etc/alpha/server.toml
```

## 3. Включение пересылки (sysctl)

Создайте `/etc/sysctl.d/99-alpha.conf`:

```ini
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
```

Применение:

```bash
sudo sysctl --system
```

## 4. Правила `nftables` (NAT и forwarding)

Замените `eth0` на имя внешнего интерфейса:

```nft
table inet alpha_nat {
    chain forward {
        type filter hook forward priority 0; policy accept;
        iifname "alpha0" oifname "eth0" accept
        iifname "eth0" oifname "alpha0" ct state established,related accept
        iifname "alpha0" oifname "alpha0" accept
    }

    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        oifname "eth0" ip saddr 10.77.0.0/24 masquerade
    }
}
```

Сохраните в `/etc/nftables.conf` и примените:

```bash
sudo nft -f /etc/nftables.conf
```

## 5. Запуск и остановка

```bash
sudo alpha up /etc/alpha/server.toml
# В другом терминале:
sudo alpha down
```
