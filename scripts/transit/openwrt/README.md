# Проверка обратного пути на OpenWrt

Служба `alpha-transit` проверяет, что выходной узел отвечает через туннель Alpha.
Она использует готовый клиентский интерфейс netifd с двумя пирами и одним адресом IPv4.
Служба не меняет маршруты, DNS и правила межсетевого экрана.

На роутере нужны два исполняемых файла с правами `0755` и владельцем `root`.

* [alpha-transit](alpha-transit) установите в `/etc/init.d/alpha-transit`.
* Соберите [alpha-probe](../../../crates/alpha-cli/src/bin/alpha-probe/main.rs) для архитектуры роутера и установите в `/usr/lib/alpha-transit/alpha-probe`.

В `/etc/config/alpha_transit` создайте именованную секцию `main`. По умолчанию проверка выключена.

```uci
config probe 'main'
	option enabled '0'
	option interface 'alpha0'
	option client '10.77.98.2'
	option server '192.0.2.1'
```

Замените адреса примера. В `client` укажите IPv4 интерфейса без маски.
В `server` укажите адрес проверки на выходном узле, доступный внутри туннеля.
Имя интерфейса в netifd должно совпадать с именем устройства L3.
Узел должен принимать запросы с UDP-порта 25687 на порт 25689.

После настройки обоих узлов включите проверку.

```sh
uci set alpha_transit.main.enabled='1'
uci commit alpha_transit
/etc/init.d/alpha-transit enable
/etc/init.d/alpha-transit start
/etc/init.d/alpha-transit info
```

Пока интерфейс выключен, procd ждёт события netifd. При подъёме интерфейса
клиент отправляет запрос каждые 4 секунды. Окно ответа составляет 2 секунды.
После ручного изменения профиля выполните `/etc/init.d/alpha-transit reload`.
При ошибке в профиле или несовпадении адреса служба остановит проверку.
Состояние `running` подтверждает только запуск клиента. Получение ответа проверяйте на выходном узле.

Чтобы остановить проверку и убрать её из автозапуска, выполните следующие команды.

```sh
/etc/init.d/alpha-transit stop
/etc/init.d/alpha-transit disable
uci set alpha_transit.main.enabled='0'
uci commit alpha_transit
```

Для локального теста скопируйте оба скрипта в одну папку на OpenWrt
и запустите `sh ./test.sh` из неё. Тест использует штатный `jshn`,
подменяет вызовы ubus и procd и не меняет настройки роутера.
