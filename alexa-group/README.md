# Alexa Group 100–104 — v1.0.0
Изолированный read-only комплект для Debian 13 / Ubuntu 24.04. Не заменяет существующие боты и не требует Docker. Никакого SSH между узлами, открытия портов, сканирования или автоматического развёртывания.

## План ролей
| Последний октет | Узел | Роль |
|---|---|---|
| 100 | srv1 | Production/core |
| 101 | sand-box | Dev/test, первый пилот |
| 102 | mini-prod | Storage/utilities |
| 103 | infra01 | Control plane и новый Telegram-бот |
| 104 | node104 | Роль и hostname нужно подтвердить локально |

Инвентаризация условная: реальные hostname и target Prometheus сверить перед запуском. IP-префикс, адрес Prometheus, Telegram ID и токен задаются локально. Не публикуйте секреты или отчёты в Git.

## 1. Получить код
На каждом узле (git, python3 и systemd должны быть уже установлены):
```bash
git clone --branch alexa/group-100-104-v1 https://github.com/Grisha2401200258713655fffevrcefde/homelab-bots.git homelab-alexa
cd homelab-alexa/alexa-group
python3 -B -m unittest -v test_alexa
python3 alexa.py audit
```
Начните с sand-box. Локальный аудит читает /proc, корневой раздел и failed units. Если systemd недоступен, поле available=false, а не ложный список без ошибок.

## 2. Установить аудит на всех пяти узлах
```bash
sudo bash install.sh audit
sudo systemctl status homelab-alexa-audit.timer --no-pager
sudo cat /var/lib/homelab-alexa-audit/latest.json
```
Отчёт обновляется каждые пять минут. Он остаётся на узле; Telegram получает данные существующего Prometheus, а не эти JSON. Для узлов без node_exporter центральный статус UNKNOWN. Установка ничего не меняет в Docker, сети, firewall, SSH, Prometheus или node_exporter.

## 3. Контроллер на infra01
Вместо audit можно выбрать controller (включает локальный аудит):
```bash
sudo bash install.sh controller
read -rp 'Префикс сети (три октета): ' PREFIX
read -rp 'URL существующего Prometheus: ' PROM
read -rp 'Ваш числовой Telegram user ID: ' ADMIN
sudo python3 alexa.py init --prefix "$PREFIX" --prometheus "$PROM" --admin-id "$ADMIN" --config /etc/homelab-alexa/controller.json
sudo python3 alexa.py status --config /etc/homelab-alexa/controller.json
```
Проверьте instance в Prometheus Targets. При необходимости правьте controller.json через sudoedit. Данные центра: up, свободная RAM, свободное место корневого раздела и load1. Не считаем отсутствующие данные нулём. Дублированные instance считаются неопределёнными. DOWN означает ошибку scrape, а не доказанный отказ сервера.

Создайте **нового** бота через BotFather (не используйте токен уже работающего polling-бота).
```bash
sudo install -m 0600 /dev/null /etc/homelab-alexa/telegram-token
sudoedit /etc/homelab-alexa/telegram-token
sudo systemctl enable --now homelab-alexa-bot.service
sudo systemctl status homelab-alexa-bot.service --no-pager
```
В файл вставить только токен. Команда install /dev/null предназначена только для первого создания файла, не повторяйте её при обновлении. Команды Telegram: /start, /help, /status, /health. Разрешён только один заданный пользователь в личном чате. Бот не выполняет произвольные команды. Перед отправкой внутренних метрик в Telegram учитывайте, что данные покидают LAN. Если это нежелательно, не запускайте Telegram-сервис; используйте локальный status.

## 4. Обновление и откат
Перед обновлением проверьте git status, git log и тесты. Конфигурация и токен не перезаписываются установщиком.
```bash
git pull --ff-only
python3 -B -m unittest -v test_alexa
sudo bash install.sh audit
```
На контроллере используйте install.sh controller; после проверки вручную перезапустите homelab-alexa-bot.service.
```bash
sudo bash rollback.sh previous
# Или полностью отключить новые службы, сохранив данные:
sudo bash rollback.sh disable
```
previous возвращает только предыдущий код, не unit-файлы. При первом запуске предыдущей версии нет. Для полного резервного копирования конфигурации используйте существующую защищённую систему бэкапов; токен храните как секрет. Никаких изменений существующих сервисов при отключении.

## Ограничения v1
Нет автоматических установок ПО, удалённого запуска команд, CI/CD развёртывания, распределённой базы, проверки восстановления бэкапов, веб-панели или проактивных алертов. Эти функции требуют подтверждения инвентаризации, существующих сервисов и отдельного проектирования. AX3000T и VM120 вне области работ. Реальные тесты на серверах выполняются владельцем, начиная с 101.
