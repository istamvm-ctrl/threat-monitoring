# Мониторинг угроз

Скрипт для мониторинга сетевой безопасности. Собирает данные из логов Suricata, проверяет IP через VirusTotal и CVE через Vulners, находит угрозы и делает отчёт.

Python 3.8+, библиотеки: requests, pandas, matplotlib.

## Что делает

### Сбор данных

Три источника:

1. Логи Suricata EVE JSON - data/suricata_eve.json (события alert, http, tls, dns)
2. API VirusTotal v3 - проверяем репутацию IP через GET /api/v3/ip_addresses/{ip}
3. API Vulners v3 - ищем CVSS для CVE через POST /api/v3/search/lucene/

Ключи API не обязательны. Если VT_API_KEY и VULNERS_API_KEY не заданы, скрипт берёт данные из демо-файлов data/virustotal_demo.json и data/vulners_demo.json. Они повторяют структуру ответов API, так что логика та же.

### Анализ

Скрипт считает:

- сколько событий, алертов и DNS-запросов у каждого внешнего IP (через pandas.groupby)
- какие CVE встречаются в сигнатурах Suricata
- какой CVSS у этих CVE (через Vulners)

Угрозы ищутся по простым правилам:

- подозрительный IP - если >= 3 движков VirusTotal считают его вредоносным или есть алерты Suricata
- DNS-флуд - если >= 10 запросов к одному домену с одного хоста
- опасная уязвимость - CVE с CVSS >= 7.0

Пороги можно менять в начале monitor.py: CVSS_THRESHOLD, VT_MALICIOUS_THRESHOLD, DNS_THRESHOLD.

### Реагирование

Для каждой угрозы:

- пишет сообщение в консоль
- для подозрительных IP имитирует блокировку (пишет в output/blocked_ips.txt)
- отправляет уведомление (в консоль и в output/notifications.log)

Если заданы TELEGRAM_TOKEN и TELEGRAM_CHAT_ID, уведомление уходит в Telegram. Реальные firewall-правила не применяются - это только имитация.

### Отчёт и график

В папке output после запуска появляются:

- report.json - полный отчёт: источники, пороги, сводка, все угрозы, активность IP, вердикты VirusTotal, данные Vulners, DNS-активность
- report.csv - таблица угроз (можно открыть в Excel)
- top_ips.png - график топ-5 внешних IP по числу событий. Красным помечены вредоносные по VirusTotal, синим - остальные

## Как запустить

Установка зависимостей:

```
pip install -r requirements.txt
```

Запуск скрипта:

```
python monitor.py
```

С реальными ключами API (не обязательно).

Linux и macOS:

```
export VT_API_KEY="ваш_ключ"
export VULNERS_API_KEY="ваш_ключ"
python monitor.py
```

Windows PowerShell:

```
$env:VT_API_KEY="ваш_ключ"
$env:VULNERS_API_KEY="ваш_ключ"
python monitor.py
```

Где взять ключи: VirusTotal - https://www.virustotal.com/gui/my-apikey , Vulners - https://vulners.com/userinfo . В репозиторий ключи не кладём, только через переменные окружения.

## Что в демо-логах

В data/suricata_eve.json синтетический сценарий атаки:

- 45.155.205.233 атакует веб-сервер 10.0.0.12, эксплуатирует CVE-2021-41773 и CVE-2021-42013 (обход пути в Apache 2.4.49)
- 10.0.0.12 после компрометации стучится на C2 185.220.101.45 (сигнатуры Trickbot)
- рабочая станция 10.0.0.5 делает 12 DNS-запросов к cdn-updates.top - это DNS-флуд
- 10.0.0.20, 8.8.8.8, 140.82.121.4 - обычный трафик, угроз нет

При запуске скрипт находит 5 угроз и имитирует блокировку двух IP.

## Структура проекта

```
threat-monitoring/
|-- monitor.py
|-- requirements.txt
|-- README.md
|-- .gitignore
|-- data/
|   |-- suricata_eve.json
|   |-- virustotal_demo.json
|   -- vulners_demo.json
-- output/
    |-- report.json
    |-- report.csv
    |-- top_ips.png
    |-- blocked_ips.txt
    -- notifications.log
```

## Ограничения

- Логи синтетические, реальные вирусы не используются
- Блокировка IP - имитация, firewall не трогаем
- Уведомления по умолчанию пишутся в журнал, Telegram подключается только при наличии токена
- Внутренние адреса определяем по префиксам 10., 192.168., 172.16., 127.
