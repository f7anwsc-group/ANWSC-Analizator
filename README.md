# NetTools — скорость, доступность и диагностика интернета

Кроссплатформенное приложение (веб/PWA + Android), объединяющее возможности speedtest-ru.ru и check-host.net:

- **Скорость** — тест по методике speedtest-ru.ru: 15 замеров задержки, загрузка (4 потока × 15 с) и отдача (3 потока × 15 с), график по секундам, задержка под нагрузкой (bufferbloat), оценка A–F и развёрнутый вывод, 9 звуковых режимов во время замера (щелчки, тон, парктроник, монетки, дождь, модем, синтвейв, двигатель), карточка результата PNG, протокол замера (печать/PDF, копирование, скачивание HTML), оценка провайдера, отправка результата на сервис, история.
- **Хост** — проверки через check-host.net: PING, HTTP, DNS, TCP, UDP; число узлов 3/5/10/20 или ручной выбор до 20 узлов по странам и регионам; результаты по каждому узлу со статусами, сводка, полный текстовый отчёт, ссылка на check-host.net, шаринг, история.
- **Диагностика** — 17 проверок по методике speedtest-ru.ru: подключение и VPN, IPv6, доступность 19 сервисов и 8 сайтов, HTTP/3 и TLS, WebRTC и NAT, нестандартные порты, DoH, установка соединения, джиттер WebSocket, отклик под нагрузкой, потери за 30 секунд, зарубежный канал, один поток против восьми, стабильность скорости. У каждой проверки — статус, подробности, графики и советы.
- **Сайт** — подробная проверка домена: доступность из вашей сети и с сервера, отклик, DNS через Google и Cloudflare, узлы, IPv6, стабильность, переадресации, сертификат HTTPS, протокол и сжатие, хостинг и CDN, NS/MX-записи, WHOIS; оценка A–F, полный текстовый отчёт, ссылка на check-host.net, история.
- **История** — замеры скорости, проверки хостов и сайтов хранятся локально (до 40 записей), повторный запуск в один клик.

Интерфейс на русском, светлая и тёмная темы, адаптивная вёрстка (нижняя навигация на телефоне).

## Запуск как веб-приложение / PWA

```bash
node server.js
# открыть http://localhost:8080
```

Зависимостей нет — нужен только Node.js 18+. `PORT` можно переопределить: `PORT=3000 node server.js`.

Сервер отдаёт статику из `web/` и проксирует запросы через `/proxy?url=...` (GET и POST) к `check-host.net` и `speedtest-ru.ru` — нужно для браузера, так как эти API не отдают CORS-заголовки для части методов (проверка сайта, оценка провайдера, отчёты). Тест скорости идёт напрямую из браузера.

## Android-приложение

`android/` — обёртка WebView с тем же интерфейсом из `web/` (папка подключается как `assets` при сборке).

```bash
cd android
ANDROID_HOME=/opt/android-sdk gradle assembleDebug --offline
# APK: android/app/build/outputs/apk/debug/app-debug.apk
# готовая сборка также лежит в dist/NetTools-debug.apk
```

В Android запросы к check-host.net идут через JS-мост `NetKit.request` (нативный HTTP), карточки и протоколы сохраняются в «Загрузки» через `NetKit.saveFile`, а API speedtest-ru.ru вызываются напрямую без прокси. Внешние ссылки открываются в браузере.

Установка: `adb install -r dist/NetTools-debug.apk` или скопировать APK на устройство.

## Структура

```
NetTools/
  server.js              Node-сервер: статика + /proxy (check-host.net, speedtest-ru.ru)
  package.json
  web/
    index.html           разметка: Скорость / Хост / Диагностика / Сайт / История + протокол
    styles.css           тёмная и светлая темы, адаптив
    sound.js             WebAudio-движок звуков замера (9 режимов)
    diag.js              диагностика (17 проверок) и проверка сайтов (12 шагов)
    app.js               логика: тест скорости, карточка/протокол, рейтинг, check-host, узлы, отчёты, история
    sw.js                service worker (network-first, кэш на случай офлайна)
    manifest.webmanifest PWA-манифест
    icons/               иконки приложения
  android/               WebView-обёртка (Java, package com.nettools.app)
  dist/                  готовый APK (NetTools-debug.apk)
```

## Источники

- Скорость и диагностика: `https://speedtest-ru.ru` — `/backend/ip`, `/backend/servers`, `/backend/session`, `/backend/ping`, `/backend/download`, `/backend/upload`, `/backend/result`, `/backend/rate`, `/backend/checks`, `/backend/site`, `/backend/site/inspect`, `/backend/ws`, `/cdns` (DoH), `cloudflare-dns.com` / `dns.google`
- Проверки: `https://check-host.net` — `/nodes/hosts`, `/check-ping|http|dns|tcp|udp`, `/check-result/{id}`
