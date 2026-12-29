# ANWSC(Analizator) — скорость, доступность, аудит сети и диагностика интернета

Кроссплатформенное приложение (веб/PWA + Android), объединяющее возможности speedtest-ru.ru и check-host.net с аудитом сети. Сервер переписан на **Rust** (один статический бинарник, без Node.js и без зависимостей на устройстве).

- **Скорость** — две проверки, которые кнопка «НАЧАТЬ ТЕСТ» запускает последовательно (speedtest-ru.ru, затем speedtest.net), и оба результата с графиками сохраняются в истории:
  - **speedtest-ru.ru** — 15 замеров задержки, загрузка (4 потока × 15 с) и отдача (3 потока × 15 с), живой график по секундам, задержка под нагрузкой (bufferbloat), оценка A–F и развёрнутый вывод, 9 звуковых режимов во время замера, карточка результата PNG, протокол замера (печать/PDF, копирование, скачивание HTML), оценка провайдера, отправка результата на сервис, история.
  - **speedtest.net (Ookla)** — кнопка «ТЕСТ SPEEDTEST.NET»: сервер ANWSC(A) находит ближайший узел speedtest.net, измеряет задержку/джиттер, загрузку (4 потока, 10 с) и отдачу (3 потока, 8 с), а интерфейс опрашивает статус каждые 350 мс и рисует живой график с секундными сэмплами; результат сохраняется в историю с именем сервера, сэмплами загрузки/отдачи и графиками.
- **Хост** — проверки через check-host.net: PING, HTTP, DNS, TCP, UDP; число узлов 3/5/10/20 или ручной выбор до 20 узлов по странам и регионам; результаты по каждому узлу со статусами, сводка, полный текстовый отчёт, ссылка на check-host.net, шаринг, история.
- **Диагностика** — 17 проверок по методике speedtest-ru.ru: подключение и VPN, IPv6, доступность 19 сервисов и 10 сайтов (включая Detector404 и Downdetector), HTTP/3 и TLS, WebRTC и NAT, нестандартные порты, DoH, установка соединения, джиттер WebSocket, отклик под нагрузкой, потери за 30 секунд, зарубежный канал, один поток против восьми, стабильность скорости. У каждой проверки — статус, подробности, графики и советы.
- **Сайт** — подробная проверка домена: доступность из вашей сети и с сервера, отклик, DNS через Google и Cloudflare, узлы, IPv6, стабильность, переадресации, сертификат HTTPS, протокол и сжатие, хостинг и CDN, NS/MX-записи, WHOIS; оценка A–F, полный текстовый отчёт, ссылка на check-host.net, история.
  - **Сбои сервиса** — отдельная карточка и автоматический запрос при проверке сайта: статус и жалобы с **Detector404** (детектор сбоев в России: «жалоб мало / возможны сбои / сбой», города с проблемами доступа, регионы и провайдеры) и **Downdetector** (Ookla). Detector404 опрашивается с сервера ANWSC(A); Downdetector закрывает серверные запросы антибот-проверкой Cloudflare, поэтому для него показывается проверенная ссылка на страницу сервиса (браузер пользователя проходит проверку). Быстрые кнопки: Google, YouTube, Telegram, Discord, Steam, WhatsApp, VK, Яндекс, ChatGPT.
- **Сеть** — три возможности в духе nmap, Wireshark и Wi-Fi-аудита:
  - **Сканирование портов и анализ уязвимостей** сайта или IP: пресеты (Топ-порты, Веб, Базы данных, 1–1024) или свой список/диапазоны, до 1500 портов; состояние (открыт / закрыт / фильтруется), время отклика, служба по номеру порта, HTTP-баннер (`HTTP/1.1 200 OK · Server: … · Location: …`) для веб-портов и пассивный баннер для остальных (SSH, SMTP, FTP…). После скана — **анализ уязвимостей открытых портов**: риск-оценка (critical/high/medium/low), эвристики по портам (Telnet, FTP, SMB, RDP, Redis, Memcached, MongoDB, Elasticsearch, Docker API, WebLogic, AJP/Ghostcat, ActiveMQ и др.), версиям из баннеров (vsftpd 2.3.4 backdoor, ProFTPD mod_copy, OpenSSH regreSSHion, Apache 2.4.49/50, OpenSSL Heartbleed, IIS 6.0 WebDAV и др.), TLS-сертификатам (истёк, самоподписанный, слабый протокол), HTTP-заголовкам безопасности (HSTS, CSP, X-Frame-Options, nosniff) и активным безвредным пробам (PING Redis, version Memcached, /version Docker, Elasticsearch). Кнопка «CVE онлайн» запрашивает известные CVE продукта сразу в базах CIRCL/NVD, todayscves.com, secure.com/cve и cve.org (`/cve`), объединяет и сортирует результаты по CVSS, показывает доступность источников и переводит ошибки на русский язык. Группировка «Открытые / Закрытые / Фильтруются», копирование списка, показ закрытых.
  - **Захват трафика**: встроенный анализатор HTTP-обмена приложения (fetch, прокси и JS-мост Android). Список запросов с методом, хостом, путём, статусом, временем и объёмом; фильтр и быстрые фильтры (ошибки, медленные, POST); график трафика за 60 секунд; карточка кадра с метаданными, HTTP-слоем, телом (JSON с отступами / hex-дамп) и копированием кадра или запроса в cURL; экспорт в **.pcap** (Wireshark: DLT_RAW, корректные IPv4/TCP-заголовки и контрольные суммы) и JSON.
  - **Аудит Wi-Fi**: расчёт кандидатов **WPS PIN** по BSSID (алгоритмы ComputePIN, D-Link, ASUS, Airocon, Trendnet, InvNIC, общие PIN и варианты по SSID — адаптировано из [wifit3](https://github.com/derv82/wifit3), GPL-2.0); разбор `.pcap` 802.11 (beacon/probe, RSN/WPA3/PMF/WPS, EAPOL M1–M4, PMKID, определение скрытых сетей, связки M1+M2); офлайн-подбор пароля WPA2 прямо в браузере на WebCrypto (PBKDF2-HMAC-SHA1 + HMAC-SHA1 MIC, PMKID и рукопожатие, словарь `web/wordlists/default.txt` + варианты SSID/BSSID + опция цифр 0–9999); серверный подбор через **aircrack-ng** (`POST /wifi/crack`, до 75 с, только для загруженного пользователем `.pcap`); экспорт `.hc22000` для hashcat; статус инструментов (`GET /wifi/status`: aircrack-ng, airmon-ng, airodump-ng, aireplay-ng, wifit3, права root, CAP_NET_RAW/CAP_NET_ADMIN, Wi-Fi интерфейсы). В PRoot/Android без root и Wi-Fi адаптера захват трафика и запуск wifit3 невозможны — приложение честно показывает это в статусе, а разбор и подбор работают офлайн.
- **Настройки → API-сервисы и AI-агенты** (перенесены из отдельной вкладки API в «Настройки»):
  - **Внешние сервисы** — быстрые ссылки на Detector404.ru, Downdetector, 2ip.io и веб-интерфейс VirusTotal.
  - **2ip.io** — проверка собственного IP, города/страны, провайдера/ASN, часового пояса и координат через `https://api.2ip.io/`.
  - **VirusTotal** — репутация URL, домена, IP или хеша файла (MD5/SHA-1/SHA-256) через VirusTotal API v3 только на чтение: селектор типа + автоопределение, строгая проверка ввода, статистика, репутация, категории, ссылка на отчёт; запрос через `/proxy`, ключ `x-apikey` хранится в localStorage (галочка «Хранить ключ» отключает сохранение и очищает ключ после запроса).
  - **AI-анализ и AI-чат** — провайдеры Claude Code (Anthropic `/v1/messages`), OpenAI, DeepSeek, OpenRouter, Groq, Mistral, xAI, Together, Perplexity, Google Gemini, локальные LM Studio (`http://127.0.0.1:1234/v1`) и Ollama (`http://127.0.0.1:11434/api/chat`), а также свой OpenAI-совместимый API; базовый URL, модель, токен/API-ключ, галочка «Хранить ключ и настройки». Для LM Studio и Ollama локальный ключ можно оставить пустым. Кнопки «Спросить AI» и «AI-анализ последнего скана» отправляют результаты скана, а AI-чат ведёт диалог с выбранной моделью (история до 40 сообщений хранится локально). Ошибки провайдеров и валидации показываются на русском языке; ключи не сохраняются на сервере.
- **VPN (ANWSC VPN)** — интеграция с [ANWSC(VPN)](https://github.com/plevokvselennoy47/anwsc-vpn-): разбор и проверка конфигов WireGuard, AmneziaWG, OpenVPN, IKEv2, SoftEther, VLESS Reality, Trojan, Shadowsocks, Hysteria2, Xray и ссылок `vless://`/`trojan://`/`ss://`/`hysteria2://`, загрузка файлов протоколов (`.conf`, `.ovpn`, `.wg`, `.json`, `.yaml`, `.txt`, `.ss`, `.sswan`; можно несколько за раз) и HTTPS-подписок с показом узлов, сохранение профилей на сервере в приватном каталоге (права 0600, метаданные без секретов, список/удаление в разделе «Мои VPN-профили»), проверка TCP-доступности VPN-сервера (кнопка «ПРОВЕРИТЬ СЕРВЕР» у найденного endpoint и у каждого узла подписки), сетевой тест и проверка обновлений ANWSC(VPN). Секреты конфигов не показываются и не сохраняются на сервере; статус показывает наличие системных инструментов (`wg`, `awg`, `openvpn`, `sing-box`) и совместимость их версий. Само VPN-подключение выполняет настольный клиент ANWSC(VPN) (Tauri) или системные инструменты с правами root.
- **История** — замеры скорости, проверки хостов и сайтов хранятся локально (до 40 записей), повторный запуск в один клик; график динамики скорости по последним 12 замерам (загрузка, отдача, пинг) с интерактивной подсказкой.
- **Автоматизация и удобство** — вкладка сохраняется в адресе (`#vpn`, `#history`…), горячие клавиши `1`–`7` (вкладки), `S` (тест скорости), `T` (тема), автотест скорости по расписанию в настройках (выкл. / 30 мин / 1 / 3 / 6 / 24 ч, по умолчанию выключен, работает при открытом приложении), автообновление IP и статуса online/offline, автосохранение выбранной вкладки по умолчанию (включая VPN).
- **Настройки** — отдельная кнопка с шестерёнкой в шапке (не занимает место в нижней навигации), открывает панель настроек с кнопкой «Назад»; в ней собраны оформление, API-сервисы (2ip.io, VirusTotal), AI-агенты и AI-чат, самодиагностика и анализатор ошибок:
  - **Оформление** — тема «Авто / Тёмная / Светлая», 5 акцентных палитр (изумруд, лазурь, фиолет, янтарь, роза), компактный режим, включение/отключение анимаций; выбор вкладки при запуске, переключатель захвата ошибок, экспорт настроек и отчёта, сброс, очистка истории и сохранённого скана.
  - **Самодиагностика** — проверка localStorage, сети, `/health` сервера ANWSC(A), Service Worker, Canvas, WebCrypto, загруженных модулей и журнала ошибок с понятным списком «ok / замечание / проблема».
  - **Анализатор ошибок приложения** — перехват `window.onerror`, необработанных промисов, ошибок загрузки ресурсов, сетевых сбоев fetch и ответов HTTP 5xx; группировка по сигнатурам, классификация причин (типы, ссылки, сеть, таймауты, хранилище, безопасность, HTTP 4xx/5xx, сервер, скан), рекомендации по исправлению, счётчики и график событий по времени (стек ошибок и последние 15 событий); отчёт можно скопировать или скачать в JSON, журнал очистить. Хранится до 80 событий в localStorage, дубли за 5 секунд объединяются в счётчик.
- **Аналитические графики** — живые графики скорости по секундам для обоих тестов (сетка, шкала Мбит/с, подписи секунд, монотонная плавная кривая без выбросов, заливка, маркер пика, пульсирующая точка текущего значения и среднее), трафик захвата за 60 секунд, сглаженная динамика скорости по истории замеров с заливкой, средней линией и мини-графиками, распределение портов при скане (кольцевая диаграмма «открытые / фильтруются / закрытые») и временная шкала ошибок; на графики можно навести курсор или коснуться пальцем — появляется перекрестие и подсказка с точными значениями (секунда/скорость, дата/загрузка/отдача/пинг). Графики перерисовываются под ширину экрана и текущую тему/акцент (кэш CSS-переменных, debounce resize, MutationObserver), анимация пульса идёт через `requestAnimationFrame` с ограничением ~18 к/с и паузой в скрытой вкладке.

Интерфейс на русском, светлая и тёмная темы, 5 акцентов, компактный режим, адаптивная вёрстка (нижняя навигация на телефоне, прокручиваемая панель вкладок на узких экранах), индикатор online/offline в шапке.

Правовая заметка: сканирование портов, анализ уязвимостей и Wi-Fi-аудит применяйте только к собственным ресурсам или ресурсам, на анализ которых у вас есть разрешение.

## Сервер на Rust (статика, прокси и аудит)

```bash
cargo build --release
./target/release/nettools-server
# или готовый бинарник: ./dist/nettools-server
# открыть http://localhost:8080
```

`PORT` и `HOST` можно переопределить: `PORT=3000 ./dist/nettools-server`, `HOST=127.0.0.1 PORT=8080 ./dist/nettools-server` (по умолчанию `HOST=0.0.0.0` — сервер доступен в локальной сети для Android-приложения; для доступа только с этого устройства укажите `HOST=127.0.0.1`). Нужен только Rust (для сборки); в рантайме — ни Node.js, ни файлов, ни внешних зависимостей (для Wi-Fi-подбора через aircrack-ng бинарь `aircrack-ng` должен быть установлен в системе; без него работает браузерный подбор).

Что делает сервер:
- отдаёт `web/` из **встроенных в бинарник** ресурсов (`include_bytes!`): 22 файла, ничего не читается с диска;
- **gzip**-сжатие всех ассетов на этапе сборки и отдача с `Content-Encoding: gzip` по `Accept-Encoding`;
- **ETag** (FNV-1a) и ответ `304 Not Modified` по `If-None-Match`;
- **CORS и preflight**: `OPTIONS` для `/scan`, `/ai`, `/wifi/*` и др. с `204` и заголовками `Access-Control-Allow-Origin/Methods/Headers`; принимаются `Origin: null` (Android WebView `file://`), `localhost`/`127.0.0.1`, а также запросы с того же хоста и порта, что и `Host` (доступ по LAN-адресу, например `http://192.168.1.5:8080`). Подделки вроде `http://localhost.evil.example` отклоняются с `403`;
- **вторая проверка скорости** `POST /speedtest` → `{ok, id, service:"speedtest.net"}` создаёт фоновое задание, `GET /speedtest/status?id=...` отдаёт живой статус (`phase`, `ping_ms`, `download_mbps`, `upload_mbps`, накопленные `download_samples`/`upload_samples`, `server`, `done`, `error`); сервер сам находит ближайший узел Ookla, меряет пинг (6 запросов), загрузку 4 потоками 10 с и отдачу 3 потоками 8 с, общий таймаут 45 с, только свой Origin;
- **CORS-прокси** `/proxy?url=...` (GET и POST) к `check-host.net`, `speedtest-ru.ru`, `detector404.ru`, `downdetector.com`, `2ip.io`, `virustotal.com` и их поддоменам; для VirusTotal пробрасывается заголовок `x-apikey` — нужен браузеру для методов без CORS-заголовков (проверка сайта, оценка провайдера, отчёты); только HTTPS;
- **сканер портов** `POST /scan` с JSON `{"host":"example.com","ports":[80,443,8080]}`: нормализация хоста (URL, порт, `[IPv6]`, IDN), DNS-резолв (IPv4 в приоритете), TCP connect-скан до 1500 портов (параллелизм 128, таймаут 1,2 с на порт, общий 40 с), служба по номеру порта, HTTP-проба для веб-портов (`web`: статус, Server, X-Powered-By, HSTS/CSP/XFO/nosniff, Location), TLS-проба для TLS-портов (`tls`: протокол, сертификат, срок, self-signed), пассивный баннер для остальных, активные пробы Redis/Memcached/Docker/Elasticsearch, а также блок **`vulns`** — результат анализа уязвимостей (`level`, `score`, `total`, `counts`, `findings:[{id, port, severity, title, detail, fix, cves, cveQuery}]`); запросы только с того же origin;
- **DNS** `GET /resolve?host=...` → `{host, ips, dns_ms}`;
- **VPN (ANWSC VPN)** `GET /vpn/status` — инструменты и протоколы; `POST /vpn/analyze` `{input}` — разбор/валидация конфига или подписки (ответ без секретов: `protocol`, `protocolTitle`, `name`, `endpoint`, `entries`, `bytes`, `hasSecret`, `singboxCompatible`); `POST /vpn/fetch` `{url}` — загрузка HTTPS-подписки (проверка URL, запрет приватных адресов, ответ `content` + `detected`); `GET /vpn/network-test` — доступность `1.1.1.1:53`; `POST /vpn/endpoint` `{host, port}` — проверка TCP-доступности VPN-сервера и задержка соединения (таймаут 4 с, русские ошибки `bad_host`/`bad_port`/`dns_failed`/`unreachable`); `GET /vpn/updates?current=1.0.0` — сверка с release-манифестом ANWSC(VPN); `GET /vpn/profiles` — список сохранённых профилей без секретов; `POST /vpn/profiles` `{input}` — автоопределение протокола (конфиг, файл-текст, ссылка или HTTPS-подписка) и сохранение в `~/.config/anwsc-zpn/vpn/profiles` (файлы и метаданные 0600, до 100 профилей, лимит 512 КБ); `POST /vpn/profiles/delete` `{id}` — удаление профиля; только свой Origin для POST, лимит тела 2 МБ, таймаут 30 с, ошибки на русском языке. Логика разбора и загрузки перенесена из исходников ANWSC(VPN) (MIT).
- **CVE** `GET /cve?product=nginx/nginx` → параллельный поиск в CIRCL/NVD (`cve.circl.lu`), todayscves.com (`/search.php`), secure.com/cve (`/cve/search`) и cve.org (`POST /restapiv1/search`), объединение и сортировка по CVSS, список `sources` и русскоязычные `errors`, кэш 1 час;
- **сбои** `GET /outage?host=google.com` → `{host, detector404:{ok, level, summary, detail, extra, down_cities, many_complaints, url}, downdetector:{ok|error:"blocked", url, note}}` — парсинг публичной страницы Detector404 `/{slug}` (подбор slug по домену: `google`, `telegram`, `sberbank`, `alfa-bank`, `t.me` и т.д.), попытка Downdetector `/status/{slug}/` с распознаванием Cloudflare-заглушки, кэш 60 с;
- **AI** `POST /ai` с JSON `{"base":"https://api.openai.com/v1","model":"gpt-4o-mini","apiKey":"…","provider":"openai|anthropic|ollama|lmstudio","messages":[{"role":"user","content":"…"}]}` → запрос к выбранному провайдеру: OpenAI-совместимый `{base}/chat/completions`, Anthropic/Claude Code `{base}/v1/messages` с `x-api-key` и `anthropic-version`, Ollama `{base}/api/chat`; allowlist хостов (включая Anthropic, localhost, 127.0.0.1 и частные сети для LM Studio/Ollama), https для внешних хостов и http только для локальных, только свой Origin, лимит тела 256 КБ и 60 тыс. символов в сообщениях, таймаут 90 с, нормализация ответа к формату OpenAI; ошибки на русском языке; `GET /ai/check?base=…` проверяет хост. Ключ передаётся транзитом и не хранится на сервере;
- **Wi-Fi** `GET /wifi/status` (инструменты, права, адаптеры) и `POST /wifi/crack` (`{"pcap":"<base64 .pcap>","bssid":"AA:BB:…","extra_words":"…"}`, лимит 3 МБ, только свой Origin, таймаут 75 с, aircrack-ng в изолированном временном каталоге, поддержка PMKID только в браузерном движке);
- асинхронный HTTP/1.1 с keep-alive на tokio + hyper, TLS 1.2/1.3 на rustls, лимиты тел 1 МБ (запрос) и 8 МБ (ответ), таймауты 10 с на соединение и 40 с на проксирование;
- заголовки `nosniff`, `Cache-Control: no-cache` для статики и `no-store` для API; корректная остановка по `Ctrl+C`.

Про захват трафика: веб-страница не имеет доступа к сырым сокетам (в PRoot/Android `CAP_NET_RAW` недоступен), поэтому «встроенный Wireshark» анализирует прикладной уровень — HTTP-запросы и ответы самого приложения (включая трафик speedtest и проверок через прокси/мост) — и экспортирует их в настоящий `.pcap` с синтетическими TCP/IP-пакетами (клиент `10.0.0.2`, порты 40000+, TLS-трафик помечается как HTTPS без расшифровки). Файл открывается в Wireshark/tshark и проходит фильтры `http`, `tcp.port`, `ip.addr`.

Оптимизации на клиенте: точечное обновление карточек диагностики и проверки сайта (перерисовывается только изменившийся элемент), ленивый рендер вкладок «Сеть»/«История», ограничение захвата 400 кадрами и 4 КБ на тело, Service Worker кэширует оболочку на случай офлайна (кэш `nettools-v15`; не кэширует `/proxy`, `/scan`, `/resolve`, `/cve`, `/outage`, `/wifi/`, `/ai`, `/vpn`), кэш вычисленных CSS-переменных для графиков, `requestAnimationFrame`-пульс с пропуском кадров в скрытой вкладке, debounce перерисовки при resize/orientationchange, автоматическое обновление IP/статуса сети при `online`/`offline` и раз в 5 минут. Запросы к 2ip.io, VirusTotal, AI и CVE ограничены клиентскими таймаутами (20/45/115/25 с); ответы VirusTotal кэшируются в памяти на 5 минут (до 20 записей), результаты CVE — на 10 минут; последний скан портов сохраняется в localStorage и восстанавливается при открытии вкладки «Сеть»; ответ AI можно скопировать одной кнопкой.

Сборка — статический ELF (musl) для aarch64: `dist/nettools-server`.

### Тесты

```bash
cargo test                  # модульные тесты Rust: CORS/Origin, Detector404/Downdetector, CVE (новые источники и парсеры), версии, vuln-правила, base64, allowlist AI, Anthropic/Ollama, VPN-конфиги, endpoint и хранилище профилей (20 тестов)
./scripts/smoke-test.sh     # поднимает сервер на 18080 и проверяет статику (23 ассета, вкладка VPN, настройки с API/AI-чатом и анализатор ошибок), gzip/ETag/304, /proxy, /scan+vulns, /cve, /outage, /wifi/*, CORS/preflight, /ai, 2ip.io и VirusTotal (включая /files/), ошибки, JS-синтаксис, pcap, Wi-Fi, VPN (статус, WireGuard/VLESS/Trojan, профили 0600, SSRF и ошибки) и UI-тесты (166 проверок)
node scripts/test-cap.js    # сборка .pcap: magic, DLT_RAW, IPv4/TCP-суммы, число запросов/ответов
node scripts/test-wifi.js   # разбор 802.11 pcap, PMKID и рукопожатие, подбор WPA2 (WebCrypto), WPS PIN, hc22000
node scripts/test-ui.js     # интерфейс без браузера: загрузка всех модулей, скан и сохранение результата, уязвимости, сбои, 2ip.io, VirusTotal (домен/URL/IP/хеш/валидация/кэш), AI, AI-чат (Ollama/Claude Code/LM Studio), Wi-Fi, адрес сервера, анализатор ошибок, настройки, самодиагностика и графики, отдельная кнопка настроек, speedtest.net с живым опросом статуса и последовательные два теста скорости с сохранением обоих графиков, VPN-вкладка, протоколы, файлы протоколов и профили ANWSC(VPN), интерактивные графики, автотест и хоткеи (82 проверки)
```

### wifit3 и aircrack-ng

`aircrack-ng` используется сервером для офлайн-подбора пароля по загруженному `.pcap`; WPS PIN-алгоритмы и логика разбора рукопожатий адаптированы из wifit3.

```bash
sudo apk add aircrack-ng        # или apt-get install aircrack-ng
./scripts/install-wifit3.sh     # клонирует github.com/derv82/wifit3 в wifi/ и ставит в wifi/venv (PyUSB, Textual)
./wifi/venv/bin/wifit3          # нужны root и поддерживаемый USB Wi-Fi адаптер (см. docs/SUPPORTED-HARDWARE.md)
```

Клон wifit3 и venv лежат в `wifi/` и исключены из git (`.gitignore`). В PRoot/Android без root, `CAP_NET_RAW`/`CAP_NET_ADMIN` и USB-адаптера wifit3 не сможет сканировать эфир — вкладка «Сеть» → «Аудит Wi-Fi» показывает фактический статус инструментов и прав.

## Android-приложение

`android/` — обёртка WebView с тем же интерфейсом из `web/` (папка подключается как `assets` при сборке).

```bash
cd android
ANDROID_HOME=/opt/android-sdk gradle assembleDebug --offline
# APK: android/app/build/outputs/apk/debug/app-debug.apk
# готовая сборка также лежит в dist/NetTools-debug.apk
```

В Android запросы к check-host.net идут через JS-мост `NetKit.request` (нативный HTTP), карточки и протоколы сохраняются в «Загрузки» через `NetKit.saveFile`, а API speedtest-ru.ru вызываются напрямую без прокси. Внешние ссылки открываются в браузере. 2ip.io при недоступности `/proxy` проверяется напрямую (CORS), а в APK при `file://` относительные запросы автоматически пробуют `http://127.0.0.1:8080` и `http://127.0.0.1:8093` и запоминают рабочий адрес.

Серверные функции («Сеть»: скан портов, уязвимости, Wi-Fi-аудит; «Настройки»: 2ip.io, VirusTotal, AI; сбои Detector404/Downdetector, CVE) требуют запущенного сервера ANWSC(A). Так как WebView открывает локальные ассеты с `file://`, в карточке **«Сеть» → «Сервер ANWSC(A)»** укажите адрес сервера в вашей сети (например, `http://192.168.1.5:8080`, или `http://127.0.0.1:8080`, если сервер запущен на том же устройстве) и нажмите «Проверить связь». Адрес хранится в localStorage; все относительные запросы (`/scan`, `/outage`, `/cve`, `/wifi/*`, `/ai`, `/proxy`) автоматически перенаправляются на него (`web/server.js`). В манифесте разрешён cleartext HTTP для локальной сети (`usesCleartextTraffic="true"`). В обычном браузере по адресу сервера настройка не нужна — используется текущий origin.

Установка: `adb install -r dist/NetTools-debug.apk` или скопировать APK на устройство.

## Структура

```
NetTools/
  Cargo.toml             Rust-сервер (tokio, hyper, rustls, url, serde_json, x509-parser; flate2 для сборки)
  Cargo.lock
  build.rs               встраивание web/ в бинарник: gzip-9, ETag, MIME (22 файла)
  src/
    main.rs              HTTP-сервер: статика, /proxy, /scan, /resolve, /cve, /outage, /speedtest, /wifi/*, /health, CORS/preflight
    speedtest.rs         вторая проверка скорости через speedtest.net: поиск узла, пинг, загрузка, отдача, фоновые задания и живые сэмплы
    vuln.rs              анализ уязвимостей портов/баннеров/TLS/HTTP-заголовков и парсеры CIRCL, todayscves.com, secure.com/cve, cve.org
    wifi.rs              статус инструментов и серверный подбор через aircrack-ng
    vpn/                 интеграция ANWSC(VPN): /vpn/* (статус, разбор конфигов и подписок, хранилище профилей, endpoint, сетевой тест, обновления; модули перенесены из ANWSC(VPN), MIT)
    outage.rs            Detector404 и Downdetector: парсинг страниц, кэш
    ai.rs                /ai: прокси к OpenAI-совместимым API, Anthropic/Claude Code, Ollama и LM Studio (allowlist хостов, ключ транзитом, русские ошибки)
  scripts/
    smoke-test.sh        автоматические проверки сервера (curl) на тестовом порту
    install-vpn-tools.sh установка системных VPN-модулей на Linux (wireguard-tools, openvpn, sing-box 1.12+)
    test-cap.js          проверка pcap-экспорта (Node, без браузера)
    test-wifi.js         тест разбора 802.11 pcap и подбора WPA2 (Node + WebCrypto)
    test-ui.js           smoke-тест интерфейса в лёгком DOM-моке (Node, без браузера)
    install-wifit3.sh    установка wifit3 (клон в wifi/ + venv)
  web/
    index.html           разметка: Скорость / Хост / Диагностика / Сайт / Сеть / VPN / История + отдельная кнопка настроек (API-сервисы, AI-агенты и чат) в шапке
    styles.css           тёмная/светлая темы, 5 акцентов, компактный режим, адаптив, графики и анализатор ошибок
    sound.js             WebAudio-движок звуков замера (9 режимов)
    diag.js              диагностика (17 проверок) и проверка сайтов (12 шагов)
    cap.js               захват HTTP-трафика приложения, экспорт .pcap и JSON
    capui.js             интерфейс захвата: список кадров, фильтры, график, карточка кадра
    net.js               сканер портов и вывод анализа уязвимостей, кнопка CVE онлайн
    wifi.js              WPS PIN (wifit3), разбор 802.11 pcap, PMKID/рукопожатие, WebCrypto-подбор, hc22000
    wifiui.js            интерфейс Wi-Fi-аудита (статус, PIN, .pcap, подбор, aircrack-ng)
    outage.js            проверка сбоев Detector404 и Downdetector
    vpn.js               вкладка VPN: проверка конфигов, загрузка подписок, сетевой тест, обновления ANWSC(VPN)
    api.js               API-сервисы и AI: 2ip.io, VirusTotal (домен/URL/IP/хеш, x-apikey), AI-анализ, AI-чат (Claude Code/LM Studio/Ollama), валидация и хранение ключей
    server.js            адрес сервера ANWSC(A) для APK/локальной сети и перенаправление fetch
    app.js               логика: тест скорости, карточка/протокол, рейтинг, check-host, узлы, отчёты, история и график динамики
    errors.js            анализатор ошибок: перехват, классификация, рекомендации, график, отчёт и экспорт
    settings.js          «Настройки»: тема/акцент/плотность, вкладка запуска, самодиагностика, экспорт/сброс
    sw.js                service worker (network-first, кэш на случай офлайна)
    wordlists/default.txt словарь паролей по умолчанию (встроен в бинарник)
    manifest.webmanifest PWA-манифест
    icons/               иконки приложения
  android/               WebView-обёртка (Java, package com.nettools.app)
  dist/                  готовые сборки: NetTools-debug.apk и nettools-server
```

## Источники

- Скорость и диагностика: `https://speedtest-ru.ru` — `/backend/ip`, `/backend/servers`, `/backend/session`, `/backend/ping`, `/backend/download`, `/backend/upload`, `/backend/result`, `/backend/rate`, `/backend/checks`, `/backend/site`, `/backend/site/inspect`, `/backend/ws`, `cloudflare-dns.com` / `dns.google`
- Проверки: `https://check-host.net` — `/nodes/hosts`, `/check-ping|http|dns|tcp|udp`, `/check-result/{id}`
- Сбои: `https://detector404.ru/{slug}` (публичная страница сервиса), `https://downdetector.com/status/{slug}/` (ссылка для пользователя)
- CVE: `https://cve.circl.lu/api/search/{vendor}/{product}` (CIRCL/NVD), `https://todayscves.com/search.php?q=...`, `https://www.secure.com/cve/search?q=...`, `https://www.cve.org/restapiv1/search`
- IP и провайдер: `https://api.2ip.io/`
- Репутация: `https://www.virustotal.com/api/v3/` (ключ пользователя)
- AI: OpenAI-совместимые API (`/chat/completions`): OpenAI, DeepSeek, OpenRouter, Groq, Mistral, xAI, Together, Perplexity, Google Gemini; Anthropic/Claude Code (`/v1/messages`); локальные Ollama (`/api/chat`) и LM Studio (`/v1`)
- VPN: системные модули `wg-quick`, `awg-quick`, `openvpn`, `sing-box` (установка: `sudo bash scripts/install-vpn-tools.sh`); [ANWSC(VPN)](https://github.com/plevokvselennoy47/anwsc-vpn-) (MIT) — разбор/валидация VPN-конфигов, HTTPS-подписки, сетевой тест и release-манифест `https://raw.githubusercontent.com/plevokvselennoy47/anwsc-vpn-/main/release`
- Wi-Fi: `https://github.com/derv82/wifit3` (GPL-2.0; адаптированы WPS PIN-алгоритмы и логика разбора), `aircrack-ng` (офлайн-подбор по .pcap)
