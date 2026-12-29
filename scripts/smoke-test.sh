#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="${BIN:-./target/release/nettools-server}"
if [ ! -x "$BIN" ]; then
  echo "Сначала соберите сервер: cargo build --release"
  exit 1
fi
PORT="${TEST_PORT:-18080}"
LOG="$(mktemp)"
TMPCFG="$(mktemp -d)"
PORT="$PORT" XDG_CONFIG_HOME="$TMPCFG" "$BIN" >"$LOG" 2>&1 &
PID=$!
trap 'kill "$PID" 2>/dev/null || true; rm -f "$LOG"; rm -rf "$TMPCFG"' EXIT
BASE="http://127.0.0.1:$PORT"
UP=0
for _ in $(seq 1 60); do
  if curl -sf -m 1 "$BASE/health" >/dev/null 2>&1; then UP=1; break; fi
  sleep 0.1
done
if [ "$UP" != "1" ]; then echo "Сервер не запустился:"; cat "$LOG"; exit 1; fi

PASS=0; FAIL=0
ok() { echo "  ok   $1"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL $1"; FAIL=$((FAIL + 1)); }
expect_eq() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (ожидалось '$3', получено '$2')"; fi; }
expect_contains() { if printf '%s' "$2" | grep -q -- "$3"; then ok "$1"; else bad "$1 (нет '$3' в ответе)"; fi; }

echo "== статика и ассеты"
expect_eq "GET /health" "$(curl -s -m 3 "$BASE/health")" '{"ok":true}'
for f in / /index.html /styles.css /app.js /diag.js /sound.js /cap.js /capui.js /net.js /wifi.js /wifiui.js /vpn.js /outage.js /api.js /server.js /errors.js /settings.js /wordlists/default.txt /sw.js /manifest.webmanifest /icons/icon.svg /icons/icon-192.png; do
  code="$(curl -s -m 3 -o /dev/null -w '%{http_code}' "$BASE$f")"
  expect_eq "GET $f" "$code" "200"
done
INDEX="$(curl -s -m 3 "$BASE/")"
expect_eq "отдельной вкладки API нет" "$(printf '%s' "$INDEX" | grep -c 'data-tab="integrations"' || true)" "0"
expect_contains "карточка API перенесена в настройки" "$INDEX" 'id="apiCard"'
expect_contains "AI-чат перенесён в настройки" "$INDEX" 'id="aiChatCard"'
expect_contains "поле ввода сообщения AI-чата" "$INDEX" 'id="aiChatInput"'
expect_eq "карточка API не дублируется" "$(printf '%s' "$INDEX" | grep -o 'id="apiCard"' | wc -l | tr -d ' ')" "1"
expect_contains "выбор типа VirusTotal и хеш" "$INDEX" 'value="files"'
expect_contains "вкладка VPN в разметке" "$INDEX" 'data-tab="vpn"'
expect_contains "панель VPN в разметке" "$INDEX" 'id="tab-vpn"'
expect_contains "поле VPN-конфига в разметке" "$INDEX" 'id="vpnConfig"'
expect_contains "выбор файлов протоколов VPN в разметке" "$INDEX" 'id="vpnFiles"'
expect_contains "карточка сохранённых VPN-профилей" "$INDEX" 'id="vpnProfilesCard"'
expect_contains "кнопка сохранения VPN-профиля" "$INDEX" 'id="vpnSave"'
expect_contains "ссылка на репозиторий ANWSC(VPN)" "$INDEX" 'github.com/plevokvselennoy47/anwsc-vpn-'
expect_contains "отдельная кнопка настроек в разметке" "$INDEX" 'id="settingsBtn"'
expect_contains "панель настроек в разметке" "$INDEX" 'id="tab-settings"'
expect_contains "кнопка возврата из настроек" "$INDEX" 'id="settingsBack"'
expect_contains "вкладка настроек убрана из нижней навигации" "$(printf '%s' "$INDEX" | grep -c 'data-tab="settings"' || true)" "0"
expect_contains "кнопка второй проверки speedtest.net" "$INDEX" 'id="speedBtnOokla"'
expect_contains "анализатор ошибок в разметке" "$INDEX" 'id="errorCard"'
expect_contains "графики истории и ошибок в разметке" "$INDEX" 'id="historyGraph"'
expect_contains "график распределения портов в разметке" "$INDEX" 'id="scanGraph"'
HDR="$(curl -s -m 3 -D - -o /dev/null -H 'Accept-Encoding: gzip' "$BASE/")"
expect_contains "gzip для index.html" "$HDR" "content-encoding: gzip"
expect_contains "ETag для index.html" "$HDR" "etag:"
ETAG="$(printf '%s' "$HDR" | tr -d '\r' | awk -F': ' 'tolower($1)=="etag"{print $2}')"
expect_eq "304 по If-None-Match" "$(curl -s -m 3 -o /dev/null -w '%{http_code}' -H "If-None-Match: $ETAG" "$BASE/")" "304"
expect_eq "404 для несуществующего файла" "$(curl -s -m 3 -o /dev/null -w '%{http_code}' "$BASE/nope.bin")" "404"
expect_eq "POST на статику -> 405" "$(curl -s -m 3 -o /dev/null -w '%{http_code}' -X POST "$BASE/")" "405"

echo "== синтаксис JS"
if command -v node >/dev/null 2>&1; then
  JS_OK=1
  for f in web/*.js; do node --check "$f" >/dev/null 2>&1 || { JS_OK=0; bad "node --check $f"; }; done
  [ "$JS_OK" = "1" ] && ok "node --check web/*.js"
  if [ -f scripts/test-cap.js ]; then
    if node scripts/test-cap.js >/dev/null 2>&1; then ok "pcap-экспорт (scripts/test-cap.js)"; else bad "pcap-экспорт (scripts/test-cap.js)"; fi
  fi
  if [ -f scripts/test-wifi.js ]; then
    if node scripts/test-wifi.js >/dev/null 2>&1; then ok "разбор 802.11 и подбор WPA2 (scripts/test-wifi.js)"; else bad "разбор 802.11 и подбор WPA2 (scripts/test-wifi.js)"; fi
  fi
  if [ -f scripts/test-ui.js ]; then
    if node scripts/test-ui.js >/dev/null 2>&1; then ok "интерфейс: скан, уязвимости, сбои, 2ip.io, VirusTotal, AI, Wi-Fi, адрес сервера (scripts/test-ui.js)"; else bad "интерфейс (scripts/test-ui.js)"; fi
  fi
else
  echo "  skip node не установлен"
fi

echo "== прокси"
expect_contains "чужой домен запрещён" "$(curl -s -m 5 "$BASE/proxy?url=https%3A%2F%2Fexample.com%2F")" '"error":"host_not_allowed"'
expect_contains "невалидный url" "$(curl -s -m 5 "$BASE/proxy?url=not-a-url")" '"error":"bad_url"'
NODES="$(curl -s -m 15 "$BASE/proxy?url=https%3A%2F%2Fcheck-host.net%2Fnodes%2Fhosts" || true)"
expect_contains "GET /proxy check-host.net" "$NODES" '"nodes"'
SITE="$(curl -s -m 20 -X POST -H 'Content-Type: application/json' -d '{"host":"example.com"}' "$BASE/proxy?url=https%3A%2F%2Fspeedtest-ru.ru%2Fbackend%2Fsite" || true)"
expect_contains "POST /proxy speedtest-ru.ru" "$SITE" '"display"'

echo "== /resolve и /scan"
expect_contains "DNS-резолв example.com" "$(curl -s -m 10 "$BASE/resolve?host=example.com")" '"ips"'
expect_contains "/resolve без host" "$(curl -s -m 5 "$BASE/resolve")" '"error":"bad_host"'
SCAN="$(curl -s -m 20 -X POST -H 'Content-Type: application/json' -d "{\"host\":\"127.0.0.1\",\"ports\":[1,2,$PORT]}" "$BASE/scan")"
expect_contains "скан находит открытый порт сервера" "$SCAN" '"open":1'
expect_contains "скан определяет HTTP-баннер" "$SCAN" 'HTTP/1.0 200 OK'
expect_contains "скан: закрытый порт" "$SCAN" '"state":"closed"'
expect_contains "скан: некорректный хост" "$(curl -s -m 5 -X POST -d '{"host":"bad host!","ports":[80]}' "$BASE/scan")" '"error":"bad_host"'
expect_contains "скан: пустой список портов" "$(curl -s -m 5 -X POST -d '{"host":"127.0.0.1","ports":[]}' "$BASE/scan")" '"error":"bad_ports"'
expect_contains "скан: порты вне диапазона игнорируются" "$(curl -s -m 5 -X POST -d '{"host":"127.0.0.1","ports":[0,70000]}' "$BASE/scan")" '"error":"bad_ports"'
expect_eq "скан: GET -> 405" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$BASE/scan")" "405"
expect_eq "скан: чужой Origin -> 403" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -X POST -H 'Origin: https://evil.example' -d '{"host":"127.0.0.1","ports":[80]}' "$BASE/scan")" "403"
expect_eq "/proxy без url -> 200 json" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$BASE/proxy")" "200"
D404="$(curl -s -m 20 "$BASE/proxy?url=https%3A%2F%2Fdetector404.ru%2Fgoogle" || true)"
expect_contains "прокси к detector404.ru разрешён" "$D404" 'class="llm"'

echo "== уязвимости"
expect_contains "скан возвращает блок vulns" "$SCAN" '"vulns"'
expect_contains "скан возвращает уровень риска" "$SCAN" '"level"'
CVEOUT="$(curl -s -m 30 "$BASE/cve?product=nginx%2Fnginx" || true)"
expect_contains "CVE-поиск: все базы в sources" "$CVEOUT" '"sources"'
expect_contains "CVE-поиск: CIRCL/NVD" "$CVEOUT" 'CIRCL/NVD'
expect_contains "CVE-поиск: todayscves.com" "$CVEOUT" 'todayscves.com'
expect_contains "CVE-поиск: secure.com/cve" "$CVEOUT" 'secure.com/cve'
expect_contains "CVE-поиск: cve.org" "$CVEOUT" 'cve.org'
expect_contains "CVE-поиск: список источников" "$CVEOUT" '"source":"CIRCL/NVD, todayscves.com, secure.com/cve, cve.org"'
expect_contains "CVE: плохой продукт" "$(curl -s -m 5 "$BASE/cve?product=bad")" '"message":"некорректный продукт'
expect_eq "CVE: POST -> 405" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -X POST "$BASE/cve?product=nginx/nginx")" "405"

echo "== Wi-Fi аудит"
expect_contains "статус инструментов" "$(curl -s -m 10 "$BASE/wifi/status")" '"ok":true'
expect_contains "статус содержит список tools" "$(curl -s -m 10 "$BASE/wifi/status")" '"aircrack_ng"'
expect_contains "wifit3 определяется (репозиторий/бинарь)" "$(curl -s -m 10 "$BASE/wifi/status")" '"wifit3'
expect_contains "crack: битый pcap" "$(curl -s -m 10 -X POST -H 'Content-Type: application/json' -d '{"pcap":"AAAA"}' "$BASE/wifi/crack")" '"error":"bad_pcap"'
expect_contains "crack: пустой запрос" "$(curl -s -m 10 -X POST -d '{}' "$BASE/wifi/crack")" '"error":"bad_pcap"'
expect_contains "crack: неверный base64" "$(curl -s -m 10 -X POST -d '{"pcap":"!!!"}' "$BASE/wifi/crack")" '"error":"bad_pcap"'
expect_eq "crack: GET -> 405" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$BASE/wifi/crack")" "405"
expect_eq "crack: чужой Origin -> 403" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -X POST -H 'Origin: https://evil.example' -d '{}' "$BASE/wifi/crack")" "403"

echo "== CORS и адрес сервера (Android/сеть)"
PRE="$(curl -s -m 5 -D - -o /dev/null -X OPTIONS -H 'Origin: null' -H 'Access-Control-Request-Method: POST' -H 'Access-Control-Request-Headers: content-type,x-apikey' "$BASE/ai")"
expect_contains "preflight file:// (Origin: null) -> 204" "$PRE" "204"
expect_contains "preflight разрешает x-apikey" "$PRE" "x-apikey"
expect_contains "preflight ACAO: null" "$PRE" "access-control-allow-origin: null"
expect_eq "preflight чужого Origin -> 403" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -X OPTIONS -H 'Origin: https://evil.example' "$BASE/scan")" "403"
expect_eq "preflight локальной сети (Host=Origin) -> 204" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -X OPTIONS -H "Origin: http://192.168.1.5:$TEST_PORT" -H "Host: 192.168.1.5:$TEST_PORT" "$BASE/scan")" "204"
expect_contains "POST /ai с Origin локальной сети не 403" "$(curl -s -m 5 -X POST -H "Origin: http://192.168.1.5:$TEST_PORT" -H "Host: 192.168.1.5:$TEST_PORT" -d '{}' "$BASE/ai")" '"error":"bad_base"'
expect_eq "POST /ai с Origin localhost.evil -> 403" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -X POST -H 'Origin: http://localhost.evil.example' -d '{}' "$BASE/ai")" "403"

echo "== API: 2ip.io, VirusTotal, AI"
expect_contains "прокси к api.2ip.io разрешён" "$(curl -s -m 20 "$BASE/proxy?url=https%3A%2F%2Fapi.2ip.io%2F" || true)" '"ip"'
expect_contains "прокси к virustotal.com разрешён (нужен ключ)" "$(curl -s -m 20 "$BASE/proxy?url=https%3A%2F%2Fwww.virustotal.com%2Fapi%2Fv3%2Fdomains%2Fgoogle.com" || true)" 'AuthenticationRequiredError'
expect_contains "прокси VirusTotal /files/ разрешён (нужен ключ)" "$(curl -s -m 20 "$BASE/proxy?url=https%3A%2F%2Fwww.virustotal.com%2Fapi%2Fv3%2Ffiles%2F$(printf 'a%.0s' $(seq 1 64))" || true)" 'AuthenticationRequiredError'
expect_eq "/ai: GET -> 405" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$BASE/ai")" "405"
expect_eq "/ai: чужой Origin -> 403" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -X POST -H 'Origin: https://evil.example' -d '{}' "$BASE/ai")" "403"
expect_contains "/ai: чужой хост запрещён" "$(curl -s -m 5 -X POST -d '{"base":"https://evil.example/v1","model":"m","apiKey":"k","messages":[{"role":"user","content":"hi"}]}' "$BASE/ai")" '"error":"host_not_allowed"'
expect_contains "/ai: без ключа" "$(curl -s -m 5 -X POST -d '{"base":"https://api.openai.com/v1","model":"gpt-4o-mini","apiKey":"","messages":[{"role":"user","content":"hi"}]}' "$BASE/ai")" '"error":"no_key"'
expect_contains "/ai: пустые сообщения" "$(curl -s -m 5 -X POST -d '{"base":"https://api.openai.com/v1","model":"gpt-4o-mini","apiKey":"sk-test","messages":[]}' "$BASE/ai")" '"error":"bad_messages"'
expect_contains "/ai: проверка хоста разрешена" "$(curl -s -m 5 "$BASE/ai/check?base=https%3A%2F%2Fapi.openai.com%2Fv1")" '"allowed":true'
expect_contains "/ai: проверка чужого хоста" "$(curl -s -m 5 "$BASE/ai/check?base=https%3A%2F%2Fevil.example%2Fv1")" '"error":"host_not_allowed"'
expect_contains "/ai: неверный base" "$(curl -s -m 5 -X POST -d '{"base":"http://api.openai.com/v1","model":"m","apiKey":"k","messages":[{"role":"user","content":"hi"}]}' "$BASE/ai")" '"error":"bad_base"'
expect_contains "/ai: Anthropic/Claude Code разрешён" "$(curl -s -m 5 "$BASE/ai/check?base=https%3A%2F%2Fapi.anthropic.com")" '"allowed":true'
expect_contains "/ai: Ollama localhost разрешён" "$(curl -s -m 5 "$BASE/ai/check?base=http%3A%2F%2F127.0.0.1%3A11434")" '"allowed":true'
expect_contains "/ai: LM Studio в локальной сети разрешён" "$(curl -s -m 5 "$BASE/ai/check?base=http%3A%2F%2F192.168.1.5%3A1234%2Fv1")" '"allowed":true'
expect_contains "/ai: Ollama без ключа не требует no_key" "$(curl -s -m 8 -X POST -d '{"provider":"ollama","base":"http://127.0.0.1:1","model":"llama3.1","apiKey":"","messages":[{"role":"user","content":"hi"}]}' "$BASE/ai")" '"error":"network"'
expect_contains "/ai: Anthropic без ключа -> no_key" "$(curl -s -m 5 -X POST -d '{"provider":"anthropic","base":"https://api.anthropic.com","model":"claude-sonnet-4-5","apiKey":"","messages":[{"role":"user","content":"hi"}]}' "$BASE/ai")" '"error":"no_key"'
expect_contains "/ai: ошибки на русском языке" "$(curl -s -m 5 -X POST -d '{"base":"https://api.openai.com/v1","model":"m","apiKey":"","messages":[{"role":"user","content":"hi"}]}' "$BASE/ai")" 'Укажите API-ключ или токен'
expect_contains "/ai: слишком длинный запрос" "$(curl -s -m 5 -X POST -d "{\"base\":\"https://api.openai.com/v1\",\"model\":\"m\",\"apiKey\":\"k\",\"messages\":[{\"role\":\"user\",\"content\":\"$(printf 'a%.0s' $(seq 1 61000))\"}]}" "$BASE/ai")" '"error":"too_long"'

echo "== speedtest.net (вторая проверка скорости, живой статус)"
ST_START="$(curl -s -m 10 -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/speedtest" || true)"
expect_contains "speedtest: задание создано" "$ST_START" '"service":"speedtest.net"'
ST_ID="$(printf '%s' "$ST_START" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')"
if [ -n "$ST_ID" ]; then
  ST_DONE=""
  for i in $(seq 1 50); do
    ST_JSON="$(curl -s -m 5 "$BASE/speedtest/status?id=$ST_ID" || true)"
    case "$ST_JSON" in
      *'"done":true'*) ST_DONE="$ST_JSON"; break;;
    esac
    sleep 1
  done
  expect_contains "speedtest: тест завершился" "$ST_DONE" '"done":true'
  expect_contains "speedtest: есть сервер Ookla" "$ST_DONE" '"sponsor"'
  expect_contains "speedtest: есть загрузка и отдача" "$ST_DONE" '"download_mbps"'
  expect_contains "speedtest: есть живые сэмплы" "$ST_DONE" '"download_samples":'
  expect_contains "speedtest: есть пинг" "$ST_DONE" '"ping_ms"'
else
  bad "speedtest: не получен id задания"
fi
ST_BAD="$(curl -s -m 5 "$BASE/speedtest/status?id=nope" || true)"
expect_contains "speedtest: неизвестное задание" "$ST_BAD" '"error":"not_found"'

echo "== сбои (Detector404 и Downdetector)"
OUT="$(curl -s -m 45 "$BASE/outage?host=google.com" || true)"
expect_contains "сбои: есть блок detector404" "$OUT" '"detector404"'
expect_contains "сбои: есть блок downdetector" "$OUT" '"downdetector"'
expect_contains "сбои: Detector404 распознал сервис" "$OUT" '"engine":"Detector404"'
expect_contains "сбои: некорректный хост" "$(curl -s -m 5 "$BASE/outage?host=bad%20host!")" '"error":"bad_host"'
expect_contains "сбои: IP не поддерживается как имя сервиса" "$(curl -s -m 30 "$BASE/outage?host=1.1.1.1" || true)" 'ip_not_supported'
expect_eq "сбои: POST -> 405" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -X POST "$BASE/outage?host=google.com")" "405"

echo "== VPN (интеграция ANWSC(VPN))"
VPNSTATUS="$(curl -s -m 15 "$BASE/vpn/status" || true)"
expect_contains "VPN: статус интеграции" "$VPNSTATUS" '"service":"anwsc-vpn"'
expect_contains "VPN: ссылка на исходный репозиторий" "$VPNSTATUS" 'plevokvselennoy47/anwsc-vpn-'
expect_contains "VPN: инструменты WireGuard/AmneziaWG/OpenVPN/sing-box" "$VPNSTATUS" '"wireguard"'
expect_contains "VPN: инструмент sing-box" "$VPNSTATUS" '"singbox"'
expect_contains "VPN: список протоколов" "$VPNSTATUS" '"vless-reality"'
WG='[Interface]\nPrivateKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAddress = 10.99.0.2\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=\nAllowedIps = 0.0.0.0/0\nEndpoint = vpn.example.test:51820\n'
VPNAN="$(curl -s -m 15 -X POST -H 'Content-Type: application/json' -d "{\"input\":\"$WG\"}" "$BASE/vpn/analyze" || true)"
expect_contains "VPN: WireGuard-конфиг распознан" "$VPNAN" '"ok":true'
expect_contains "VPN: протокол wireguard" "$VPNAN" '"protocol":"wireguard"'
expect_contains "VPN: endpoint извлечён" "$VPNAN" '"endpoint":"vpn.example.test:51820"'
expect_contains "VPN: секреты не возвращаются в ответе" "$VPNAN" '"hasSecret":true'
expect_eq "VPN: приватный ключ не утекает в ответ" "$(printf '%s' "$VPNAN" | grep -c 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8' || true)" "0"
expect_contains "VPN: некорректный конфиг -> русская ошибка" "$(curl -s -m 15 -X POST -H 'Content-Type: application/json' -d '{"input":"просто текст"}' "$BASE/vpn/analyze")" '"error":"vpn_invalid"'
expect_contains "VPN: пустой ввод" "$(curl -s -m 5 -X POST -H 'Content-Type: application/json' -d '{"input":""}' "$BASE/vpn/analyze")" '"error":"empty_input"'
expect_contains "VPN: http-ссылка на подписку отклонена" "$(curl -s -m 15 -X POST -H 'Content-Type: application/json' -d '{"url":"http://example.com/sub"}' "$BASE/vpn/fetch")" 'HTTPS'
expect_contains "VPN: локальный адрес подписки отклонён (SSRF)" "$(curl -s -m 15 -X POST -H 'Content-Type: application/json' -d '{"url":"https://127.0.0.1/sub"}' "$BASE/vpn/fetch")" '"error":"vpn_invalid"'
expect_contains "VPN: сетевой тест" "$(curl -s -m 15 "$BASE/vpn/network-test" || true)" '"ok":true'
expect_contains "VPN: проверка endpoint (1.1.1.1:53)" "$(curl -s -m 15 -X POST -H 'Content-Type: application/json' -d '{"host":"1.1.1.1","port":53}' "$BASE/vpn/endpoint" || true)" '"ok":true'
expect_contains "VPN: endpoint с задержкой TCP" "$(curl -s -m 15 -X POST -H 'Content-Type: application/json' -d '{"host":"1.1.1.1","port":53}' "$BASE/vpn/endpoint" || true)" '"latency_ms"'
expect_contains "VPN: endpoint с некорректным портом" "$(curl -s -m 5 -X POST -H 'Content-Type: application/json' -d '{"host":"1.1.1.1","port":0}' "$BASE/vpn/endpoint")" '"error":"bad_port"'
expect_contains "VPN: endpoint с некорректным хостом" "$(curl -s -m 5 -X POST -H 'Content-Type: application/json' -d '{"host":"bad host!","port":443}' "$BASE/vpn/endpoint")" '"error":"bad_host"'
expect_contains "VPN: endpoint с закрытым портом -> ok:false" "$(curl -s -m 15 -X POST -H 'Content-Type: application/json' -d '{"host":"127.0.0.1","port":9}' "$BASE/vpn/endpoint" || true)" '"ok":false'
expect_eq "VPN: профилей изначально нет" "$(curl -s -m 5 "$BASE/vpn/profiles" | grep -o '"count":[0-9]*' || true)" '"count":0'
SAVED="$(curl -s -m 15 -X POST -H 'Content-Type: application/json' -d "{\"input\":\"$WG\"}" "$BASE/vpn/profiles" || true)"
expect_contains "VPN: сохранение WireGuard-профиля" "$SAVED" '"count":1'
expect_contains "VPN: id профиля с протоколом" "$SAVED" '"id":"wireguard-'
expect_contains "VPN: профиль сохранён без утечки ключа" "$SAVED" '"ok":true'
expect_eq "VPN: приватный ключ не возвращается при сохранении" "$(printf '%s' "$SAVED" | grep -c 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8' || true)" "0"
VLESS='vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?security=reality&sni=example.com&fp=chrome&pbk=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&sid=ab12&type=tcp#Node'
expect_contains "VPN: сохранение VLESS-профиля" "$(curl -s -m 15 -X POST -H 'Content-Type: application/json' -d "{\"input\":\"$VLESS\"}" "$BASE/vpn/profiles" || true)" '"protocol":"vless-reality"'
PLIST="$(curl -s -m 5 "$BASE/vpn/profiles")"
expect_contains "VPN: список профилей содержит 2 записи" "$PLIST" '"count":2'
expect_contains "VPN: в списке есть WireGuard и VLESS" "$PLIST" '"protocolTitle":"WireGuard"'
expect_contains "VPN: в списке VLESS Reality" "$PLIST" '"protocolTitle":"VLESS Reality"'
expect_eq "VPN: секреты не отдаются в списке профилей" "$(printf '%s' "$PLIST" | grep -c 'PrivateKey\|AAECAwQFBgc' || true)" "0"
expect_contains "VPN: мусорный профиль не сохраняется" "$(curl -s -m 15 -X POST -H 'Content-Type: application/json' -d '{"input":"просто текст"}' "$BASE/vpn/profiles")" '"error":"vpn_invalid"'
expect_contains "VPN: пустой профиль" "$(curl -s -m 5 -X POST -H 'Content-Type: application/json' -d '{"input":""}' "$BASE/vpn/profiles")" '"error":"vpn_invalid"'
PID="$(printf '%s' "$SAVED" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')"
expect_contains "VPN: удаление профиля" "$(curl -s -m 5 -X POST -H 'Content-Type: application/json' -d "{\"id\":\"$PID\"}" "$BASE/vpn/profiles/delete")" '"ok":true'
expect_eq "VPN: после удаления остался 1 профиль" "$(curl -s -m 5 "$BASE/vpn/profiles" | grep -o '"count":[0-9]*' || true)" '"count":1'
expect_contains "VPN: некорректный id удаления" "$(curl -s -m 5 -X POST -H 'Content-Type: application/json' -d '{"id":"../etc/passwd"}' "$BASE/vpn/profiles/delete")" '"error":"vpn_invalid"'
expect_contains "VPN: статус показывает число профилей" "$(curl -s -m 15 "$BASE/vpn/status")" '"profilesCount":1'
expect_contains "VPN: vpn.js содержит проверку endpoint" "$(curl -s -m 5 "$BASE/vpn.js")" '/vpn/endpoint'
expect_contains "VPN: vpn.js поддерживает добавление файлов протоколов" "$(curl -s -m 5 "$BASE/vpn.js")" 'readAsText'
expect_eq "VPN: GET /vpn/endpoint -> 405" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$BASE/vpn/endpoint")" "405"
expect_eq "VPN: POST /vpn/status -> 405" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -X POST "$BASE/vpn/status")" "405"
expect_eq "VPN: GET /vpn/analyze -> 405" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$BASE/vpn/analyze")" "405"

echo
echo "Итого: $PASS пройдено, $FAIL провалено"
[ "$FAIL" = "0" ]
