#!/usr/bin/env bash
# Установка wifit3 (https://github.com/derv82/wifit3) для офлайн-аудита Wi-Fi.
# Важно: wifit3 — TUI-инструмент с собственным USB-стеком. Для реального захвата
# нужны: root, CAP_NET_RAW/CAP_NET_ADMIN, поддерживаемый USB Wi-Fi адаптер
# (см. docs/SUPPORTED-HARDWARE.md в репозитории) и отключённый NetworkManager.
# В PRoot/Android и без USB-адаптера сервер покажет wifit3 как «недоступен для захвата»,
# а разбор .pcap, WPS PIN, PMKID и подбор пароля работают в браузере и через aircrack-ng.
set -euo pipefail
cd "$(dirname "$0")/.."
DIR="wifi/wifit3"
PY="${PYTHON:-python3}"
if [ ! -d "$DIR/src/wifit3" ]; then
  mkdir -p wifi
  echo "Клонируем wifit3 в $DIR…"
  git clone --depth 1 https://github.com/derv82/wifit3 "$DIR"
else
  echo "Репозиторий wifit3 уже есть: $DIR"
fi
echo "Проверяем aircrack-ng…"
if ! command -v aircrack-ng >/dev/null 2>&1; then
  if command -v apk >/dev/null 2>&1; then
    echo "Установите aircrack-ng: apk add aircrack-ng"
  elif command -v apt-get >/dev/null 2>&1; then
    echo "Установите aircrack-ng: sudo apt-get install aircrack-ng"
  else
    echo "Установите aircrack-ng средствами вашего дистрибутива"
  fi
fi
if [ "${SKIP_PIP:-0}" = "1" ]; then
  echo "SKIP_PIP=1 — пропускаем установку Python-зависимостей wifit3."
  exit 0
fi
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "python3 не найден — установите Python 3.10+ и повторите."
  exit 1
fi
if [ ! -x "wifi/venv/bin/wifit3" ]; then
  "$PY" -m venv wifi/venv
  wifi/venv/bin/pip install --upgrade pip >/dev/null
  echo "Устанавливаем wifit3 в wifi/venv (PyUSB, Textual и др.)…"
  wifi/venv/bin/pip install -e "$DIR"
fi
echo
echo "Готово. Запуск (нужны root и USB-адаптер):"
echo "  ./wifi/venv/bin/wifit3"
echo "Статус инструментов в приложении: http://localhost:8080 → вкладка «Сеть» → «Аудит Wi-Fi»."
echo "Правовая заметка: используйте только собственные сети и сети с разрешения владельца."
