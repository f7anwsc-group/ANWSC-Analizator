#!/usr/bin/env bash
# Установка системных VPN-модулей для ANWSC(Analizator) / ANWSC(VPN) на Linux:
# WireGuard (wg-quick), OpenVPN и sing-box 1.12+ (VLESS Reality, Trojan, Shadowsocks, Hysteria2).
# AmneziaWG ставится из репозитория AmneziaVPN (awg-quick), при наличии — устанавливается.
# Запуск: sudo bash scripts/install-vpn-tools.sh   (или от root)
set -euo pipefail

if [ "$(id -u)" != "0" ]; then
  echo "Нужны права root: sudo bash scripts/install-vpn-tools.sh" >&2
  exit 1
fi

echo "== ANWSC(VPN): установка системных VPN-модулей =="
PKG=""
if command -v apt-get >/dev/null 2>&1; then PKG=apt
elif command -v dnf >/dev/null 2>&1; then PKG=dnf
elif command -v pacman >/dev/null 2>&1; then PKG=pacman
elif command -v apk >/dev/null 2>&1; then PKG=apk
fi

install_pkgs() {
  case "$PKG" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
    dnf) dnf install -y "$@" ;;
    pacman) pacman -Sy --noconfirm "$@" ;;
    apk) apk add --no-cache "$@" ;;
    *) echo "  менеджер пакетов не найден — установите вручную: $*"; return 1 ;;
  esac
}

echo "-- WireGuard (wg, wg-quick)"
if command -v wg >/dev/null 2>&1; then wg --version; else
  case "$PKG" in
    apt) install_pkgs wireguard-tools || true ;;
    dnf) install_pkgs wireguard-tools || true ;;
    pacman) install_pkgs wireguard-tools || true ;;
    apk) install_pkgs wireguard-tools || true ;;
    *) echo "  установите wireguard-tools вручную" ;;
  esac
fi

echo "-- OpenVPN"
if command -v openvpn >/dev/null 2>&1; then openvpn --version | head -1; else
  case "$PKG" in
    apt) install_pkgs openvpn || true ;;
    dnf) install_pkgs openvpn || true ;;
    pacman) install_pkgs openvpn || true ;;
    apk) install_pkgs openvpn || true ;;
    *) echo "  установите openvpn вручную" ;;
  esac
fi

echo "-- sing-box 1.12+ (VLESS Reality, Trojan, Shadowsocks, Hysteria2)"
need_singbox=1
if command -v sing-box >/dev/null 2>&1; then
  ver="$(sing-box version 2>/dev/null | head -1 || true)"
  echo "  найдено: $ver"
  if echo "$ver" | grep -Eq 'version [0-9]+\.([0-9]+)\.' ; then
    maj=$(echo "$ver" | sed -nE 's/.*version ([0-9]+)\.([0-9]+)\..*/\1 \2/p')
    set -- $maj
    if [ "${1:-0}" -gt 1 ] || { [ "${1:-0}" = "1" ] && [ "${2:-0}" -ge 12 ]; }; then need_singbox=0; fi
  fi
fi
if [ "$need_singbox" = "1" ]; then
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) sb_arch=amd64 ;;
    aarch64|arm64) sb_arch=arm64 ;;
    armv7l|armv7) sb_arch=armv7 ;;
    *) sb_arch="" ;;
  esac
  if [ -n "$sb_arch" ] && command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
    echo "  скачиваем sing-box ($sb_arch) с GitHub..."
    tmp="$(mktemp -d)"
    if curl -fsSL --max-time 90 -o "$tmp/sing-box.tar.gz" "https://github.com/SagerNet/sing-box/releases/latest/download/sing-box-linux-${sb_arch}.tar.gz" 2>/dev/null ||
       curl -fsSL --max-time 90 -o "$tmp/sing-box.tar.gz" "https://github.com/SagerNet/sing-box/releases/latest/download/sing-box-1.12.0-linux-${sb_arch}.tar.gz" 2>/dev/null; then
      tar -xzf "$tmp/sing-box.tar.gz" -C "$tmp" 2>/dev/null || true
      bin="$(find "$tmp" -type f -name sing-box | head -1 || true)"
      if [ -n "$bin" ]; then install -m 0755 "$bin" /usr/local/bin/sing-box; echo "  установлен: $(sing-box version | head -1)"; fi
    else
      echo "  не удалось скачать автоматически. Установите вручную: https://github.com/SagerNet/sing-box/releases (нужна версия 1.12+)"
    fi
    rm -rf "$tmp"
  else
    echo "  установите sing-box 1.12+ вручную: https://github.com/SagerNet/sing-box/releases"
  fi
fi

echo "-- AmneziaWG (awg, awg-quick, опционально)"
if command -v awg >/dev/null 2>&1; then awg --version 2>/dev/null | head -1 || true; else
  echo "  не установлен. Инструкция: https://docs.amnezia.org/documentation/amnezia-wg/ (пакеты amneziawg-tools / amneziawg-dkms)"
fi

echo
echo "Итог:"
for b in wg wg-quick awg awg-quick openvpn sing-box; do
  if command -v "$b" >/dev/null 2>&1; then printf '  %-10s %s\n' "$b" "$(command -v "$b")"; else printf '  %-10s не установлен\n' "$b"; fi
done
echo "Проверьте статус во вкладке «VPN» приложения ANWSC(Analizator)."
