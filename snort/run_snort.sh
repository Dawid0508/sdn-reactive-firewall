#!/usr/bin/env bash
# Uruchomic tylko w xterm hosta ids w Mininecie. Wymaga Snort 2.9.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
command -v snort >/dev/null || { echo "Brak Snort. Sprawdz instrukcje instalacji."; exit 1; }
snort -V 2>&1 | grep -Eq 'Version 2\.' || { echo "Potrzebny Snort 2.x z -A unsock (nie Snort 3)."; exit 1; }
ip link show ids-eth0 >/dev/null || { echo "Uruchom w xterm hosta ids."; exit 1; }
[[ "$(id -u)" -eq 0 ]] || { echo "Uruchom w Mininet jako root."; exit 1; }
CONFIG="$(mktemp /tmp/ssp-snort-XXXXXX.conf)"
trap 'rm -f "$CONFIG"' EXIT
printf 'include %s/local.rules\n' "$HERE" > "$CONFIG"
# Sprawdzenie konfiguracji przed startem.
snort -T -i ids-eth0 -k none -c "$CONFIG"
if [[ "${1:-}" = "--check" ]]; then exit 0; fi
[[ -S /tmp/snort_alert ]] || { echo "Brak /tmp/snort_alert. Najpierw uruchom Ryu z FW_MODE=snort."; exit 1; }
echo "Snort IDS: ids-eth0 -> /tmp/snort_alert; Ctrl-C konczy."
snort -q -i ids-eth0 -k none -A unsock -l /tmp -c "$CONFIG"
