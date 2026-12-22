#!/usr/bin/env bash
# Instaluje narzędzia potrzebne do generowania ruchu.
# Uruchamiać raz, na maszynie z Mininetem (nie w xtermie hosta):
#
#     sudo bash traffic/install-deps.sh

set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Uruchom przez sudo."
    exit 1
fi

apt-get update
apt-get install -y \
    iperf3 \
    hping3 \
    nmap \
    curl \
    iputils-ping \
    iproute2 \
    tcpdump \
    xterm \
    python3

echo
echo "Zainstalowane. Sprawdzenie:"
for tool in iperf3 hping3 nmap curl ping python3; do
    printf '  %-10s %s\n' "$tool" "$(command -v "$tool" || echo BRAK)"
done
