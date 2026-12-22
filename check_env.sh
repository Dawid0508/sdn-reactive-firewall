#!/usr/bin/env bash
# Nie instaluje i niczego nie modyfikuje.
set -u
echo "=== System ==="
cat /etc/os-release | head -n 5
echo "=== Python / Mininet ==="
python3 --version
python3 -c 'from mininet.net import Mininet; print("Mininet Python3: OK")' 2>&1 || true
echo "=== Polecenia ==="
for cmd in mn ovs-vsctl ovs-ofctl ip xterm tcpdump iperf3 curl hping3 nmap snort; do
    printf '%-14s %s\n' "$cmd" "$(command -v "$cmd" || echo BRAK)"
done
echo "=== Open vSwitch ==="
ovs-vsctl --version 2>/dev/null | head -n 2 || true
echo "=== Ryu ==="
RYU="${RYU_MANAGER:-$HOME/ryu-venv/bin/ryu-manager}"
if [[ -x "$RYU" ]]; then "$RYU" --version 2>&1; else echo "BRAK: $RYU"; fi
echo "=== Snort ==="
if command -v snort >/dev/null; then snort -V 2>&1 | head -n 10; fi
echo "=== Testy logiki ==="
cd "$(dirname "${BASH_SOURCE[0]}")"
python3 -m unittest discover -s tests -v
