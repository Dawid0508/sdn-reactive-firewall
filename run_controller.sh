#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
MODE="${1:-rate}"
case "$MODE" in baseline|rate|snort) ;; *) echo "Uzycie: $0 baseline|rate|snort"; exit 2 ;; esac
RYU="${RYU_MANAGER:-$HOME/ryu-venv/bin/ryu-manager}"
[[ -x "$RYU" ]] || { echo "Brak $RYU; zobacz START.md, sekcja instalacja."; exit 1; }
mkdir -p results
export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"
export FW_MODE="$MODE"
export FW_LOG="${FW_LOG:-results/${MODE}-$(date +%Y%m%d-%H%M%S).jsonl}"
echo "Tryb: $FW_MODE; log: $FW_LOG"
exec "$RYU" --ofp-listen-host 127.0.0.1 --ofp-tcp-listen-port 6653 reactive_firewall.py
