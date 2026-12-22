#!/usr/bin/env bash
# Generator ruchu tła. Uruchamiać z xterma h3 (lub dowolnego hosta
# niebędącego atakującym):
#
#     bash traffic/background.sh                  # cel 10.0.0.2, bez końca
#     bash traffic/background.sh 10.0.0.2 120     # cel i czas w sekundach
#
# Zadania startują w tle w losowych odstępach, więc w danej chwili
# w sieci jest kilka równoległych przepływów o różnym czasie życia.
# O to chodzi: tablica przepływów ma się cały czas zmieniać, a nowe
# wpisy pojawiać zanim stare wygasną.

set -u

TARGET="${1:-10.0.0.2}"
DURATION="${2:-0}"          # 0 = bez limitu
HTTP_PORT=80
IPERF_PORTS=(5201 5202 5203)
UDP_PORT=9999
MAX_JOBS=6                  # górny limit równoległych przepływów

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

missing=0
for tool in iperf3 ping python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "BRAK: $tool"; missing=1; }
done
if [ "$missing" -ne 0 ]; then
    echo
    echo "Instalacja: sudo apt install -y iperf3 iputils-ping python3"
    exit 1
fi

if command -v curl >/dev/null 2>&1; then
    http_get() { curl --silent --max-time 10 --output /dev/null "$1"; }
elif command -v wget >/dev/null 2>&1; then
    http_get() { wget --quiet --timeout=10 --output-document=/dev/null "$1"; }
else
    http_get() {
        python3 - "$1" <<'PY'
import sys, urllib.request
try:
    urllib.request.urlopen(sys.argv[1], timeout=10).read()
except Exception:
    pass
PY
    }
fi

PAGES=(index.html plik-4k.txt plik-32k.txt plik-256k.txt plik-1024k.txt)

# --- pojedyncze przepływy ---------------------------------------------

flow_http() {
    local page="${PAGES[$((RANDOM % ${#PAGES[@]}))]}"
    http_get "http://${TARGET}:${HTTP_PORT}/${page}"
}

flow_tcp() {
    local port="${IPERF_PORTS[$((RANDOM % ${#IPERF_PORTS[@]}))]}"
    local secs=$((2 + RANDOM % 5))
    local rate=$((1 + RANDOM % 8))
    iperf3 --client "$TARGET" --port "$port" --time "$secs" \
           --bitrate "${rate}M" >/dev/null 2>&1
}

flow_udp_iperf() {
    local port="${IPERF_PORTS[$((RANDOM % ${#IPERF_PORTS[@]}))]}"
    local secs=$((2 + RANDOM % 4))
    iperf3 --client "$TARGET" --port "$port" --udp --time "$secs" \
           --bitrate "$((1 + RANDOM % 4))M" >/dev/null 2>&1
}

flow_udp_raw() {
    local count=$((20 + RANDOM % 80))
    python3 - "$TARGET" "$UDP_PORT" "$count" <<'PY'
import socket, sys, time, random
host, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
payload = bytes(random.getrandbits(8) for _ in range(256))
for _ in range(count):
    try:
        sock.sendto(payload, (host, port))
    except OSError:
        break
    time.sleep(0.02)
sock.close()
PY
}

flow_ping() {
    ping -c "$((3 + RANDOM % 8))" -i 0.3 "$TARGET" >/dev/null 2>&1
}

FLOWS=(flow_http flow_http flow_http flow_tcp flow_udp_iperf flow_udp_raw flow_ping)

# --- pętla główna ------------------------------------------------------

started=0
cleanup() {
    trap - INT TERM
    echo
    log "Zatrzymuję generator (uruchomionych przepływów: $started)"
    # Zatrzymujemy tylko zadania tego skryptu, a nie cala grupe procesow xterm.
    for pid in $(jobs -rp); do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
    exit 0
}
trap cleanup INT TERM

log "Ruch tła do ${TARGET}, limit równoległych przepływów: ${MAX_JOBS}"
if [ "$DURATION" -gt 0 ]; then
    log "Czas trwania: ${DURATION}s"
fi
log "Ctrl-C kończy."
echo

START_TS=$(date +%s)

while true; do
    if [ "$DURATION" -gt 0 ]; then
        now=$(date +%s)
        [ $((now - START_TS)) -ge "$DURATION" ] && break
    fi

    running=$(jobs -rp | wc -l | tr -d ' ')
    if [ "$running" -lt "$MAX_JOBS" ]; then
        name="${FLOWS[$((RANDOM % ${#FLOWS[@]}))]}"
        "$name" &
        started=$((started + 1))
        printf '[%s] -> %-16s (w locie: %d)\n' \
               "$(date +%H:%M:%S)" "${name#flow_}" "$((running + 1))"
    fi

    sleep "0.$((2 + RANDOM % 8))"
done

log "Koniec. Uruchomionych przepływów: $started"
wait 2>/dev/null
