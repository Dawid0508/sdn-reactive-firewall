#!/usr/bin/env bash
# Usługi hosta-ofiary (h2). Uruchamiać z xterma h2:
#
#     bash traffic/victim.sh
#
# Wystawia serwer HTTP, trzy instancje iperf3 oraz odbiornik UDP.
# Trzy porty iperf3 zamiast jednego, bo pojedynczy serwer iperf3
# obsługuje tylko jeden test naraz - przy jednym porcie przepływy
# nie nakładałyby się na siebie.

set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WWW="$HERE/www"
HTTP_PORT=80
IPERF_PORTS=(5201 5202 5203)
UDP_PORT=9999
PIDS=()

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

missing=0
for tool in python3 iperf3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "BRAK: $tool"; missing=1; }
done
if [ "$missing" -ne 0 ]; then
    echo
    echo "Instalacja: sudo apt install -y iperf3 python3"
    exit 1
fi

# Pliki o różnej wielkości, żeby odpowiedzi HTTP nie były identyczne.
if [ ! -d "$WWW" ]; then
    log "Tworzę zawartość serwisu w $WWW"
    mkdir -p "$WWW"
    printf '<html><body><h1>Serwis testowy SSP</h1></body></html>\n' > "$WWW/index.html"
    for size in 4 32 256 1024; do
        head -c "${size}000" /dev/urandom | base64 > "$WWW/plik-${size}k.txt"
    done
fi

cleanup() {
    echo
    log "Zatrzymuję usługi..."
    for pid in "${PIDS[@]:-}"; do
        [ -n "$pid" ] && kill "$pid" 2>/dev/null
    done
    wait 2>/dev/null
    log "Zatrzymane."
}
trap 'cleanup; exit 0' INT TERM

log "Serwer HTTP na porcie $HTTP_PORT (katalog $WWW)"
python3 -m http.server "$HTTP_PORT" --directory "$WWW" >/dev/null 2>&1 &
PIDS+=($!)

for port in "${IPERF_PORTS[@]}"; do
    log "iperf3 na porcie $port"
    iperf3 --server --port "$port" >/dev/null 2>&1 &
    PIDS+=($!)
done

log "Odbiornik UDP na porcie $UDP_PORT"
python3 "$HERE/udp_sink.py" "$UDP_PORT" &
PIDS+=($!)

sleep 1
for pid in "${PIDS[@]}"; do
    if ! kill -0 "$pid" 2>/dev/null; then
        log "BLAD: jedna z uslug nie wystartowala; sprawdz zajete porty."
        cleanup
        exit 1
    fi
done
echo
log "Usługi działają. Ctrl-C kończy."
wait
