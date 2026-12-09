#!/usr/bin/env python3
"""Odbiornik UDP dla ruchu tła.

Pochłania datagramy i co sekundę wypisuje statystykę, żeby na demo
było widać, że ruch faktycznie dociera do ofiary.

    python3 udp_sink.py [port]
"""

import socket
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9999

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("0.0.0.0", PORT))
sock.settimeout(1.0)

print("UDP sink nasłuchuje na porcie %d" % PORT, flush=True)

packets = 0
octets = 0
last_report = time.time()

try:
    while True:
        try:
            data, _ = sock.recvfrom(4096)
            packets += 1
            octets += len(data)
        except socket.timeout:
            pass

        now = time.time()
        if now - last_report >= 1.0 and packets:
            print(
                "  odebrano %d pakietów / %d bajtów" % (packets, octets),
                flush=True,
            )
            packets = 0
            octets = 0
            last_report = now
except KeyboardInterrupt:
    print("\nKoniec.")
finally:
    sock.close()
