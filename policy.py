"""Logika niezalezna od Ryu: klasyfikacja, match i pomiar predkosci."""
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Optional

VICTIM = "10.0.0.2"
HOSTS = {
    1: ("10.0.0.1", "00:00:00:00:00:01"),
    2: ("10.0.0.2", "00:00:00:00:00:02"),
    3: ("10.0.0.3", "00:00:00:00:00:03"),
}
MAC_TO_PORT = {mac: port for port, (_, mac) in HOSTS.items()}
CLIENT_PORTS = (1, 3)
SERVICES = {1: (), 6: (80, 5201, 5202, 5203), 17: (5201, 5202, 5203, 9999)}
PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}
DEFAULT_THRESHOLDS = {1: 100.0, 6: 4000.0, 17: 3500.0}


@dataclass(frozen=True)
class TrafficKey:
    in_port: int
    src: Optional[str]  # None: IP niezgodne z przypisaniem portu
    proto: int
    dport: Optional[int] = None

    def match_fields(self):
        fields = {"in_port": self.in_port, "eth_type": 0x0800,
                  "ipv4_dst": VICTIM, "ip_proto": self.proto}
        if self.src is not None:
            fields["ipv4_src"] = self.src
        if self.dport is not None:
            fields["tcp_dst" if self.proto == 6 else "udp_dst"] = self.dport
        return fields

    def covers(self, other):
        return (self.in_port == other.in_port and self.proto == other.proto
                and (self.src is None or self.src == other.src)
                and (self.dport is None or self.dport == other.dport))

    def as_dict(self):
        return {"in_port": self.in_port, "src": self.src,
                "dst": VICTIM, "protocol": PROTO_NAMES[self.proto],
                "dst_port": self.dport, "spoof_fallback": self.src is None}


def monitoring_rules():
    """Rozlaczna klasyfikacja przez priorytety; kazdy pakiet liczy sie raz."""
    for in_port in CLIENT_PORTS:
        for proto, ports in SERVICES.items():
            for src, base_priority in ((HOSTS[in_port][0], 100), (None, 50)):
                yield base_priority, TrafficKey(in_port, src, proto)
                for dport in ports:
                    yield base_priority + 10, TrafficKey(in_port, src, proto, dport)


def candidate_from_alert(mac, src, dst, proto, dport=None):
    """Tylko cel i brzegi Minineta. MAC pozwala rozpoznac IP spoofing."""
    in_port = MAC_TO_PORT.get(str(mac).lower())
    if in_port not in CLIENT_PORTS or dst != VICTIM or proto not in SERVICES:
        return None
    try:
        IPv4Address(src)
    except (ValueError, TypeError):
        return None
    if proto == 1:
        dport = None
    elif not isinstance(dport, int) or not 0 <= dport <= 65535:
        return None
    expected_ip = HOSTS[in_port][0]
    return TrafficKey(in_port, src if src == expected_ip else None, proto, dport)


class RateTracker:
    """Delta licznikow OpenFlow / czas miedzy pelnymi probkami."""
    def __init__(self, thresholds=None, consecutive=2, max_gap=4.0):
        self.thresholds = dict(thresholds or DEFAULT_THRESHOLDS)
        self.consecutive = consecutive
        self.max_gap = max_gap
        self.previous = {}
        self.streak = {}

    def reset(self):
        self.previous.clear()
        self.streak.clear()

    def sample(self, counts, now, blocked=()):
        """Zwraca wszystkie poprawne pomiary: (key, pps, streak, alarm)."""
        measurements = []
        blocked = tuple(blocked)
        for key, count in counts.items():
            if count < 0 or count >= 2**64 - 1:
                self.streak.pop(key, None)
                self.previous.pop(key, None)
                continue
            prev = self.previous.get(key)
            self.previous[key] = (count, now)
            if prev is None:
                self.streak[key] = 0
                continue
            old_count, old_time = prev
            dt = now - old_time
            if dt <= 0 or dt > self.max_gap or count < old_count:
                self.streak[key] = 0
                continue
            pps = (count - old_count) / dt
            if any(rule.covers(key) for rule in blocked):
                self.streak[key] = 0
                measurements.append((key, pps, 0, False))
                continue
            streak = self.streak.get(key, 0) + 1 if pps > self.thresholds[key.proto] else 0
            self.streak[key] = streak
            measurements.append((key, pps, streak, streak >= self.consecutive))
        for key in list(self.previous):
            if key not in counts:
                self.previous.pop(key, None)
                self.streak.pop(key, None)
        return measurements
