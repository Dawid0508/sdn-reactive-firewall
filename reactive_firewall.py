"""Ryu / OpenFlow 1.3. Dedykowane stanowisko SSP: tylko s1 (DPID 1)."""
import array
import json
import os
import time
from pathlib import Path

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.lib import hub, snortlib
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, icmp
from ryu.ofproto import ofproto_v1_3

from policy import HOSTS, DEFAULT_THRESHOLDS, PROTO_NAMES, RateTracker, monitoring_rules, candidate_from_alert

MONITOR_PREFIX = 0x1000000000000000
BLOCK_PREFIX = 0x2000000000000000
PREFIX_MASK = 0xf000000000000000
BLOCK_PRIORITY = 300
DPID = 1


def setting(name, default, cast, minimum, maximum):
    value = cast(os.getenv(name, str(default)))
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be in [{minimum}, {maximum}]")
    return value


class ReactiveFirewall(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {"snortlib": snortlib.SnortLib}

    def __init__(self, *args, **kwargs):
        super(ReactiveFirewall, self).__init__(*args, **kwargs)
        self.mode = os.getenv("FW_MODE", "rate").lower()
        if self.mode not in ("baseline", "rate", "snort"):
            raise ValueError("FW_MODE: baseline, rate lub snort")
        self.interval = setting("FW_INTERVAL", 1.0, float, 0.25, 10.0)
        self.consecutive = setting("FW_CONSECUTIVE", 2, int, 1, 20)
        self.idle = setting("FW_IDLE_TIMEOUT", 5, int, 1, 65535)
        self.hard = setting("FW_HARD_TIMEOUT", 15, int, 1, 65535)
        if self.idle > self.hard:
            raise ValueError("FW_IDLE_TIMEOUT nie moze przekroczyc FW_HARD_TIMEOUT")
        self.thresholds = {
            proto: setting("FW_" + PROTO_NAMES[proto] + "_PPS", default, float, 1, 1e9)
            for proto, default in DEFAULT_THRESHOLDS.items()
        }
        self.tracker = RateTracker(self.thresholds, self.consecutive, 4*self.interval)
        self.dp = None
        self.ready = False
        self.setup_barrier = None
        self.setup_xids = set()
        self.setup_failed = False
        self.monitor_keys = {}
        self.active = {}  # cookie -> dict (key, timestamp, xid)
        self.pending_barriers = {}
        self.pending_stats = None
        self.serial = 0
        self.logfile = Path(os.getenv("FW_LOG", "results/events.jsonl"))
        self.logfile.parent.mkdir(parents=True, exist_ok=True)
        self.snort = kwargs["snortlib"]
        if self.mode == "snort":
            self.snort.set_config({"unixsock": True})
            self.snort.start_socket_server()
        self._event("start", thresholds=self.thresholds, interval=self.interval,
                    consecutive=self.consecutive, idle=self.idle, hard=self.hard)
        self.monitor_thread = hub.spawn(self._monitor)

    def _event(self, event, **fields):
        record = {"event": event, "mode": self.mode, "epoch": time.time(),
                  "monotonic": time.monotonic(), **fields}
        line = json.dumps(record, sort_keys=True, ensure_ascii=False)
        try:
            with self.logfile.open("a", encoding="utf-8") as file:
                file.write(line + "\n")
        except OSError:
            self.logger.exception("Nie mozna zapisac %s", self.logfile)
        if event != "sample":
            self.logger.info("%s %s", event.upper(), json.dumps(fields, ensure_ascii=False))

    def _send(self, dp, msg):
        dp.set_xid(msg)
        dp.send_msg(msg)
        return msg.xid

    def _add(self, dp, table, priority, fields, instructions, cookie=0,
             idle=0, hard=0, notify=False):
        p, o = dp.ofproto_parser, dp.ofproto
        flow = p.OFPFlowMod(datapath=dp, cookie=cookie, table_id=table,
                            command=o.OFPFC_ADD, priority=priority,
                            idle_timeout=idle, hard_timeout=hard,
                            match=p.OFPMatch(**fields), instructions=instructions,
                            flags=o.OFPFF_SEND_FLOW_REM if notify else 0)
        return self._send(dp, flow)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features(self, ev):
        dp = ev.msg.datapath
        if dp.id != DPID:
            self.logger.warning("Ignoruje obcy DPID %s", dp.id)
            return
        self.dp = dp
        self.ready = False
        self.setup_failed = False
        self.setup_xids.clear()
        self.pending_stats = None
        self.active.clear()
        self.pending_barriers.clear()
        self.tracker.reset()
        self.monitor_keys.clear()
        p, o = dp.ofproto_parser, dp.ofproto
        # Ten kontroler jest jedynym wlascicielem dedykowanego s1.
        clear = p.OFPFlowMod(datapath=dp, table_id=o.OFPTT_ALL,
                             command=o.OFPFC_DELETE, out_port=o.OFPP_ANY,
                             out_group=o.OFPG_ANY, match=p.OFPMatch())
        self.setup_xids.add(self._send(dp, clear))

        # Table 1: forwarding MAC w znanej topologii. Port 4 tylko mirroring.
        for in_port in HOSTS:
            for out_port, (_, mac) in HOSTS.items():
                if in_port != out_port:
                    action = p.OFPActionOutput(out_port)
                    inst = [p.OFPInstructionActions(o.OFPIT_APPLY_ACTIONS, [action])]
                    self.setup_xids.add(self._add(dp, 1, 100,
                        {"in_port": in_port, "eth_dst": mac}, inst))
            actions = [p.OFPActionOutput(port) for port in HOSTS if port != in_port]
            inst = [p.OFPInstructionActions(o.OFPIT_APPLY_ACTIONS, actions)]
            self.setup_xids.add(self._add(dp, 1, 10, {
                "in_port": in_port, "eth_dst": "ff:ff:ff:ff:ff:ff"}, inst))
        # Table 0: przejscie do tablicy MAC tylko z portow uzytkowych.
        for port in HOSTS:
            self.setup_xids.add(self._add(dp, 0, 1, {"in_port": port},
                                          [p.OFPInstructionGotoTable(1)]))
        for index, (priority, key) in enumerate(monitoring_rules(), 1):
            cookie = MONITOR_PREFIX | index
            self.monitor_keys[cookie] = key
            self.setup_xids.add(self._add(dp, 0, priority, key.match_fields(),
                                          [p.OFPInstructionGotoTable(1)], cookie))
        self.setup_barrier = self._send(dp, p.OFPBarrierRequest(dp))
        self._event("setup_requested", dpid=dp.id, monitoring_rules=len(self.monitor_keys))
        # Brak table-miss = niezidentyfikowane porty/ruch nie sa przekazywane.

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def disconnected(self, ev):
        if ev.datapath is self.dp:
            self.ready = False
            self.dp = None
            self.pending_stats = None
            self.active.clear()
            self.pending_barriers.clear()
            self.tracker.reset()
            self._event("disconnected")

    def _monitor(self):
        while True:
            hub.sleep(self.interval)
            if self.mode != "rate" or not self.ready or self.dp is None:
                continue
            now = time.monotonic()
            if self.pending_stats:
                if now - self.pending_stats["sent"] <= self.interval * 3:
                    continue
                self._event("stats_timeout")
                self.pending_stats = None
                self.tracker.reset()
            dp = self.dp
            req = dp.ofproto_parser.OFPFlowStatsRequest(
                dp, table_id=0, cookie=MONITOR_PREFIX, cookie_mask=PREFIX_MASK)
            dp.set_xid(req)
            self.pending_stats = {"xid": req.xid, "sent": now, "counts": {}}
            dp.send_msg(req)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats(self, ev):
        msg = ev.msg
        state = self.pending_stats
        if (self.mode != "rate" or not self.ready or msg.datapath is not self.dp
                or state is None or state["xid"] != msg.xid):
            return
        for stat in msg.body:
            key = self.monitor_keys.get(stat.cookie)
            if key is not None:
                state["counts"][key] = stat.packet_count
        if msg.flags & self.dp.ofproto.OFPMPF_REPLY_MORE:
            return
        self.pending_stats = None
        blocked = [block["key"] for block in self.active.values()]
        for key, pps, streak, alarm in self.tracker.sample(
                state["counts"], time.monotonic(), blocked):
            if pps > 0:
                self._event("sample", **key.as_dict(), pps=round(pps, 2),
                            streak=streak, threshold=self.thresholds[key.proto])
            if alarm:
                self._block(key, "rate", pps=round(pps, 2), streak=streak)

    @set_ev_cls(snortlib.EventAlert, MAIN_DISPATCHER)
    def snort_alert(self, ev):
        if self.mode != "snort" or not self.ready:
            return
        try:
            msg = ev.msg
            raw = msg.alertmsg
            if isinstance(raw, (tuple, list)) and raw and isinstance(raw[0], bytes):
                label = b"".join(raw)
            else:
                label = bytes(raw)
            label = label.split(b"\x00", 1)[0].decode("utf-8", "replace")
            signature = next((name for name in ("SSP_ICMP_RATE", "SSP_TCP_SYN_RATE", "SSP_UDP_RATE")
                              if name in label), None)
            if signature is None:
                return
            pkt = packet.Packet(array.array("B", msg.pkt))
            eth = pkt.get_protocol(ethernet.ethernet)
            ip = pkt.get_protocol(ipv4.ipv4)
            if not eth or not ip:
                return
            dport = None
            if signature == "SSP_TCP_SYN_RATE":
                segment = pkt.get_protocol(tcp.tcp)
                if ip.proto != 6 or not segment or not (segment.bits & 0x02) or segment.bits & 0x10:
                    return
                dport = segment.dst_port
            elif signature == "SSP_UDP_RATE":
                segment = pkt.get_protocol(udp.udp)
                if ip.proto != 17 or not segment:
                    return
                dport = segment.dst_port
            elif ip.proto != 1 or not pkt.get_protocol(icmp.icmp):
                return
            key = candidate_from_alert(eth.src, ip.src, ip.dst, ip.proto, dport)
        except Exception:
            self.logger.exception("Nieprawidlowa wiadomosc AlertPkt")
            return
        if key is not None:
            self._block(key, "snort", signature=signature, observed_ip=ip.src, mac=eth.src)

    def _block(self, key, source, **evidence):
        if not self.ready or self.dp is None:
            return
        if any(block["key"].covers(key) for block in self.active.values()):
            return  # Nie odnawiamy aktywnego hard_timeout kolejnymi alertami.
        dp = self.dp
        self.serial += 1
        cookie = BLOCK_PREFIX | self.serial
        detected = time.monotonic()
        self._event("detected", cookie=cookie, detector=source, **key.as_dict(), **evidence)
        xid = self._add(dp, 0, BLOCK_PRIORITY + 10 * (key.src is not None) + (key.dport is not None),
                        key.match_fields(), [], cookie,
                        self.idle, self.hard, notify=True)
        self.active[cookie] = {"key": key, "detected": detected, "flow_xid": xid}
        barrier_xid = self._send(dp, dp.ofproto_parser.OFPBarrierRequest(dp))
        self.pending_barriers[barrier_xid] = cookie
        self._event("block_requested", cookie=cookie, **key.as_dict(),
                    idle_timeout=self.idle, hard_timeout=self.hard)

    @set_ev_cls(ofp_event.EventOFPBarrierReply, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def barrier_reply(self, ev):
        msg = ev.msg
        if msg.datapath is not self.dp:
            return
        if msg.xid == self.setup_barrier:
            self.setup_xids.clear()
            self.ready = not self.setup_failed
            self._event("ready" if self.ready else "setup_failed", dpid=self.dp.id)
            return
        cookie = self.pending_barriers.pop(msg.xid, None)
        block = self.active.get(cookie)
        if block:
            self._event("block_confirmed", cookie=cookie, **block["key"].as_dict(),
                        controller_ms=round((time.monotonic()-block["detected"])*1000, 3))

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def flow_removed(self, ev):
        msg = ev.msg
        if msg.datapath is not self.dp or msg.cookie & PREFIX_MASK != BLOCK_PREFIX:
            return
        block = self.active.pop(msg.cookie, None)
        if not block:
            return
        for key in list(self.tracker.streak):
            if block["key"].covers(key):
                self.tracker.streak[key] = 0
        for xid, cookie in list(self.pending_barriers.items()):
            if cookie == msg.cookie:
                self.pending_barriers.pop(xid, None)
        o = self.dp.ofproto
        reasons = {o.OFPRR_IDLE_TIMEOUT: "idle_timeout", o.OFPRR_HARD_TIMEOUT: "hard_timeout",
                   o.OFPRR_DELETE: "delete"}
        self._event("block_removed", cookie=msg.cookie, **block["key"].as_dict(),
                    reason=reasons.get(msg.reason, str(msg.reason)),
                    dropped_packets=msg.packet_count, dropped_bytes=msg.byte_count,
                    duration_s=msg.duration_sec + msg.duration_nsec/1e9)

    @set_ev_cls(ofp_event.EventOFPErrorMsg, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def error(self, ev):
        msg = ev.msg
        if msg.datapath is not self.dp:
            return
        self._event("of_error", xid=msg.xid, type=msg.type, code=msg.code)
        if msg.xid in self.setup_xids or msg.xid == self.setup_barrier:
            self.setup_failed = True
            self.ready = False
        for cookie, block in list(self.active.items()):
            if block["flow_xid"] == msg.xid:
                self.active.pop(cookie, None)
                for xid, pending_cookie in list(self.pending_barriers.items()):
                    if pending_cookie == cookie:
                        self.pending_barriers.pop(xid, None)
                self._event("block_failed", cookie=cookie, **block["key"].as_dict())
