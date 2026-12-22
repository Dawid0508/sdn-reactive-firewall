"""Rejestr punktow odniesienia i podsumowanie surowych logow. Bez fikcyjnych danych."""
import argparse
import json
import re
import statistics
import time
from pathlib import Path

def read_jsonl(path):
    if not path:
        return []
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]

def marker(args):
    record = {"trial": args.trial, "phase": args.phase, "epoch": time.time()}
    p = Path(args.file)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")
    print(record)

def ping_stats(path):
    if not path:
        return None
    content = Path(path).read_text(errors="replace")
    rx = re.search(r"(\d+) packets transmitted,\s*(\d+) (?:packets )?received.*?([\d.]+)% packet loss", content)
    rtt = re.search(r"(?:rtt|round-trip) min/avg/max/(?:mdev|stddev) = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", content)
    return {"sent": int(rx[1]) if rx else None, "received": int(rx[2]) if rx else None,
            "loss_pct": float(rx[3]) if rx else None, "avg_rtt_ms": float(rtt[2]) if rtt else None}

def summary(args):
    events = read_jsonl(args.log)
    if not events:
        raise SystemExit("Pusty log. Najpierw uruchom pomiar.")
    markers = read_jsonl(args.markers)
    start, end = None, None
    if args.trial:
        entries = [item for item in markers if item["trial"] == args.trial]
        start = next((e["epoch"] for e in entries if e["phase"] == "start"), None)
        end = next((e["epoch"] for e in entries if e["phase"] == "end"), None)
        if start is None or end is None or end <= start:
            raise SystemExit("Potrzebne poprawne znaczniki start i end dla proby.")
    selected = [e for e in events if start is None or start <= e["epoch"] <= end]
    confirms = [e for e in selected if e["event"] == "block_confirmed"]
    removes = [e for e in events if e["event"] == "block_removed"
               and any(c["cookie"] == e["cookie"] for c in confirms)]
    times = [e["controller_ms"] for e in confirms]
    attacker = [e for e in confirms if e.get("in_port") == 1]
    result = {
        "mode": events[0]["mode"], "trial": args.trial,
        "confirmed_blocks": len(confirms),
        "confirmed_blocks_h1": len(attacker),
        "confirmed_blocks_h3_false_positives": sum(e.get("in_port") == 3 for e in confirms),
        "controller_detection_to_barrier_ms_median": round(statistics.median(times), 3) if times else None,
        "approx_start_to_first_h1_block_ms": round((attacker[0]["epoch"]-start)*1000, 3)
            if attacker and start is not None else None,
        "removed_blocks": len(removes),
        "dropped_packets_in_removed_blocks": sum(e.get("dropped_packets", 0) for e in removes),
        "expiration_reasons": [e.get("reason") for e in removes],
        "h3_ping": ping_stats(args.ping),
        "of_errors": sum(e["event"] == "of_error" for e in events),
    }
    out = json.dumps(result, indent=2, ensure_ascii=False)
    print(out)
    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8")

parser = argparse.ArgumentParser(description=__doc__)
sub = parser.add_subparsers(dest="command", required=True)
mark = sub.add_parser("mark")
mark.add_argument("file")
mark.add_argument("trial")
mark.add_argument("phase", choices=["start", "end"])
mark.set_defaults(func=marker)
summ = sub.add_parser("summary")
summ.add_argument("log")
summ.add_argument("--markers")
summ.add_argument("--trial")
summ.add_argument("--ping")
summ.add_argument("--output")
summ.set_defaults(func=summary)
if __name__ == "__main__":
    args = parser.parse_args()
    args.func(args)
