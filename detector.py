"""Flag suspicious login activity in a CSV log.

  python detector.py                  uses data/logins.csv
  python detector.py my_log.csv       uses another file
"""
import csv
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).parent

# Thresholds are assumptions. Tune them to the environment.
FAILURES = 5                              # guesses at one account
SPRAY_USERS = 5                           # different accounts from one source
BRUTE_WINDOW = timedelta(minutes=5)
SPRAY_WINDOW = timedelta(minutes=10)
FOLLOW_UP = timedelta(minutes=30)         # success after an attack
ORDER = {"Critical": 0, "High": 1}


def read_log(path):
    """Return (events sorted by time, number of unreadable rows)."""
    events, skipped = [], 0
    with open(path, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            try:
                event = {"time": datetime.fromisoformat(row["timestamp"]),
                         "user": row["user"].strip().lower(),
                         "ip": row["source_ip"].strip(),
                         "result": row["result"].strip().lower()}
                if event["result"] not in ("success", "failure"):
                    raise ValueError("unknown result")
                if not event["user"] or not event["ip"]:
                    raise ValueError("missing value")
            except (KeyError, ValueError, AttributeError, TypeError):
                skipped += 1
                continue
            events.append(event)
    return sorted(events, key=lambda e: e["time"]), skipped


def first_burst(failures, window, size, count):
    """Find the first burst that reaches the threshold.

    Returns (time the threshold was crossed, all failures in that window).
    """
    start = 0
    for end, event in enumerate(failures):
        while event["time"] - failures[start]["time"] > window:
            start += 1
        group = failures[start:end + 1]
        if count(group) >= size:
            limit = failures[start]["time"] + window
            return event["time"], [f for f in failures[start:] if f["time"] <= limit]
    return None


def alert(rule, severity, technique, event_time, ip, users):
    return {"time": event_time, "severity": severity, "rule": rule,
            "technique": technique, "ip": ip, "users": sorted(users)}


def detect(events):
    """Return alerts, most severe first. Each rule reports the first hit."""
    by_pair, by_ip = defaultdict(list), defaultdict(list)
    for e in events:
        if e["result"] == "failure":
            by_pair[(e["ip"], e["user"])].append(e)
            by_ip[e["ip"]].append(e)

    alerts, attacks = [], []
    for (ip, user), failures in by_pair.items():
        burst = first_burst(failures, BRUTE_WINDOW, FAILURES, len)
        if burst:
            when, _ = burst
            alerts.append(alert("Brute force", "High", "T1110.001",
                                when, ip, [user]))
            attacks.append((ip, user, when))

    for ip, failures in by_ip.items():
        burst = first_burst(failures, SPRAY_WINDOW, SPRAY_USERS,
                            lambda g: len({e["user"] for e in g}))
        if burst:
            when, group = burst
            alerts.append(alert("Password spraying", "High", "T1110.003",
                                when, ip,
                                {e["user"] for e in group}))
            attacks.append((ip, None, when))  # any account

    reported = set()
    for e in events:
        key = (e["ip"], e["user"])
        if e["result"] != "success" or key in reported:
            continue
        for ip, user, when in attacks:
            if (e["ip"] == ip and user in (None, e["user"])
                    and timedelta(0) <= e["time"] - when <= FOLLOW_UP):
                alerts.append(alert("Success after attack", "Critical", "T1078",
                                    e["time"], ip, [e["user"]]))
                reported.add(key)
                break
    return sorted(alerts, key=lambda a: (ORDER[a["severity"]], a["time"]))


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "data" / "logins.csv"
    events, skipped = read_log(path)
    alerts = detect(events)
    print(f"{len(events)} events read, {skipped} skipped, {len(alerts)} alerts\n")
    for a in alerts:
        print(f"[{a['severity']}] {a['time']}  {a['rule']} ({a['technique']})\n"
              f"    source {a['ip']}  accounts: {', '.join(a['users'])}")


if __name__ == "__main__":
    main()
