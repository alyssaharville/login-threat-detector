"""Create a made-up login log: normal activity plus three attacks."""
import csv
from datetime import datetime, timedelta
from pathlib import Path

LOG = Path(__file__).parent / "data" / "logins.csv"
START = datetime(2026, 1, 12, 8, 0, 0)


def build_rows():
    rows = []

    def add(seconds, user, ip, result):
        rows.append([(START + timedelta(seconds=seconds)).isoformat(),
                     user, ip, result])

    # Normal: staff sign in, and one person mistypes twice
    for i, user in enumerate(["ana", "ben", "cara", "dev", "eli"]):
        add(i * 240, user, f"192.0.2.{10 + i}", "success")
    add(1500, "ben", "192.0.2.11", "failure")
    add(1512, "ben", "192.0.2.11", "failure")
    add(1530, "ben", "192.0.2.11", "success")

    # Attack 1: many guesses at one account
    for i in range(12):
        add(3600 + i * 10, "admin", "203.0.113.50", "failure")

    # Attack 2: one source tries many accounts, and gets into one
    users = ["ana", "ben", "cara", "dev", "eli", "frank", "gia", "hugo"]
    for i, user in enumerate(users):
        add(7200 + i * 30, user, "198.51.100.23", "failure")
    add(7500, "gia", "198.51.100.23", "success")

    # Attack 3: repeated guesses followed by a successful login
    for i in range(7):
        add(10800 + i * 15, "dev", "203.0.113.77", "failure")
    add(10920, "dev", "203.0.113.77", "success")
    return sorted(rows)


def main():
    LOG.parent.mkdir(exist_ok=True)
    with open(LOG, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "user", "source_ip", "result"])
        writer.writerows(build_rows())


if __name__ == "__main__":
    main()
