#!/usr/bin/env python3
"""Generate realistic Linux OpenSSH auth.log entries for the ELK security assignment.

Usage:
  python3 scripts/generate_logs.py              # Generate fresh 24-hour dataset (~1,800 lines)
  python3 scripts/generate_logs.py --live-burst # Append a live brute-force burst (triggers alert)
"""

from __future__ import annotations

import argparse
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

LOG_PATH = Path(__file__).resolve().parent.parent / "logs" / "auth.log"

HOSTS = ["prod-web-01", "prod-app-02", "prod-db-01"]
INTERNAL_USERS = ["pranjal", "deploy", "sre_ops", "analyst", "backup_svc"]
INTERNAL_IPS = ["10.0.1.15", "10.0.1.22", "10.0.2.8", "10.0.2.41"]

SPRAY_USERS = [
    "root", "admin", "ubuntu", "deploy", "postgres", "oracle",
    "test", "guest", "support", "user", "git", "jenkins",
]
VALID_SYSTEM_USERS = {"root", "ubuntu", "deploy", "pranjal", "sre_ops", "analyst", "backup_svc"}

ATTACKER_PROFILES = [
    # Secondary scanners / low-to-medium volume attackers
    {"ip": "45.155.205.93", "count": 95, "users": ["root", "admin", "ubuntu", "test"]},
    {"ip": "194.165.16.11", "count": 68, "users": ["root", "admin", "postgres", "oracle"]},
    {"ip": "203.0.113.77", "count": 46, "users": ["root", "support", "guest", "user"]},
    {"ip": "198.51.100.14", "count": 32, "users": ["admin", "git", "jenkins"]},
    {"ip": "167.94.138.45", "count": 19, "users": ["root", "ubuntu"]},
]

BRUTE_FORCE_IP = "185.220.101.42"
PASSWORD_SPRAY_IP = "91.240.118.172"


def fmt_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def failed_line(ts: datetime, host: str, pid: int, user: str, ip: str, port: int) -> str:
    if user in VALID_SYSTEM_USERS:
        return f"{fmt_ts(ts)} {host} sshd[{pid}]: Failed password for {user} from {ip} port {port} ssh2"
    return f"{fmt_ts(ts)} {host} sshd[{pid}]: Failed password for invalid user {user} from {ip} port {port} ssh2"


def invalid_user_line(ts: datetime, host: str, pid: int, user: str, ip: str, port: int) -> str:
    return f"{fmt_ts(ts)} {host} sshd[{pid}]: Invalid user {user} from {ip} port {port}"


def accepted_line(ts: datetime, host: str, pid: int, user: str, ip: str, port: int, method: str) -> str:
    return f"{fmt_ts(ts)} {host} sshd[{pid}]: Accepted {method} for {user} from {ip} port {port} ssh2"


def build_24h_dataset(seed: int = 42) -> list[tuple[datetime, str]]:
    rng = random.Random(seed)
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=23, minutes=50)
    entries: list[tuple[datetime, str]] = []

    def rand_ts(window_start: datetime, window_end: datetime) -> datetime:
        delta_s = (window_end - window_start).total_seconds()
        return window_start + timedelta(seconds=rng.uniform(0, delta_s))

    # 1. Normal legitimate logins spread across the 24h window (~520 events)
    for _ in range(520):
        ts = rand_ts(start, now - timedelta(minutes=2))
        host = rng.choice(HOSTS)
        pid = rng.randint(1200, 9800)
        user = rng.choice(INTERNAL_USERS)
        ip = rng.choice(INTERNAL_IPS)
        port = rng.randint(40000, 65000)
        method = rng.choices(["publickey", "password"], weights=[0.7, 0.3])[0]
        entries.append((ts, accepted_line(ts, host, pid, user, ip, port, method)))

    # 2. Occasional legitimate human typos (~28 single failed logins — baseline noise)
    for _ in range(28):
        ts = rand_ts(start, now - timedelta(minutes=5))
        host = rng.choice(HOSTS)
        pid = rng.randint(1200, 9800)
        user = rng.choice(INTERNAL_USERS)
        ip = rng.choice(INTERNAL_IPS)
        port = rng.randint(40000, 65000)
        entries.append((ts, failed_line(ts, host, pid, user, ip, port)))

    # 3. Secondary scanners distributed across the 24h window
    for profile in ATTACKER_PROFILES:
        for _ in range(profile["count"]):
            ts = rand_ts(start, now - timedelta(minutes=10))
            host = rng.choice(["prod-web-01", "prod-app-02"])
            pid = rng.randint(10000, 39999)
            user = rng.choice(profile["users"])
            port = rng.randint(35000, 64000)
            if user not in VALID_SYSTEM_USERS and rng.random() < 0.35:
                entries.append((ts - timedelta(milliseconds=120), invalid_user_line(ts - timedelta(milliseconds=120), host, pid, user, profile["ip"], port)))
            entries.append((ts, failed_line(ts, host, pid, user, profile["ip"], port)))

    # 4. Attack Pattern A: Password spraying (~11 hours ago, 25-minute window, 12 usernames)
    spray_start = now - timedelta(hours=11)
    for i in range(132):
        ts = spray_start + timedelta(seconds=i * rng.uniform(7.5, 13.5))
        host = rng.choice(["prod-web-01", "prod-app-02"])
        pid = rng.randint(40000, 49999)
        user = SPRAY_USERS[i % len(SPRAY_USERS)]
        port = rng.randint(42000, 62000)
        if user not in VALID_SYSTEM_USERS:
            entries.append((ts - timedelta(milliseconds=150), invalid_user_line(ts - timedelta(milliseconds=150), host, pid, user, PASSWORD_SPRAY_IP, port)))
        entries.append((ts, failed_line(ts, host, pid, user, PASSWORD_SPRAY_IP, port)))

    # 5. Attack Pattern B: High-intensity brute-force spike (~4 hours ago, 6-minute burst)
    burst_start = now - timedelta(hours=4)
    for i in range(210):
        ts = burst_start + timedelta(seconds=i * rng.uniform(1.0, 2.1))
        host = "prod-web-01"
        pid = rng.randint(50000, 59999)
        user = rng.choices(["root", "admin", "ubuntu"], weights=[0.55, 0.30, 0.15])[0]
        port = rng.randint(45000, 65000)
        if user == "admin":
            entries.append((ts - timedelta(milliseconds=90), invalid_user_line(ts - timedelta(milliseconds=90), host, pid, user, BRUTE_FORCE_IP, port)))
        entries.append((ts, failed_line(ts, host, pid, user, BRUTE_FORCE_IP, port)))

    # 6. Normal SSH connection noise (~45 events) + 2 malformed lines for parser resilience
    for _ in range(45):
        ts = rand_ts(start, now - timedelta(minutes=2))
        host = rng.choice(HOSTS)
        pid = rng.randint(1200, 9800)
        ip = rng.choice(INTERNAL_IPS + [p["ip"] for p in ATTACKER_PROFILES])
        port = rng.randint(35000, 65000)
        entries.append((ts, f"{fmt_ts(ts)} {host} sshd[{pid}]: Connection closed by {ip} port {port} [preauth]"))

    malformed_ts_1 = now - timedelta(hours=8, minutes=12)
    malformed_ts_2 = now - timedelta(hours=2, minutes=44)
    entries.append((malformed_ts_1, "CORRUPTED_LOG_ENTRY missing syslog header from sensor"))
    entries.append((malformed_ts_2, f"{fmt_ts(malformed_ts_2)} prod-web-01 sshd[9999]: Unexpected malformed payload ###"))

    entries.sort(key=lambda item: item[0])
    return entries


def append_live_burst(count: int = 12) -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    lines: list[str] = []
    for i in range(count):
        ts = now - timedelta(seconds=(count - 1 - i) * 3)
        user = "root" if i % 2 == 0 else "admin"
        port = 55000 + i * 7
        pid = 61000 + i
        if user == "admin":
            lines.append(invalid_user_line(ts, "prod-web-01", pid, user, BRUTE_FORCE_IP, port))
        lines.append(failed_line(ts, "prod-web-01", pid, user, BRUTE_FORCE_IP, port))

    with LOG_PATH.open("a", encoding="utf-8") as fh:
        for line in lines:
            fh.write(line + "\n")

    print(f"Appended {len(lines)} live burst lines (including {count} failed logins) to {LOG_PATH}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate SSH auth.log sample data")
    parser.add_argument(
        "--live-burst",
        action="store_true",
        help="Append a live brute-force burst timestamped right now to trigger alerts.",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=12,
        help="Number of failed login attempts to append with --live-burst (default: 12).",
    )
    args = parser.parse_args()

    if args.live_burst:
        append_live_burst(args.count)
        return

    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    entries = build_24h_dataset()
    with LOG_PATH.open("w", encoding="utf-8") as fh:
        for _, line in entries:
            fh.write(line + "\n")

    failed = sum(1 for _, l in entries if "Failed password" in l)
    accepted = sum(1 for _, l in entries if "Accepted " in l)
    invalid = sum(1 for _, l in entries if "Invalid user " in l)
    print(f"Wrote {len(entries)} lines to {LOG_PATH}")
    print(f"  - Failed password: {failed}")
    print(f"  - Invalid user:    {invalid}")
    print(f"  - Accepted logins: {accepted}")
    print(f"  - Other/malformed: {len(entries) - failed - accepted - invalid}")


if __name__ == "__main__":
    main()
