import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

pattern = re.compile(
    r"(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Failed password for (?:invalid user )?\S+ from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)

def parse_time(t):
    return datetime.strptime(t + f" {datetime.now().year}", "%b %d %H:%M:%S %Y")

def detect_failed(logfile, threshold=3, window=10):
    w = timedelta(minutes=window)
    events = defaultdict(deque)

    with open(logfile, "r", errors="ignore") as f:
        for line in f:
            m = pattern.search(line)
            if not m:
                continue

            t = parse_time(m.group("ts"))
            ip = m.group("ip")
            q = events[ip]
            q.append(t)

            while q and q[0] < t - w:
                q.popleft()

            if len(q) > threshold:
                print(f"[ALERT] {ip} has {len(q)} failed login attempts")
                print("Sample:", line.strip(), "\n")

detect_failed("auth.log", threshold=3, window=10)
