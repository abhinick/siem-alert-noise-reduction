import csv
import random
from datetime import datetime, timedelta

random.seed(42)

rows = []

start = datetime(2026, 7, 30, 8, 0, 0)


def add_event(
    timestamp,
    username,
    source_ip,
    event_type,
    result,
    device,
    details
):
    rows.append([
        timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        username,
        source_ip,
        event_type,
        result,
        device,
        details
    ])


# =========================================================
# NORMAL LOGIN ACTIVITY
# =========================================================

users = [
    "john",
    "priya",
    "rahul",
    "admin"
]

normal_ips = [
    "192.168.1.10",
    "192.168.1.20",
    "10.0.0.5"
]

for i in range(300):

    timestamp = start + timedelta(
        minutes=random.randint(0, 600),
        seconds=random.randint(0, 59)
    )

    add_event(
        timestamp,
        random.choice(users),
        random.choice(normal_ips),
        "login",
        "success",
        "PC01",
        "Normal business activity"
    )


# =========================================================
# ATTACK 1 — BRUTE FORCE
# =========================================================

attack_time = start + timedelta(minutes=60)

for i in range(8):

    add_event(
        attack_time + timedelta(seconds=i * 20),
        "john",
        "185.44.21.10",
        "login",
        "failed",
        "PC01",
        "Repeated authentication failure"
    )

# Successful login after brute force
add_event(
    attack_time + timedelta(minutes=3),
    "john",
    "185.44.21.10",
    "login",
    "success",
    "PC01",
    "Successful login after failures"
)


# =========================================================
# ATTACK 2 — PASSWORD SPRAYING
# =========================================================

spray_time = start + timedelta(minutes=200)

spray_users = [
    "john",
    "priya",
    "rahul",
    "admin",
    "finance",
    "sales"
]

for i, username in enumerate(spray_users):

    add_event(
        spray_time + timedelta(seconds=i * 20),
        username,
        "45.91.8.14",
        "login",
        "failed",
        "AUTH01",
        "Multiple accounts targeted from same IP"
    )


# =========================================================
# ATTACK 3 — AFTER HOURS LOGIN
# =========================================================

after_hours = datetime(
    2026,
    7,
    30,
    2,
    45
)

add_event(
    after_hours,
    "rahul",
    "91.203.44.7",
    "login",
    "success",
    "VPN01",
    "Successful login outside normal business hours"
)


# =========================================================
# ATTACK 4 — SUSPICIOUS POWERSHELL
# =========================================================

powershell_time = start + timedelta(minutes=350)

add_event(
    powershell_time,
    "john",
    "192.168.1.20",
    "powershell",
    "executed",
    "PC02",
    "EncodedCommand / hidden PowerShell execution"
)


# =========================================================
# ATTACK 5 — PRIVILEGE ESCALATION
# =========================================================

privilege_time = start + timedelta(minutes=400)

add_event(
    privilege_time,
    "john",
    "192.168.1.20",
    "privilege_change",
    "success",
    "PC02",
    "User added to local Administrators group"
)


# =========================================================
# ATTACK 6 — SUSPICIOUS PROCESS
# =========================================================

malware_time = start + timedelta(minutes=450)

add_event(
    malware_time,
    "priya",
    "192.168.1.10",
    "process",
    "started",
    "PC01",
    "unknown.exe launched from temporary directory"
)


# =========================================================
# FALSE POSITIVE — ADMIN MAINTENANCE
# =========================================================

maintenance_time = start + timedelta(minutes=300)

for i in range(6):

    add_event(
        maintenance_time + timedelta(seconds=i * 30),
        "admin",
        "10.0.0.5",
        "login",
        "failed",
        "SERVER01",
        "Approved maintenance activity"
    )


# =========================================================
# SORT EVENTS
# =========================================================

rows.sort()


# =========================================================
# WRITE CSV
# =========================================================

with open(
    "security_logs.csv",
    "w",
    newline=""
) as file:

    writer = csv.writer(file)

    writer.writerow([
        "timestamp",
        "username",
        "source_ip",
        "event_type",
        "result",
        "device",
        "details"
    ])

    writer.writerows(rows)


print("===================================")
print(" SECURITY LOG GENERATOR")
print("===================================")

print()

print(
    f"Generated {len(rows)} security events."
)

print()

print(
    "security_logs.csv updated successfully."
)