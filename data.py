"""Synthetic access logs and inventory. IPs come from the documentation ranges."""

INVENTORY = {
    "vpn": "Remote access for employees",
    "hr-portal": "HR records",
    "billing-db": "Customer invoices",
    "git": "Source code",
}

# Accounts and what they are allowed to touch.
USERS = {
    "ana": {"status": "active", "systems": ["vpn", "hr-portal"], "usual_ips": ["198.51.100.10"]},
    "bruno": {"status": "active", "systems": ["vpn", "git"], "usual_ips": ["198.51.100.11"]},
    "carla": {"status": "active", "systems": ["vpn", "billing-db"], "usual_ips": ["198.51.100.12"]},
    "diego": {"status": "left the company", "systems": [], "usual_ips": ["198.51.100.13"]},
    "svc-backup": {"status": "active", "systems": ["billing-db"], "usual_ips": ["192.0.2.5"]},
}


def _normal(index: int) -> tuple:
    user = ("ana", "bruno", "carla")[index % 3]
    system = USERS[user]["systems"][index % 2]
    return (user, system, USERS[user]["usual_ips"][0], "login ok")


SIZE = 240  # one day of access events

# Position in the log -> the incident hidden there.
INCIDENTS = {
    14: ("diego", "vpn", "203.0.113.50", "login ok"),                   # ex-employee
    67: ("bruno", "billing-db", "198.51.100.11", "read 40 rows"),       # not allowed there
    131: ("svc-backup", "billing-db", "203.0.113.77", "export full"),   # unusual IP
    188: ("carla", "backup-ftp-old", "203.0.113.77", "download dump"),  # not inventoried
    226: ("svc-backup", "test-db-copy", "203.0.113.77", "login ok"),    # not inventoried
}

EVENTS = [
    dict(zip(("id", "user", "system", "ip", "action"), (i, *INCIDENTS.get(i, _normal(i)))))
    for i in range(1, SIZE + 1)
]
UNKNOWN_SYSTEMS = sorted({e["system"] for e in EVENTS} - set(INVENTORY))
