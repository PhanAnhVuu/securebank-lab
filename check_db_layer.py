"""check_db_layer.py - compare the vulnerable and the defended lookup."""
import sqlite3

from vulnerable_bank import create_database, lookup_account
from defenses.db_layer import safe_lookup_account, read_only
from defenses.common import BlockedInput

PAYLOADS = [
    "alice",
    "bob",
    "x' OR '1'='1",
    "x' OR 1=1 --",
    "' OR ''='",
    "alice' --",
    "x' UNION SELECT 0, username, password FROM users --",
    "alice'; DROP TABLE accounts; --",
]

conn = create_database()


def worked(rows):
    """More than one row came back, so the injection changed the query."""
    return len(rows) > 1


print(f"{'payload':56} {'vulnerable':12} defended")
for p in PAYLOADS:
    try:
        vulnerable = "LEAKED" if worked(lookup_account(conn, p)) else "no effect"
    except sqlite3.Error:
        vulnerable = "error"
    try:
        defended = "LEAKED" if worked(safe_lookup_account(conn, p)) else "allowed"
    except BlockedInput:
        defended = "blocked"
    print(f"{p!r:56} {vulnerable:12} {defended}")

print()
print("Least-privilege test (T14): try to change data through the read-only lookup")
try:
    with read_only(conn):
        conn.execute("UPDATE accounts SET balance = 0")
    print("write allowed")
except sqlite3.OperationalError as error:
    print("write blocked:", error)