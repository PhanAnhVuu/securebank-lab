"""check_identity_layer.py - credential stuffing against the vulnerable and defended login."""
from vulnerable_bank import create_database, login
from defenses.identity_layer import create_user_store, LoginGuard, secure_login
from defenses.common import BlockedInput

USERS = {"alice": "alice123", "bob": "bob456", "carol": "carol789",
         "dave": "correct-horse-battery"}

# 30 leaked pairs: 27 are junk, 3 are real customers who reused a leaked password.
pairs = [(f"user{i}", f"pass{i}") for i in range(30)]
pairs[5], pairs[15], pairs[25] = ("alice", "alice123"), ("bob", "bob456"), ("carol", "carol789")

# --- vulnerable system ---
conn = create_database()
conn.execute("INSERT INTO users VALUES (?, ?)", ("dave", USERS["dave"]))
vuln_hits = sum(1 for u, p in pairs if login(conn, u, p))
print("VULNERABLE: attempts processed = 30, accounts compromised =", vuln_hits)

# --- defended system ---
store = create_user_store(USERS)
guard = LoginGuard()
compromised = wrong = breached = throttled = 0
for u, p in pairs:
    try:
        if secure_login(store, guard, "6.6.6.6", u, p):
            compromised += 1
        else:
            wrong += 1
    except BlockedInput as error:
        if "breached" in str(error):
            breached += 1
        else:
            throttled += 1
print(f"DEFENDED  : accounts compromised = {compromised}, wrong password = {wrong}, "
      f"blocked by breach check = {breached}, blocked by throttle = {throttled}")

# --- lockout abuse test (T2) ---
print()
print("Lockout abuse test: attacker guesses dave's password from 7.7.7.7")
for i in range(5):
    try:
        secure_login(store, guard, "7.7.7.7", "dave", f"guess{i}")
        print(f"  guess {i}: wrong password")
    except BlockedInput as error:
        print(f"  guess {i}: {error}")
print("Dave logs in from his own address:",
      secure_login(store, guard, "10.0.0.9", "dave", USERS["dave"]))