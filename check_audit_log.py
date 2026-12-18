"""check_audit_log.py - write a log, then try to tamper with it."""
import json
import os

from defenses.audit_log import AuditLog, verify_log

GOOD, BAD = "audit_log.jsonl", "audit_log_tampered.jsonl"
for name in (GOOD, BAD):
    if os.path.exists(name):
        os.remove(name)

log = AuditLog(GOOD)
log.record("alice", "login", "allowed", "valid credentials")
log.record("6.6.6.6", "lookup", "blocked", "x' OR '1'='1")
log.record("6.6.6.6", "export", "blocked", "alice\nINJECTED fake log line")
log.record("7.7.7.7", "login", "throttled", "too many failures for dave")
log.record("bob", "export", "allowed", "statement bob")

with open(GOOD, encoding="utf-8") as f:
    lines = f.read().splitlines()

print("Log entries:")
for line in lines:
    e = json.loads(line)
    print(f'  {e["seq"]} {e["user"]:8} {e["action"]:7} {e["decision"]:10} '
          f'{e["detail"]:36} {e["hash"][:12]}')
print("Chain valid          :", verify_log(GOOD))

edited = [json.loads(line) for line in lines]
edited[1]["decision"] = "allowed"                 # attacker hides a blocked attack
with open(BAD, "w", encoding="utf-8") as f:
    for e in edited:
        f.write(json.dumps(e) + "\n")
print("After editing entry 2:", verify_log(BAD))

with open(BAD, "w", encoding="utf-8") as f:       # attacker deletes entry 3
    for i, line in enumerate(lines):
        if i != 2:
            f.write(line + "\n")
print("After deleting entry 3:", verify_log(BAD))