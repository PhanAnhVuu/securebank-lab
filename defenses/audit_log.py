"""audit_log.py - monitoring layer: tamper-evident audit log (T10, T11, T12)."""
import hashlib
import json
import time

GENESIS = "0" * 64   # the "previous hash" of the first entry


def clean(text, limit=80):
    """Control 2: escape line breaks and control characters, then cut to a length."""
    return str(text).encode("unicode_escape").decode("ascii")[:limit]


def entry_hash(entry):
    fields = ("seq", "time", "user", "action", "decision", "detail", "prev_hash")
    body = json.dumps({k: entry[k] for k in fields}, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


class AuditLog:
    def __init__(self, path="audit_log.jsonl"):
        self.path = path
        self.seq = 0
        self.last_hash = GENESIS
        try:                                   # continue an existing log
            with open(path, encoding="utf-8") as f:
                for line in f:
                    entry = json.loads(line)
                    self.seq, self.last_hash = entry["seq"], entry["hash"]
        except FileNotFoundError:
            pass

    def record(self, user, action, decision, detail=""):
        """Control 1 and 3: chained entry, written by appending only."""
        entry = {"seq": self.seq + 1, "time": round(time.time(), 3),
                 "user": clean(user, 32), "action": clean(action, 32),
                 "decision": clean(decision, 16), "detail": clean(detail),
                 "prev_hash": self.last_hash}
        entry["hash"] = entry_hash(entry)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        self.seq, self.last_hash = entry["seq"], entry["hash"]
        return entry


def verify_log(path="audit_log.jsonl"):
    """Returns (True, None) if the chain is intact, else (False, first bad line)."""
    previous = GENESIS
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, start=1):
            entry = json.loads(line)
            if entry["prev_hash"] != previous or entry["hash"] != entry_hash(entry):
                return False, number
            previous = entry["hash"]
    return True, None