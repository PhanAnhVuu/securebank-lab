"""bypass_tests.py - (A) naive filters versus our defences,
(B) weaknesses in our own defences."""
import html
import sqlite3

from vulnerable_bank import create_database, lookup_account, export_statement, render_note
from defenses.common import BlockedInput
from defenses.db_layer import safe_lookup_account
from defenses.os_layer import safe_export_statement
from defenses.app_layer import safe_render_note, safe_render_link
from defenses.identity_layer import create_user_store, LoginGuard, secure_login
from defenses.audit_log import AuditLog, verify_log
import os


# ---------- naive, case-sensitive blacklist filters (what NOT to do) ----------
def naive_sql_passes(text):
    return not any(w in text for w in ("union", "select", "drop", " or ", "--"))


def naive_xss_clean(text):
    return text.replace("<script>", "").replace("</script>", "")


def naive_cmd_passes(text):
    return not any(c in text for c in (";", "&&", "|"))


def dangerous_html(page):
    return any(tag in page.lower() for tag in ("<script", "<img", "<svg"))


def show(attack, payload, naive, ours):
    label = repr(payload if len(payload) < 46 else payload[:43] + "...")
    print(f"{attack:6} {label:50} {naive:11} {ours}")


SQL_PAYLOADS = [
    "x' union select 0, username, password from users --",
    "x' UnIoN SeLeCt 0, username, password FROM users WHERE ''='",
    "x' OR '1'='1",
]
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "<scr<script>ipt>alert(1)</scr</script>ipt>",
    "<img src=x onerror=alert(1)>",
]
CMD_PAYLOADS = [
    "alice ; echo INJECTED",
    "alice & echo INJECTED",
    "alice\necho INJECTED",
]

conn = create_database()
print("PART A - naive blacklist filter versus our defence")
print(f"{'attack':6} {'payload':50} {'naive':11} ours")

for p in SQL_PAYLOADS:
    if not naive_sql_passes(p):
        naive = "blocked"
    else:
        try:
            naive = "BYPASSED" if len(lookup_account(conn, p)) > 1 else "no effect"
        except sqlite3.Error:
            naive = "error"
    try:
        ours = "BYPASSED" if len(safe_lookup_account(conn, p)) > 1 else "no effect"
    except BlockedInput:
        ours = "blocked"
    show("SQLi", p, naive, ours)

for p in XSS_PAYLOADS:
    naive = "BYPASSED" if dangerous_html(render_note(naive_xss_clean(p))) else "no effect"
    ours = "BYPASSED" if dangerous_html(safe_render_note(p)) else "neutralised"
    show("XSS", p, naive, ours)

for p in CMD_PAYLOADS:
    if not naive_cmd_passes(p):
        naive = "blocked"
    else:
        naive = "BYPASSED" if "INJECTED" in export_statement(p).splitlines() else "no effect"
    try:
        ours = "BYPASSED" if "INJECTED" in safe_export_statement(p).splitlines() else "allowed"
    except BlockedInput:
        ours = "blocked"
    show("CMD", p, naive, ours)

print()
print("PART B - weaknesses found in our own defences")

# 1. Distributed credential stuffing: one attempt per address defeats the IP throttle.
store = create_user_store({f"u{i}": f"Spring#{i}!x" for i in range(5)})
guard = LoginGuard()
pairs = [(f"u{i // 6}", f"Spring#{i // 6}!x") if i % 6 == 3 else (f"x{i}", "guess")
         for i in range(30)]
hits = 0
for i, (user, password) in enumerate(pairs):
    try:
        if secure_login(store, guard, f"10.1.{i}.1", user, password):
            hits += 1
    except BlockedInput:
        pass
print("1. Distributed stuffing (30 attempts, 30 addresses): accounts compromised =", hits)


# 2. XSS in a URL context: HTML escaping alone does not stop 'javascript:' links.
def escape_only_link(url):
    return '<a href="' + html.escape(url, quote=True) + '">open</a>'


print("2. Link in a page (escape only versus scheme allow-list):")
for url in ("https://example.com", "javascript:alert(1)", "JaVaScRiPt:alert(1)"):
    escaped = "BYPASSED" if 'href="javascript:' in escape_only_link(url).lower() else "ok"
    try:
        safe_render_link(url)
        fixed = "ok"
    except BlockedInput:
        fixed = "blocked"
    print(f"   {url!r:26} escape only: {escaped:9} with allow-list: {fixed}")

# 3. False positives: the allow-list rejects genuine names.
print("3. Allow-list false positives (genuine customer names):")
for name in ("Nguyen", "O'Brien", "Mary-Jane"):
    try:
        safe_lookup_account(conn, name)
        result = "allowed"
    except BlockedInput:
        result = "BLOCKED (false positive)"
    print(f"   {name!r:14} {result}")

# 4. Log truncation: deleting the last entries is not detected by the hash chain.
if os.path.exists("bypass_audit.jsonl"):
    os.remove("bypass_audit.jsonl")
log = AuditLog("bypass_audit.jsonl")
for n in range(3):
    log.record("6.6.6.6", "lookup", "blocked", f"attack {n}")
with open("bypass_audit.jsonl", encoding="utf-8") as f:
    lines = f.read().splitlines()
with open("bypass_audit.jsonl", "w", encoding="utf-8") as f:
    f.write("\n".join(lines[:-1]) + "\n")
print("4. Last log entry deleted, chain check says:", verify_log("bypass_audit.jsonl"),
      "(True means NOT detected)")