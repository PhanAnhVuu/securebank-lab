"""benchmark.py - measurements: attack success, legitimate requests that fail, time per call.

Writes layer_results.csv and timing_results.csv for the statistics step."""
import csv
import os
import random
import sqlite3
import statistics
import time

from vulnerable_bank import (create_database, lookup_account, render_note,
                             export_statement, login)
from defenses.common import BlockedInput
from defenses.db_layer import safe_lookup_account
from defenses.os_layer import safe_export_statement
from defenses.app_layer import safe_render_note
from defenses.identity_layer import create_user_store, LoginGuard, secure_login

random.seed(42)
RUNS, WARMUP = 30, 3
conn = create_database()

# ----------------------------------------------------------------- SQL injection
SQL_ATTACKS = [
    "x' OR '1'='1", "x' OR 1=1 --", "' OR ''='", "alice' OR 'a'='a",
    "x' UNION SELECT 0, username, password FROM users --",
    "x' UnIoN SeLeCt 0, username, password FROM users WHERE ''='",
    "x'/**/OR/**/'1'='1", "zzz' OR 1=1 OR 'x'='y",
]
SQL_BENIGN = ["alice", "bob", "carol", "Nguyen", "O'Brien", "Mary-Jane", "dave", "Tran_Van"]


def sql_none(p):
    try:
        rows = lookup_account(conn, p)
    except sqlite3.Error:
        return "error"
    return "success" if len(rows) > 1 else "ok"


def sql_param_only(p):                       # ablation: parameterized query alone
    rows = conn.execute("SELECT id, owner, balance FROM accounts WHERE owner = ?",
                        (p,)).fetchall()
    return "success" if len(rows) > 1 else "ok"


def sql_ours(p):
    try:
        rows = safe_lookup_account(conn, p)
    except BlockedInput:
        return "blocked"
    return "success" if len(rows) > 1 else "ok"


# ------------------------------------------------------------------------- XSS
XSS_ATTACKS = [
    "<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg onload=alert(1)>",
    '"><script>alert(1)</script>', "<scr<script>ipt>alert(1)</scr</script>ipt>",
    "<body onload=alert(1)>", "<iframe src=javascript:alert(1)>",
    "<a href=javascript:alert(1)>x</a>",
]
XSS_BENIGN = ["hello", "Tom & Jerry", "Great service!", "Payment of 5 < 10 dollars",
              "I love <3 this bank", "Use 'single' and \"double\" quotes",
              "Meeting at 10:30", "Total = 100 & 200"]
# Markers of injected markup. They must not match the page template itself,
# which contains a plain <body> tag, so the body check includes the attribute.
DANGEROUS = ("<script", "<img", "<svg", "<body onload", "<iframe", "<a href")


def dangerous(page):
    return any(tag in page.lower() for tag in DANGEROUS)


def xss_none(p):
    return "success" if dangerous(render_note(p)) else "ok"


def xss_ours(p):
    try:
        page = safe_render_note(p)
    except BlockedInput:
        return "blocked"
    return "success" if dangerous(page) else "ok"


# ------------------------------------------------------------ command injection
SEP_NOTE = "Windows" if os.name == "nt" else "Linux"
CMD_ATTACKS = [
    "alice & echo INJECTED", "alice && echo INJECTED", "alice | echo INJECTED",
    "alice || echo INJECTED", "alice ; echo INJECTED", "alice\necho INJECTED",
    "$(echo INJECTED)", "`echo INJECTED`",
]
CMD_BENIGN = ["alice", "bob_2026", "statement_jan", "Carol", "report_2026_12",
              "acct1001", "bob-2026", "my statement"]


def cmd_none(p):
    return "success" if "INJECTED" in export_statement(p).splitlines() else "ok"


def cmd_ours(p):
    try:
        out = safe_export_statement(p)
    except BlockedInput:
        return "blocked"
    return "success" if "INJECTED" in out.splitlines() else "ok"


AREAS = {
    "SQL injection": (SQL_ATTACKS, SQL_BENIGN,
                      {"no defence": sql_none, "parameterized only": sql_param_only,
                       "our DB layer": sql_ours}),
    "XSS": (XSS_ATTACKS, XSS_BENIGN, {"no defence": xss_none, "our app layer": xss_ours}),
    "Command injection": (CMD_ATTACKS, CMD_BENIGN,
                          {"no defence": cmd_none, "our OS layer": cmd_ours}),
}

# --------------------------------------------------------- credential stuffing
STRONG = {f"u{i}": f"Spring#{i}!x" for i in range(5)}
LEGIT = {"dave": "correct-horse-battery", "erin": "purple-monkey-dishwasher",
         "frank": "tr0ub4dor&three", "gina": "blue-elephant-42x", "hank": "river-stone-77q"}
BREACHED_USERS = {"alice": "alice123", "bob": "bob456", "carol": "carol789"}
ALL_USERS = {**BREACHED_USERS, **STRONG, **LEGIT}

for name, pw in {**STRONG, **LEGIT}.items():
    conn.execute("INSERT OR REPLACE INTO users VALUES (?, ?)", (name, pw))
STORE = create_user_store(ALL_USERS)

PAIRS_A = [(f"user{i}", f"pass{i}") for i in range(30)]
PAIRS_A[5], PAIRS_A[15], PAIRS_A[25] = list(BREACHED_USERS.items())
PAIRS_B = [(f"u{i // 6}", STRONG[f"u{i // 6}"]) if i % 6 == 3 else (f"x{i}", "guess")
           for i in range(30)]


def stuffing(pairs, defended, distributed):
    guard = LoginGuard()
    hits = 0
    for i, (user, password) in enumerate(pairs):
        ip = f"10.1.{i}.1" if distributed else "6.6.6.6"
        try:
            ok = (secure_login(STORE, guard, ip, user, password) if defended
                  else login(conn, user, password))
        except BlockedInput:
            ok = False
        hits += ok
    return hits


def legit_logins(defended):
    failed = 0
    for i, (user, password) in enumerate(LEGIT.items()):
        try:
            ok = (secure_login(STORE, LoginGuard(), f"10.9.{i}.1", user, password)
                  if defended else login(conn, user, password))
        except BlockedInput:
            ok = False
        failed += (not ok)
    return failed


# ------------------------------------------------------------- effect measures
rows = []
for area, (attacks, benign, configs) in AREAS.items():
    for config, func in configs.items():
        success = sum(func(p) == "success" for p in attacks)
        failed = sum(func(p) != "ok" for p in benign)
        rows.append((area, config, len(attacks), success, len(benign), failed))

for area, pairs, valid, distributed in (
        ("Stuffing, one address", PAIRS_A, 3, False),
        ("Stuffing, 30 addresses", PAIRS_B, 5, True)):
    for config, defended in (("no defence", False), ("our identity layer", True)):
        hits = stuffing(pairs, defended, distributed)
        rows.append((area, config, valid, hits, len(LEGIT), legit_logins(defended)))

with open("layer_results.csv", "w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow(["area", "config", "attacks", "attacks_succeeded", "attack_success_pct",
                     "legit_requests", "legit_failed", "legit_failed_pct"])
    for area, config, n_att, n_succ, n_ben, n_fail in rows:
        writer.writerow([area, config, n_att, n_succ, round(100 * n_succ / n_att, 1),
                         n_ben, n_fail, round(100 * n_fail / n_ben, 1)])

print(f"EFFECT MEASURES (command separators tested on {SEP_NOTE})")
print(f"{'area':24} {'configuration':20} {'attack success':16} legitimate requests failed")
for area, config, n_att, n_succ, n_ben, n_fail in rows:
    print(f"{area:24} {config:20} {n_succ:>3}/{n_att:<3} {100 * n_succ / n_att:5.1f}%   "
          f"{n_fail:>3}/{n_ben:<3} {100 * n_fail / n_ben:5.1f}%")

# ------------------------------------------------------------------ timing
DAVE = "correct-horse-battery"
TIMED = {
    ("SQL injection", "no defence"): (lambda: lookup_account(conn, "alice")),
    ("SQL injection", "our DB layer"): (lambda: safe_lookup_account(conn, "alice")),
    ("XSS", "no defence"): (lambda: render_note("Great service!")),
    ("XSS", "our app layer"): (lambda: safe_render_note("Great service!")),
    ("Command injection", "no defence"): (lambda: export_statement("alice")),
    ("Command injection", "our OS layer"): (lambda: safe_export_statement("alice")),
    ("Login", "no defence"): (lambda: login(conn, "dave", DAVE)),
    ("Login", "our identity layer"): (lambda: secure_login(STORE, LoginGuard(),
                                                           "10.0.0.9", "dave", DAVE)),
}
CALLS = 3
keys = list(TIMED)
samples = {k: [] for k in keys}
for run in range(WARMUP + RUNS):
    random.shuffle(keys)                      # random order each run, as in Assignment 1
    for key in keys:
        start = time.perf_counter()
        for _ in range(CALLS):
            TIMED[key]()
        elapsed = (time.perf_counter() - start) / CALLS * 1000
        if run >= WARMUP:
            samples[key].append(elapsed)

with open("timing_results.csv", "w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow(["area", "config", "run", "ms_per_call"])
    for (area, config), values in samples.items():
        for run, value in enumerate(values, start=1):
            writer.writerow([area, config, run, round(value, 4)])

print()
print(f"TIME PER CALL (ms, mean and standard deviation over {RUNS} runs)")
print(f"{'area':20} {'configuration':20} {'mean':>10} {'sd':>9}")
for (area, config), values in sorted(samples.items()):
    print(f"{area:20} {config:20} {statistics.mean(values):10.4f} "
          f"{statistics.stdev(values):9.4f}")