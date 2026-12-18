"""chain_scenario.py - one attack that crosses all layers, run against several setups."""
import os

from secure_bank import SecureBank, ALL_LAYERS

ATTACKER = "6.6.6.6"
SEP = "&" if os.name == "nt" else ";"            # command separator: Windows vs Linux
SQLI = "x' UNION SELECT 0, username, password FROM users --"
CMD = "alice " + SEP + " echo INJECTED"
XSS = "<script>alert(1)</script>"

CONFIGS = [
    ("no defences", ()),
    ("only identity", ("identity",)),
    ("only database", ("database",)),
    ("only os", ("os",)),
    ("only application", ("application",)),
    ("all but identity", tuple(l for l in ALL_LAYERS if l != "identity")),
    ("all layers", ALL_LAYERS),
]


def leaked_pairs():
    pairs = [(f"user{i}", f"pass{i}") for i in range(30)]
    pairs[5], pairs[15], pairs[25] = ("alice", "alice123"), ("bob", "bob456"), ("carol", "carol789")
    return pairs


def label(result, success):
    if success:
        return "SUCCESS"
    return "blocked" if result.blocked else "neutralised"


def run_chain(name, layers):
    log_path = "chain_" + name.replace(" ", "_") + ".jsonl"
    if os.path.exists(log_path):
        os.remove(log_path)
    bank = SecureBank(layers, log_path)

    token, compromised = None, 0                       # step 1: credential stuffing
    for user, password in leaked_pairs():
        result = bank.login(ATTACKER, user, password)
        if result.ok:
            compromised += 1
            token = token or result.data
    step1 = f"{compromised} accounts"

    if token is None:
        step2 = step3 = step4 = "no session"
    else:
        r2 = bank.lookup(token, SQLI)                  # step 2: SQL injection
        step2 = label(r2, r2.ok and len(r2.data) > 1)
        r3 = bank.export(token, CMD)                   # step 3: command injection
        step3 = label(r3, r3.ok and "INJECTED" in r3.data.splitlines())
        r4 = bank.add_note(token, XSS)                 # step 4: XSS
        step4 = label(r4, r4.ok and XSS in r4.data)

    logged = bank.log.seq if bank.log else "-"
    print(f"{name:18} {step1:12} {step2:12} {step3:12} {step4:12} {logged}")


print(f"{'setup':18} {'1 stuffing':12} {'2 SQLi':12} {'3 command':12} {'4 XSS':12} events")
for name, layers in CONFIGS:
    run_chain(name, layers)