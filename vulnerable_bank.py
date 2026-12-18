"""vulnerable_bank.py - deliberately insecure baseline for the SecureBank lab.
fake data, local machine, harmless payloads."""
import os
import sqlite3
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "statement_tool.py")


def create_database():
    """Build an in-memory bank database filled with fake data."""
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT)")
    cur.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, owner TEXT, balance REAL)")
    cur.executemany("INSERT INTO users VALUES (?, ?)",
                    [("alice", "alice123"), ("bob", "bob456"), ("carol", "carol789")])
    cur.executemany("INSERT INTO accounts VALUES (?, ?, ?)",
                    [(1, "alice", 1200.0), (2, "bob", 560.5), (3, "carol", 9800.0)])
    conn.commit()
    return conn


def login(conn, username, password):
    """T1/T13/T17: plaintext passwords, no rate limit, no lockout."""
    row = conn.execute("SELECT password FROM users WHERE username = ?",
                       (username,)).fetchone()
    return row is not None and row[0] == password


def render_note(text):
    """T3/T4: user text is placed in the HTML page without encoding (XSS)."""
    return "<html><body><h1>Notes</h1><p>" + text + "</p></body></html>"


def lookup_account(conn, owner):
    """T5/T6/T14: SQL built by string concatenation (SQL injection)."""
    query = "SELECT id, owner, balance FROM accounts WHERE owner = '" + owner + "'"
    return conn.execute(query).fetchall()


def export_statement(name):
    """T7/T8: user text is placed inside a shell command (command injection)."""
    command = '"' + sys.executable + '" "' + TOOL + '" ' + name
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    return result.stdout


if __name__ == "__main__":
    conn = create_database()
    sep = "&" if os.name == "nt" else ";"   # command separator: Windows vs Linux
    print("Normal lookup     :", lookup_account(conn, "alice"))
    print("SQL injection     :", lookup_account(conn, "x' OR '1'='1"))
    print("XSS               :", render_note("<script>alert(1)</script>"))
    print("Normal export     :", repr(export_statement("alice")))
    print("Command injection :", repr(export_statement("alice " + sep + " echo INJECTED")))