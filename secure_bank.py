"""secure_bank.py - the pipeline: joins the defence layers behind one interface."""
import secrets
import sqlite3
import subprocess
from collections import namedtuple

from vulnerable_bank import (create_database, login, render_note,
                             lookup_account, export_statement)
from defenses.common import BlockedInput
from defenses.identity_layer import create_user_store, LoginGuard, secure_login
from defenses.db_layer import safe_lookup_account
from defenses.os_layer import safe_export_statement
from defenses.app_layer import safe_render_note
from defenses.audit_log import AuditLog

DEMO_USERS = {"alice": "alice123", "bob": "bob456", "carol": "carol789"}
ALL_LAYERS = ("identity", "database", "os", "application", "monitoring")

# ok = the request succeeded, blocked = a defence refused it, data = the result
Result = namedtuple("Result", "ok blocked data")


class SecureBank:
    def __init__(self, layers=ALL_LAYERS, log_path="bank_audit.jsonl"):
        self.layers = set(layers)
        self.conn = create_database()
        self.sessions = {}
        self.guard = LoginGuard()
        self.store = create_user_store(DEMO_USERS) if "identity" in self.layers else None
        self.log = AuditLog(log_path) if "monitoring" in self.layers else None

    def _audit(self, who, action, decision, detail=""):
        if self.log:
            self.log.record(who, action, decision, detail)

    def _user(self, token, action):
        user = self.sessions.get(token)
        if user is None:
            self._audit("anonymous", action, "blocked", "no session")
        return user

    def login(self, ip, username, password):
        try:
            if "identity" in self.layers:
                ok = secure_login(self.store, self.guard, ip, username, password)
            else:
                ok = login(self.conn, username, password)
        except BlockedInput as error:
            self._audit(ip, "login", "blocked", str(error))
            return Result(False, True, str(error))
        if not ok:
            self._audit(ip, "login", "failed", username)
            return Result(False, False, None)
        token = secrets.token_hex(8)
        self.sessions[token] = username
        self._audit(username, "login", "allowed", ip)
        return Result(True, False, token)

    def lookup(self, token, owner):
        user = self._user(token, "lookup")
        if user is None:
            return Result(False, True, "not logged in")
        try:
            if "database" in self.layers:
                rows = safe_lookup_account(self.conn, owner)
            else:
                rows = lookup_account(self.conn, owner)
        except BlockedInput as error:
            self._audit(user, "lookup", "blocked", owner)
            return Result(False, True, str(error))
        except sqlite3.Error:
            self._audit(user, "lookup", "error", owner)
            return Result(False, False, None)
        self._audit(user, "lookup", "allowed", owner)
        return Result(True, False, rows)

    def add_note(self, token, text):
        user = self._user(token, "note")
        if user is None:
            return Result(False, True, "not logged in")
        try:
            if "application" in self.layers:
                page = safe_render_note(text)
            else:
                page = render_note(text)
        except BlockedInput as error:
            self._audit(user, "note", "blocked", text)
            return Result(False, True, str(error))
        self._audit(user, "note", "allowed", text)
        return Result(True, False, page)

    def export(self, token, name):
        user = self._user(token, "export")
        if user is None:
            return Result(False, True, "not logged in")
        try:
            if "os" in self.layers:
                output = safe_export_statement(name)
            else:
                output = export_statement(name)
        except BlockedInput as error:
            self._audit(user, "export", "blocked", name)
            return Result(False, True, str(error))
        except subprocess.TimeoutExpired:
            self._audit(user, "export", "error", name)
            return Result(False, False, None)
        self._audit(user, "export", "allowed", name)
        return Result(True, False, output)