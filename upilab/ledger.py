"""Core ledger for UPI Lab: banks, accounts, VPAs, payments, collect requests,
and agent spending grants.

All money is integer paise. Every state change runs inside one SQLite
transaction behind a process-wide lock, so balances always reconcile.

UPI Lab is a simulator for testing. It is not affiliated with NPCI or any
bank, and it never moves real money.
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    holder TEXT NOT NULL,
    bank TEXT NOT NULL,
    balance INTEGER NOT NULL CHECK (balance >= 0)
);
CREATE TABLE IF NOT EXISTS vpas (
    vpa TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    pin_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS payments (
    txn_id TEXT PRIMARY KEY,
    rrn TEXT NOT NULL,
    payer_vpa TEXT NOT NULL,
    payee_vpa TEXT NOT NULL,
    amount INTEGER NOT NULL,
    status TEXT NOT NULL,
    failure_code TEXT,
    note TEXT,
    grant_id TEXT,
    idempotency_key TEXT UNIQUE,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS collect_requests (
    id TEXT PRIMARY KEY,
    payee_vpa TEXT NOT NULL,
    payer_vpa TEXT NOT NULL,
    amount INTEGER NOT NULL,
    note TEXT,
    status TEXT NOT NULL,
    txn_id TEXT,
    expires_at REAL NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY,
    owner_vpa TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    per_txn_limit INTEGER NOT NULL,
    total_limit INTEGER NOT NULL,
    spent INTEGER NOT NULL DEFAULT 0,
    allowed_payees TEXT NOT NULL,
    expires_at REAL NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    data TEXT NOT NULL,
    at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS faults (
    vpa TEXT PRIMARY KEY,
    code TEXT NOT NULL,
    remaining INTEGER NOT NULL
);
"""

# Failure codes are UPI Lab's own, chosen to read clearly in tests.
FAILURE_CODES = {
    "INSUFFICIENT_FUNDS": "Payer account balance is too low",
    "INVALID_VPA": "VPA does not exist",
    "WRONG_PIN": "PIN did not match",
    "BANK_TIMEOUT": "Simulated timeout at the payer bank",
    "PAYEE_BANK_DOWN": "Simulated outage at the payee bank",
    "SELF_PAYMENT": "Payer and payee are the same VPA",
    "GRANT_NOT_FOUND": "No such spending grant",
    "GRANT_REVOKED": "The grant was revoked by its owner",
    "GRANT_EXPIRED": "The grant has expired",
    "GRANT_WRONG_AGENT": "The grant belongs to a different agent",
    "GRANT_PAYEE_NOT_ALLOWED": "The payee is not on the grant's allow-list",
    "GRANT_PER_TXN_LIMIT": "Amount exceeds the grant's per-payment limit",
    "GRANT_TOTAL_LIMIT": "Amount would exceed the grant's total budget",
}
INJECTABLE = {"INSUFFICIENT_FUNDS", "WRONG_PIN", "BANK_TIMEOUT", "PAYEE_BANK_DOWN"}


class LabError(Exception):
    def __init__(self, code: str, detail: str | None = None):
        self.code = code
        super().__init__(detail or FAILURE_CODES.get(code, code))


def _hash_pin(pin: str) -> str:
    import hashlib
    return hashlib.sha256(("upilab:" + pin).encode()).hexdigest()


def _now() -> float:
    return time.time()


@dataclass
class Clock:
    """Injectable clock so tests can move time forward."""
    offset: float = 0.0

    def now(self) -> float:
        return _now() + self.offset


class Ledger:
    def __init__(self, path: str = ":memory:", clock: Clock | None = None):
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        if path != ":memory:":
            self._db.execute("PRAGMA journal_mode = WAL")
            self._db.execute("PRAGMA synchronous = NORMAL")
        self._db.executescript(SCHEMA)
        self._lock = threading.RLock()
        self.clock = clock or Clock()

    # ---- helpers -------------------------------------------------------
    def _tx(self):
        ledger = self

        class _T:
            def __enter__(self_inner):
                ledger._lock.acquire()
                ledger._db.execute("BEGIN IMMEDIATE")
                return ledger._db

            def __exit__(self_inner, exc_type, exc, tb):
                try:
                    ledger._db.execute("ROLLBACK" if exc_type else "COMMIT")
                finally:
                    ledger._lock.release()
                return False

        return _T()

    def _event(self, db, type_: str, data: dict[str, Any]) -> None:
        db.execute("INSERT INTO events(type, data, at) VALUES (?,?,?)",
                   (type_, json.dumps(data), self.clock.now()))

    @staticmethod
    def _id(prefix: str) -> str:
        return f"{prefix}_{secrets.token_hex(8)}"

    @staticmethod
    def _rrn() -> str:
        return str(secrets.randbelow(9 * 10**11) + 10**11)  # 12 digits

    # ---- accounts & VPAs ----------------------------------------------
    def open_account(self, holder: str, bank: str, balance: int, vpa: str, pin: str = "1234") -> dict:
        if balance < 0:
            raise ValueError("balance must be >= 0")
        _validate_vpa(vpa)
        acc_id = self._id("acc")
        with self._tx() as db:
            if db.execute("SELECT 1 FROM vpas WHERE vpa=?", (vpa,)).fetchone():
                raise ValueError(f"VPA {vpa} already exists")
            db.execute("INSERT INTO accounts VALUES (?,?,?,?)", (acc_id, holder, bank, balance))
            db.execute("INSERT INTO vpas VALUES (?,?,?)", (vpa, acc_id, _hash_pin(pin)))
            self._event(db, "account.opened", {"account_id": acc_id, "vpa": vpa, "bank": bank})
        return {"account_id": acc_id, "vpa": vpa, "holder": holder, "bank": bank, "balance": balance}

    def resolve(self, vpa: str) -> dict:
        row = self._db.execute(
            "SELECT v.vpa, a.holder, a.bank FROM vpas v JOIN accounts a ON a.id=v.account_id WHERE v.vpa=?",
            (vpa,)).fetchone()
        if not row:
            raise LabError("INVALID_VPA")
        return {"vpa": row["vpa"], "name": row["holder"], "bank": row["bank"]}

    def balance(self, vpa: str) -> int:
        row = self._db.execute(
            "SELECT a.balance FROM vpas v JOIN accounts a ON a.id=v.account_id WHERE v.vpa=?", (vpa,)).fetchone()
        if not row:
            raise LabError("INVALID_VPA")
        return row["balance"]

    def total_money(self) -> int:
        return self._db.execute("SELECT COALESCE(SUM(balance),0) FROM accounts").fetchone()[0]

    # ---- fault injection ------------------------------------------------
    def inject_fault(self, vpa: str, code: str, times: int = 1) -> None:
        if code not in INJECTABLE:
            raise ValueError(f"code must be one of {sorted(INJECTABLE)}")
        with self._tx() as db:
            db.execute("INSERT OR REPLACE INTO faults VALUES (?,?,?)", (vpa, code, times))

    def _take_fault(self, db, vpa: str) -> str | None:
        row = db.execute("SELECT code, remaining FROM faults WHERE vpa=?", (vpa,)).fetchone()
        if not row:
            return None
        if row["remaining"] <= 1:
            db.execute("DELETE FROM faults WHERE vpa=?", (vpa,))
        else:
            db.execute("UPDATE faults SET remaining=remaining-1 WHERE vpa=?", (vpa,))
        return row["code"]

    # ---- payments -------------------------------------------------------
    def pay(self, payer_vpa: str, payee_vpa: str, amount: int, pin: str | None = None,
            note: str | None = None, idempotency_key: str | None = None,
            _grant_id: str | None = None, _skip_pin: bool = False) -> dict:
        """Push payment. Returns the payment record; failures are recorded, not raised,
        except for malformed input (ValueError)."""
        if not isinstance(amount, int) or amount <= 0:
            raise ValueError("amount must be a positive integer number of paise")
        with self._tx() as db:
            if idempotency_key:
                prior = db.execute("SELECT * FROM payments WHERE idempotency_key=?", (idempotency_key,)).fetchone()
                if prior:
                    return dict(prior)
            txn_id, rrn = self._id("txn"), self._rrn()
            code = self._check_and_move(db, payer_vpa, payee_vpa, amount, pin, _skip_pin)
            status = "SUCCESS" if code is None else "FAILED"
            rec = {"txn_id": txn_id, "rrn": rrn, "payer_vpa": payer_vpa, "payee_vpa": payee_vpa,
                   "amount": amount, "status": status, "failure_code": code, "note": note,
                   "grant_id": _grant_id, "idempotency_key": idempotency_key, "created_at": self.clock.now()}
            db.execute("INSERT INTO payments VALUES (:txn_id,:rrn,:payer_vpa,:payee_vpa,:amount,:status,"
                       ":failure_code,:note,:grant_id,:idempotency_key,:created_at)", rec)
            self._event(db, "payment." + status.lower(), {k: rec[k] for k in
                        ("txn_id", "rrn", "payer_vpa", "payee_vpa", "amount", "failure_code", "grant_id")})
            return rec

    def _check_and_move(self, db, payer: str, payee: str, amount: int, pin: str | None, skip_pin: bool) -> str | None:
        if payer == payee:
            return "SELF_PAYMENT"
        p = db.execute("SELECT v.pin_hash, a.id, a.balance FROM vpas v JOIN accounts a ON a.id=v.account_id "
                       "WHERE v.vpa=?", (payer,)).fetchone()
        q = db.execute("SELECT a.id FROM vpas v JOIN accounts a ON a.id=v.account_id WHERE v.vpa=?",
                       (payee,)).fetchone()
        if not p or not q:
            return "INVALID_VPA"
        fault = self._take_fault(db, payer) or self._take_fault(db, payee)
        if fault:
            return fault
        if not skip_pin and (pin is None or _hash_pin(pin) != p["pin_hash"]):
            return "WRONG_PIN"
        if p["balance"] < amount:
            return "INSUFFICIENT_FUNDS"
        db.execute("UPDATE accounts SET balance=balance-? WHERE id=?", (amount, p["id"]))
        db.execute("UPDATE accounts SET balance=balance+? WHERE id=?", (amount, q["id"]))
        return None

    def status(self, txn_id: str) -> dict:
        row = self._db.execute("SELECT * FROM payments WHERE txn_id=?", (txn_id,)).fetchone()
        if not row:
            raise KeyError(txn_id)
        return dict(row)

    def refund(self, txn_id: str, amount: int | None = None) -> dict:
        orig = self.status(txn_id)
        if orig["status"] != "SUCCESS":
            raise ValueError("only successful payments can be refunded")
        refunded = self._db.execute(
            "SELECT COALESCE(SUM(amount),0) FROM payments WHERE note=? AND status='SUCCESS'",
            (f"refund:{txn_id}",)).fetchone()[0]
        amount = amount if amount is not None else orig["amount"] - refunded
        if amount <= 0 or refunded + amount > orig["amount"]:
            raise ValueError("refund exceeds the original amount")
        return self.pay(orig["payee_vpa"], orig["payer_vpa"], amount, note=f"refund:{txn_id}", _skip_pin=True)

    # ---- collect requests ---------------------------------------------
    def request_collect(self, payee_vpa: str, payer_vpa: str, amount: int, note: str | None = None,
                        ttl_seconds: int = 600) -> dict:
        self.resolve(payee_vpa); self.resolve(payer_vpa)
        if amount <= 0:
            raise ValueError("amount must be positive")
        cid = self._id("col")
        now = self.clock.now()
        with self._tx() as db:
            db.execute("INSERT INTO collect_requests VALUES (?,?,?,?,?,?,?,?,?)",
                       (cid, payee_vpa, payer_vpa, amount, note, "PENDING", None, now + ttl_seconds, now))
            self._event(db, "collect.requested", {"id": cid, "payee_vpa": payee_vpa, "payer_vpa": payer_vpa, "amount": amount})
        return self.get_collect(cid)

    def get_collect(self, cid: str) -> dict:
        row = self._db.execute("SELECT * FROM collect_requests WHERE id=?", (cid,)).fetchone()
        if not row:
            raise KeyError(cid)
        rec = dict(row)
        if rec["status"] == "PENDING" and self.clock.now() > rec["expires_at"]:
            rec["status"] = "EXPIRED"
        return rec

    def respond_collect(self, cid: str, approve: bool, pin: str | None = None) -> dict:
        req = self.get_collect(cid)
        if req["status"] != "PENDING":
            raise ValueError(f"collect request is {req['status']}")
        if not approve:
            new_status, txn_id = "DECLINED", None
        else:
            payment = self.pay(req["payer_vpa"], req["payee_vpa"], req["amount"], pin=pin, note=req["note"])
            new_status = "PAID" if payment["status"] == "SUCCESS" else "FAILED"
            txn_id = payment["txn_id"]
        with self._tx() as db:
            db.execute("UPDATE collect_requests SET status=?, txn_id=? WHERE id=?", (new_status, txn_id, cid))
            self._event(db, "collect." + new_status.lower(), {"id": cid, "txn_id": txn_id})
        return self.get_collect(cid)

    # ---- agent spending grants ------------------------------------------
    def create_grant(self, owner_vpa: str, pin: str, agent_id: str, per_txn_limit: int, total_limit: int,
                     allowed_payees: Iterable[str] = (), ttl_seconds: int = 86400) -> dict:
        """The owner authorises an agent to spend from their VPA within limits.
        Models the public ideas behind UPI Circle delegation and Reserve Pay caps."""
        row = self._db.execute("SELECT pin_hash FROM vpas WHERE vpa=?", (owner_vpa,)).fetchone()
        if not row:
            raise LabError("INVALID_VPA")
        if _hash_pin(pin) != row["pin_hash"]:
            raise LabError("WRONG_PIN")
        if not (0 < per_txn_limit <= total_limit):
            raise ValueError("need 0 < per_txn_limit <= total_limit")
        gid = self._id("grant")
        now = self.clock.now()
        payees = sorted(set(allowed_payees))
        with self._tx() as db:
            db.execute("INSERT INTO grants VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (gid, owner_vpa, agent_id, per_txn_limit, total_limit, 0, json.dumps(payees),
                        now + ttl_seconds, 0, now))
            self._event(db, "grant.created", {"id": gid, "owner_vpa": owner_vpa, "agent_id": agent_id,
                                              "per_txn_limit": per_txn_limit, "total_limit": total_limit})
        return self.get_grant(gid)

    def get_grant(self, gid: str) -> dict:
        row = self._db.execute("SELECT * FROM grants WHERE id=?", (gid,)).fetchone()
        if not row:
            raise LabError("GRANT_NOT_FOUND")
        g = dict(row)
        g["allowed_payees"] = json.loads(g["allowed_payees"])
        g["revoked"] = bool(g["revoked"])
        g["remaining"] = g["total_limit"] - g["spent"]
        return g

    def revoke_grant(self, gid: str) -> dict:
        self.get_grant(gid)
        with self._tx() as db:
            db.execute("UPDATE grants SET revoked=1 WHERE id=?", (gid,))
            self._event(db, "grant.revoked", {"id": gid})
        return self.get_grant(gid)

    def agent_pay(self, grant_id: str, agent_id: str, payee_vpa: str, amount: int,
                  note: str | None = None, idempotency_key: str | None = None) -> dict:
        """An agent pays under a grant. Every rule is checked and the budget is
        reserved in the same transaction as the money movement."""
        if not isinstance(amount, int) or amount <= 0:
            raise ValueError("amount must be a positive integer number of paise")
        with self._tx() as db:
            if idempotency_key:
                prior = db.execute("SELECT * FROM payments WHERE idempotency_key=?", (idempotency_key,)).fetchone()
                if prior:
                    return dict(prior)
            row = db.execute("SELECT * FROM grants WHERE id=?", (grant_id,)).fetchone()
            code = self._grant_violation(row, agent_id, payee_vpa, amount)
            owner = row["owner_vpa"] if row else "unknown"
            if code is None:
                code = self._check_and_move(db, owner, payee_vpa, amount, None, skip_pin=True)
                if code is None:
                    db.execute("UPDATE grants SET spent=spent+? WHERE id=?", (amount, grant_id))
            status = "SUCCESS" if code is None else "FAILED"
            rec = {"txn_id": self._id("txn"), "rrn": self._rrn(), "payer_vpa": owner, "payee_vpa": payee_vpa,
                   "amount": amount, "status": status, "failure_code": code, "note": note,
                   "grant_id": grant_id, "idempotency_key": idempotency_key, "created_at": self.clock.now()}
            db.execute("INSERT INTO payments VALUES (:txn_id,:rrn,:payer_vpa,:payee_vpa,:amount,:status,"
                       ":failure_code,:note,:grant_id,:idempotency_key,:created_at)", rec)
            self._event(db, "agent_payment." + status.lower(),
                        {"txn_id": rec["txn_id"], "grant_id": grant_id, "agent_id": agent_id,
                         "payee_vpa": payee_vpa, "amount": amount, "failure_code": code})
            return rec

    def _grant_violation(self, row, agent_id: str, payee: str, amount: int) -> str | None:
        if row is None:
            return "GRANT_NOT_FOUND"
        if row["revoked"]:
            return "GRANT_REVOKED"
        if self.clock.now() > row["expires_at"]:
            return "GRANT_EXPIRED"
        if row["agent_id"] != agent_id:
            return "GRANT_WRONG_AGENT"
        payees = json.loads(row["allowed_payees"])
        if payees and payee not in payees:
            return "GRANT_PAYEE_NOT_ALLOWED"
        if amount > row["per_txn_limit"]:
            return "GRANT_PER_TXN_LIMIT"
        if row["spent"] + amount > row["total_limit"]:
            return "GRANT_TOTAL_LIMIT"
        return None

    # ---- events -----------------------------------------------------------
    def events(self, after: int = 0, limit: int = 100) -> list[dict]:
        rows = self._db.execute("SELECT * FROM events WHERE seq>? ORDER BY seq LIMIT ?", (after, limit)).fetchall()
        return [{"seq": r["seq"], "type": r["type"], "data": json.loads(r["data"]), "at": r["at"]} for r in rows]


def _validate_vpa(vpa: str) -> None:
    import re
    if not re.fullmatch(r"[A-Za-z0-9.\-_]{2,64}@[A-Za-z][A-Za-z0-9]{1,31}", vpa):
        raise ValueError(f"not a valid VPA: {vpa!r}")
