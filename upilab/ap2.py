"""AP2 v0.2 Payment Mandates, verified and settled on UPI Lab.

Implements the Credential Provider / payment-network side of Google's Agent
Payments Protocol (AP2) v0.2 on top of the UPI Lab ledger:

* SD-JWT (selective disclosure) issuance, presentation and verification, ES256.
* Open Payment Mandate (vct ``mandate.payment.open.1``) signed by the user's key on a
  Trusted Surface, carrying the agent's key in ``cnf.jwk`` and a list of constraints.
* Closed Payment Mandate (vct ``mandate.payment.1``) signed by the agent as a key-binding
  JWT whose ``sd_hash`` binds it to the open mandate.
* Optional merchant-signed Checkout JWT: ``transaction_id`` must equal its hash.
* All eight open-mandate constraint types: allowed_payees, allowed_payment_instruments,
  allowed_pisps, amount_range, budget, agent_recurrence, execution_date, reference.
* Replay protection on (open mandate, nonce), and signed Payment Receipts whose
  ``reference`` is the hash of the closed mandate.

Spec: https://ap2-protocol.org/ (v0.2). Where the spec leaves something to the
implementation (e.g. the UPI form of a PaymentInstrument), the choice is documented here.
UPI Lab is a simulator: no real money moves.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from .ledger import Ledger

FREQ_SECONDS = {"ON_DEMAND": 0, "DAILY": 86400, "WEEKLY": 7 * 86400, "BIWEEKLY": 14 * 86400,
                "MONTHLY": 30 * 86400, "QUARTERLY": 91 * 86400, "ANNUALLY": 365 * 86400}


class AP2Error(Exception):
    """A verification failure. ``code`` goes into the error Payment Receipt."""

    def __init__(self, code: str, description: str):
        self.code, self.description = code, description
        super().__init__(f"{code}: {description}")


# ---- encoding & ES256 -------------------------------------------------------------
def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sha256_b64u(s: str) -> str:
    return b64u(hashlib.sha256(s.encode("ascii")).digest())


class Key:
    """A P-256 key pair for ES256."""

    def __init__(self, private: ec.EllipticCurvePrivateKey | None = None):
        self.private = private or ec.generate_private_key(ec.SECP256R1())

    @property
    def jwk(self) -> dict:
        n = self.private.public_key().public_numbers()
        return {"kty": "EC", "crv": "P-256", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}

    def sign(self, data: bytes) -> bytes:
        r, s = decode_dss_signature(self.private.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def public_key(jwk: dict) -> ec.EllipticCurvePublicKey:
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise AP2Error("invalid_key", "only EC P-256 keys (ES256) are supported")
    x = int.from_bytes(b64u_dec(jwk["x"]), "big")
    y = int.from_bytes(b64u_dec(jwk["y"]), "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def jwt_sign(payload: dict, key: Key, typ: str = "JWT") -> str:
    header = {"alg": "ES256", "typ": typ}
    signing_input = b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        b64u(json.dumps(payload, separators=(",", ":")).encode())
    return signing_input + "." + b64u(key.sign(signing_input.encode()))


def jwt_verify(token: str, jwk: dict, typ: str | None = None) -> dict:
    try:
        h64, p64, s64 = token.split(".")
        header = json.loads(b64u_dec(h64))
        payload = json.loads(b64u_dec(p64))
        sig = b64u_dec(s64)
    except (ValueError, json.JSONDecodeError) as e:
        raise AP2Error("malformed_jwt", str(e))
    if header.get("alg") != "ES256":
        raise AP2Error("unsupported_alg", f"alg {header.get('alg')!r} is not ES256")
    if typ and header.get("typ") != typ:
        raise AP2Error("wrong_typ", f"expected typ {typ!r}, got {header.get('typ')!r}")
    if len(sig) != 64:
        raise AP2Error("bad_signature", "ES256 signature must be 64 bytes")
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        public_key(jwk).verify(der, (h64 + "." + p64).encode(), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise AP2Error("bad_signature", "signature does not verify")
    return payload


# ---- SD-JWT ------------------------------------------------------------------------
def _disclose(claim: list) -> tuple[str, str]:
    d = b64u(json.dumps(claim, separators=(",", ":"), ensure_ascii=False).encode())
    return d, sha256_b64u(d)


def sd_jwt_issue(claims: dict, key: Key, sd_paths: Iterable[str] = ()) -> str:
    """Issue an SD-JWT. ``sd_paths`` lists top-level claim names to make selectively
    disclosable, or ``constraints[i].allowed`` to make each element of that array
    individually disclosable. Returns ``<jwt>~<disclosure>~...~``."""
    payload = json.loads(json.dumps(claims))
    disclosures: list[str] = []
    for path in sd_paths:
        if path.startswith("constraints[") and path.endswith("].allowed"):
            i = int(path[len("constraints["):path.index("]")])
            items = payload["constraints"][i]["allowed"]
            new = []
            for item in items:
                d, dig = _disclose([b64u(secrets.token_bytes(16)), item])
                disclosures.append(d)
                new.append({"...": dig})
            payload["constraints"][i]["allowed"] = new
        else:
            value = payload.pop(path)
            d, dig = _disclose([b64u(secrets.token_bytes(16)), path, value])
            disclosures.append(d)
            payload.setdefault("_sd", []).append(dig)
    if disclosures:
        payload["_sd_alg"] = "sha-256"
    return jwt_sign(payload, key, typ="dc+sd-jwt") + "~" + "".join(x + "~" for x in disclosures)


def sd_jwt_present(sd_jwt: str, keep: Callable[[list], bool] | None = None) -> str:
    """Drop disclosures the holder doesn't want to reveal. ``keep(decoded)`` decides."""
    parts = sd_jwt.split("~")
    jwt, discs = parts[0], [p for p in parts[1:] if p]
    kept = [d for d in discs if keep is None or keep(json.loads(b64u_dec(d)))]
    return jwt + "~" + "".join(d + "~" for d in kept)


def sd_jwt_verify(presentation: str, issuer_jwk: dict) -> tuple[dict, str]:
    """Verify the issuer signature and resolve disclosures.
    Returns (claims, issuer_part) where issuer_part is the exact string the
    KB-JWT's sd_hash covers."""
    if "~" not in presentation:
        raise AP2Error("malformed_sd_jwt", "missing '~' separators")
    head, _, kb = presentation.rpartition("~")
    issuer_part = head + "~"
    parts = head.split("~")
    payload = jwt_verify(parts[0], issuer_jwk, typ="dc+sd-jwt")
    if payload.get("_sd_alg", "sha-256") != "sha-256":
        raise AP2Error("unsupported_sd_alg", "only sha-256 is supported")
    by_digest: dict[str, Any] = {}
    for d in parts[1:]:
        if not d:
            continue
        try:
            by_digest[sha256_b64u(d)] = json.loads(b64u_dec(d))
        except (ValueError, json.JSONDecodeError):
            raise AP2Error("malformed_disclosure", "a disclosure is not valid base64url JSON")
    used: set[str] = set()

    def resolve(obj):
        if isinstance(obj, dict):
            out = {k: resolve(v) for k, v in obj.items() if k not in ("_sd", "_sd_alg")}
            for dig in obj.get("_sd", []):
                if dig in by_digest:
                    salt_name_value = by_digest[dig]
                    if len(salt_name_value) != 3:
                        raise AP2Error("malformed_disclosure", "object disclosure must have 3 elements")
                    name = salt_name_value[1]
                    if name in out:
                        raise AP2Error("duplicate_claim", f"claim {name!r} disclosed twice")
                    out[name] = resolve(salt_name_value[2])
                    used.add(dig)
            return out
        if isinstance(obj, list):
            out = []
            for el in obj:
                if isinstance(el, dict) and set(el) == {"..."}:
                    dig = el["..."]
                    if dig in by_digest:
                        sv = by_digest[dig]
                        if len(sv) != 2:
                            raise AP2Error("malformed_disclosure", "array disclosure must have 2 elements")
                        out.append(resolve(sv[1]))
                        used.add(dig)
                    # undisclosed elements are simply absent
                else:
                    out.append(resolve(el))
            return out
        return obj

    claims = resolve(payload)
    extra = set(by_digest) - used
    if extra:
        raise AP2Error("unreferenced_disclosure", "a disclosure does not match any digest in the credential")
    return claims, issuer_part


# ---- roles: Trusted Surface (user), Shopping Agent, Merchant -----------------------------------
def issue_open_payment_mandate(user_key: Key, agent_jwk: dict, constraints: list[dict], *,
                               ttl_seconds: int = 3600, now: float | None = None,
                               selectively_disclose_allowed: bool = True) -> str:
    """Trusted Surface: the user signs an open Payment Mandate for an agent."""
    now = int(now if now is not None else time.time())
    claims = {"vct": "mandate.payment.open.1", "iat": now, "exp": now + ttl_seconds,
              "cnf": {"jwk": agent_jwk}, "constraints": constraints}
    sd = [f"constraints[{i}].allowed" for i, c in enumerate(constraints)
          if selectively_disclose_allowed and "allowed" in c and isinstance(c["allowed"], list)]
    return sd_jwt_issue(claims, user_key, sd)


def merchant_checkout_jwt(merchant_key: Key, checkout: dict) -> str:
    """Merchant: sign the checkout (payload format is outside AP2's scope)."""
    return jwt_sign(checkout, merchant_key)


def close_payment_mandate(open_presentation: str, agent_key: Key, *, transaction_id: str, payee: dict,
                          amount: int, currency: str, payment_instrument: dict, nonce: str | None = None,
                          aud: str = "credential-provider", execution_date: str | None = None,
                          now: float | None = None) -> str:
    """Shopping Agent: append a closed Payment Mandate as a key-binding JWT whose
    sd_hash binds it to the open mandate presentation."""
    now = int(now if now is not None else time.time())
    issuer_part = open_presentation if open_presentation.endswith("~") else open_presentation + "~"
    kb = {"vct": "mandate.payment.1", "transaction_id": transaction_id, "payee": payee,
          "payment_amount": {"amount": amount, "currency": currency},
          "payment_instrument": payment_instrument, "iat": now, "aud": aud,
          "nonce": nonce or b64u(secrets.token_bytes(16)), "sd_hash": sha256_b64u(issuer_part)}
    if execution_date:
        kb["execution_date"] = execution_date
    return issuer_part + jwt_sign(kb, agent_key, typ="kb+jwt")


def transaction_id_for(checkout_jwt: str) -> str:
    return sha256_b64u(checkout_jwt)


# ---- Credential Provider on UPI Lab -----------------------------------------------------------
@dataclass
class MerchantInfo:
    id: str
    name: str
    vpa: str
    jwk: dict | None = None


class AP2CredentialProvider:
    """Verifies AP2 Payment Mandates and settles them on the UPI Lab ledger.

    UPI mapping (implementation choices, documented):
    * PaymentInstrument for UPI: ``{"type": "upi", "vpa": "<payer vpa>"}``; the payer VPA
      must be registered with the user's mandate-signing key (``register_user``).
    * Merchant ``id`` maps to a payee VPA via ``register_merchant``.
    * Amounts are integer minor units (paise) and currency must be ``INR``.
    """

    def __init__(self, ledger: Ledger, issuer_name: str = "upi-lab-cp", key: Key | None = None):
        self.lab, self.iss = ledger, issuer_name
        self.key = key or Key()
        self.user_keys: dict[str, dict] = {}       # payer VPA -> user's mandate-signing JWK
        self.merchants: dict[str, MerchantInfo] = {}
        self.budget_spent: dict[str, int] = {}     # open-mandate hash -> total settled (paise)
        self.occurrences: dict[str, list[float]] = {}
        self.seen_nonces: set[tuple[str, str]] = set()
        self._lock = threading.Lock()

    @property
    def jwk(self) -> dict:
        return self.key.jwk

    def register_user(self, vpa: str, jwk: dict) -> None:
        public_key(jwk)  # validate
        self.lab.resolve(vpa)
        self.user_keys[vpa] = jwk

    def register_merchant(self, merchant_id: str, name: str, vpa: str, jwk: dict | None = None) -> None:
        self.lab.resolve(vpa)
        if jwk:
            public_key(jwk)
        self.merchants[merchant_id] = MerchantInfo(merchant_id, name, vpa, jwk)

    # -- main entry point --
    def process(self, presentation: str, checkout_jwt: str | None = None) -> dict:
        """Verify a closed Payment Mandate (with its open mandate) and settle it.
        Always returns a Payment Receipt: {"receipt": <JWT>, "claims": {...}}."""
        closed_hash = sha256_b64u(presentation)
        try:
            with self._lock:
                result = self._verify_and_settle(presentation, checkout_jwt)
            claims = {"status": "Success", "payment_id": result["txn_id"],
                      "psp_confirmation_id": result["rrn"], "network_confirmation_id": result["rrn"]}
        except AP2Error as e:
            claims = {"status": "Error", "error": e.code, "error_description": e.description}
        claims.update({"iss": self.iss, "iat": int(self.lab.clock.now()), "reference": closed_hash})
        if claims["status"] == "Error":
            claims.setdefault("payment_id", "none")
        return {"receipt": jwt_sign(claims, self.key), "claims": claims}

    def _verify_and_settle(self, presentation: str, checkout_jwt: str | None) -> dict:
        now = self.lab.clock.now()
        head, sep, kb_jwt = presentation.rpartition("~")
        if not sep or not kb_jwt:
            raise AP2Error("missing_closed_mandate", "presentation has no key-binding JWT")
        # 1. unverified peek at the closed mandate to find the payer, then verify everything
        try:
            closed_unverified = json.loads(b64u_dec(kb_jwt.split(".")[1]))
        except (ValueError, IndexError, json.JSONDecodeError):
            raise AP2Error("malformed_jwt", "closed mandate is not a JWT")
        instrument = closed_unverified.get("payment_instrument") or {}
        payer_vpa = instrument.get("vpa")
        if instrument.get("type") != "upi" or payer_vpa not in self.user_keys:
            raise AP2Error("unknown_instrument", "payment_instrument must be a registered UPI VPA")
        # 2. open mandate: issuer signature by the user's key, disclosures resolved
        open_claims, issuer_part = sd_jwt_verify(head + "~" + kb_jwt, self.user_keys[payer_vpa])
        if open_claims.get("vct") != "mandate.payment.open.1":
            raise AP2Error("wrong_vct", "open mandate vct must be mandate.payment.open.1")
        if "exp" in open_claims and now > open_claims["exp"]:
            raise AP2Error("open_mandate_expired", "the open Payment Mandate has expired")
        agent_jwk = (open_claims.get("cnf") or {}).get("jwk")
        if not agent_jwk:
            raise AP2Error("missing_cnf", "open mandate has no cnf.jwk for the agent")
        # 3. closed mandate: agent signature, binding, audience, freshness, replay
        closed = jwt_verify(kb_jwt, agent_jwk, typ="kb+jwt")
        if closed.get("vct") != "mandate.payment.1":
            raise AP2Error("wrong_vct", "closed mandate vct must be mandate.payment.1")
        if closed.get("sd_hash") != sha256_b64u(issuer_part):
            raise AP2Error("binding_mismatch", "sd_hash does not bind the closed mandate to this open mandate")
        if closed.get("aud") != "credential-provider":
            raise AP2Error("wrong_audience", "closed Payment Mandate aud must be credential-provider")
        if not isinstance(closed.get("iat"), (int, float)) or abs(now - closed["iat"]) > 300:
            raise AP2Error("stale_closed_mandate", "iat must be within 5 minutes of now")
        if "exp" in closed and now > closed["exp"]:
            raise AP2Error("closed_mandate_expired", "the closed Payment Mandate has expired")
        open_hash = sha256_b64u(issuer_part)
        nonce = closed.get("nonce")
        if not nonce or (open_hash, nonce) in self.seen_nonces:
            raise AP2Error("replay", "nonce missing or already used for this open mandate")
        # 4. checkout binding
        if checkout_jwt is not None:
            if closed.get("transaction_id") != transaction_id_for(checkout_jwt):
                raise AP2Error("transaction_mismatch", "transaction_id is not the hash of the checkout_jwt")
        # 5. payee and amount
        payee = closed.get("payee") or {}
        merchant = self.merchants.get(payee.get("id"))
        if not merchant:
            raise AP2Error("unknown_payee", "payee.id is not a registered merchant")
        if checkout_jwt is not None and merchant.jwk:
            jwt_verify(checkout_jwt, merchant.jwk)
        amt = closed.get("payment_amount") or {}
        amount, currency = amt.get("amount"), amt.get("currency")
        if not isinstance(amount, int) or amount <= 0 or currency != "INR":
            raise AP2Error("invalid_amount", "payment_amount must be a positive integer in INR minor units")
        # 6. constraints
        for c in open_claims.get("constraints", []):
            self._check(c, closed, open_hash, payee, amount, currency, instrument, now)
        # 7. settle on the UPI ledger (the user's authorization is the mandate itself)
        rec = self.lab.pay(payer_vpa, merchant.vpa, amount, note=f"ap2:{closed['transaction_id'][:16]}",
                           _skip_pin=True)
        if rec["status"] != "SUCCESS":
            raise AP2Error("settlement_failed", rec["failure_code"] or "payment failed")
        self.seen_nonces.add((open_hash, nonce))
        self.budget_spent[open_hash] = self.budget_spent.get(open_hash, 0) + amount
        self.occurrences.setdefault(open_hash, []).append(now)
        return rec

    def _check(self, c: dict, closed: dict, open_hash: str, payee: dict, amount: int, currency: str,
               instrument: dict, now: float) -> None:
        t = c.get("type")
        if t == "payment.allowed_payees":
            allowed = c.get("allowed") or []
            if not allowed:
                raise AP2Error("constraint_invalid", "allowed_payees revealed no entries")
            if not any(p.get("id") == payee.get("id") for p in allowed):
                raise AP2Error("payee_not_allowed", f"payee {payee.get('id')!r} is not in allowed_payees")
        elif t == "payment.allowed_payment_instruments":
            allowed = c.get("allowed") or []
            if not any(i.get("type") == instrument.get("type") and i.get("vpa") == instrument.get("vpa") for i in allowed):
                raise AP2Error("instrument_not_allowed", "payment_instrument is not in allowed_payment_instruments")
        elif t == "payment.allowed_pisps":
            pisp = closed.get("pisp") or {}
            if not any(p.get("id") == pisp.get("id") for p in c.get("allowed") or []):
                raise AP2Error("pisp_not_allowed", "the facilitating PISP is not allowed")
        elif t == "payment.amount_range":
            if c.get("currency") != currency:
                raise AP2Error("currency_mismatch", "amount_range currency does not match")
            if amount > c["max"] or amount < c.get("min", 0):
                raise AP2Error("amount_out_of_range", f"{amount} is outside [{c.get('min', 0)}, {c['max']}]")
        elif t == "payment.budget":
            if c.get("currency") != currency:
                raise AP2Error("currency_mismatch", "budget currency does not match")
            if self.budget_spent.get(open_hash, 0) + amount > c["max"]:
                raise AP2Error("budget_exceeded", "this payment would exceed the mandate's budget")
        elif t == "payment.agent_recurrence":
            occ = self.occurrences.get(open_hash, [])
            if c.get("max_occurrences") is not None and len(occ) >= c["max_occurrences"]:
                raise AP2Error("recurrence_exhausted", "max_occurrences reached")
            gap = FREQ_SECONDS.get(c.get("frequency"))
            if gap is None:
                raise AP2Error("constraint_invalid", f"unknown frequency {c.get('frequency')!r}")
            if occ and now - occ[-1] < gap:
                raise AP2Error("recurrence_too_soon", f"previous payment was less than one {c['frequency']} period ago")
        elif t == "payment.execution_date":
            ed = closed.get("execution_date")
            if not ed:
                raise AP2Error("missing_execution_date", "execution_date constraint needs execution_date")
            if (c.get("not_before") and ed < c["not_before"]) or (c.get("not_after") and ed > c["not_after"]):
                raise AP2Error("execution_date_out_of_window", f"{ed} is outside the allowed window")
        elif t == "payment.reference":
            # Ties the payment to an open Checkout Mandate. UPI Lab doesn't verify the
            # checkout delegation chain, so a reference must match the transaction id.
            if c.get("conditional_transaction_id") != closed.get("transaction_id"):
                raise AP2Error("reference_mismatch", "transaction_id does not match conditional_transaction_id")
        else:
            raise AP2Error("unknown_constraint", f"unsupported constraint type {t!r}")



# ---- Checkout Mandates (merchant side) ------------------------------------------------------
def issue_open_checkout_mandate(user_key: Key, agent_jwk: dict, constraints: list[dict], *,
                                ttl_seconds: int = 3600, now: float | None = None) -> str:
    """Trusted Surface: the user signs an open Checkout Mandate (mandate.checkout.open.1).
    Constraints: ``checkout.allowed_merchants`` and ``checkout.line_items``."""
    now = int(now if now is not None else time.time())
    claims = {"vct": "mandate.checkout.open.1", "iat": now, "exp": now + ttl_seconds,
              "cnf": {"jwk": agent_jwk}, "constraints": constraints}
    sd = [f"constraints[{i}].allowed" for i, c in enumerate(constraints) if isinstance(c.get("allowed"), list)]
    return sd_jwt_issue(claims, user_key, sd)


def close_checkout_mandate(open_presentation: str, agent_key: Key, checkout_jwt: str, *,
                           nonce: str | None = None, aud: str = "merchant", now: float | None = None) -> str:
    """Shopping Agent: bind a merchant-signed checkout to the open Checkout Mandate."""
    now = int(now if now is not None else time.time())
    issuer_part = open_presentation if open_presentation.endswith("~") else open_presentation + "~"
    kb = {"vct": "mandate.checkout.1", "checkout_jwt": checkout_jwt, "checkout_hash": sha256_b64u(checkout_jwt),
          "iat": now, "aud": aud, "nonce": nonce or b64u(secrets.token_bytes(16)),
          "sd_hash": sha256_b64u(issuer_part)}
    return issuer_part + jwt_sign(kb, agent_key, typ="kb+jwt")


def line_items_satisfied(requirements: list[dict], items: list[dict]) -> bool:
    """AP2 ``checkout.line_items``: every requirement needs ``quantity`` units drawn from
    checkout items whose id is in its ``acceptable_items``; a unit can serve only one
    requirement. Solved exactly as a max-flow (Edmonds-Karp) on
    source -> requirement (cap quantity) -> item (if acceptable) -> sink (cap item quantity).
    UPI Lab is strict: checkout units that serve no requirement also fail the check."""
    reqs = [(int(r["quantity"]), {a["id"] for a in r.get("acceptable_items", [])}) for r in requirements]
    its = [(i["id"], int(i.get("quantity", 1))) for i in items]
    n_r, n_i = len(reqs), len(its)
    S, T = 0, 1 + n_r + n_i
    cap: dict[tuple[int, int], int] = {}
    adj: dict[int, set[int]] = {k: set() for k in range(T + 1)}

    def edge(u, v, c):
        cap[(u, v)] = cap.get((u, v), 0) + c
        cap.setdefault((v, u), 0)
        adj[u].add(v); adj[v].add(u)

    for ri, (q, ok) in enumerate(reqs):
        edge(S, 1 + ri, q)
        for ii, (iid, _) in enumerate(its):
            if iid in ok:
                edge(1 + ri, 1 + n_r + ii, q)
    for ii, (_, qty) in enumerate(its):
        edge(1 + n_r + ii, T, qty)
    flow = 0
    while True:
        parent = {S: None}
        queue = [S]
        while queue and T not in parent:
            u = queue.pop(0)
            for v in adj[u]:
                if v not in parent and cap[(u, v)] > 0:
                    parent[v] = u
                    queue.append(v)
        if T not in parent:
            break
        bottleneck, v = float("inf"), T
        while parent[v] is not None:
            bottleneck = min(bottleneck, cap[(parent[v], v)]); v = parent[v]
        v = T
        while parent[v] is not None:
            u = parent[v]; cap[(u, v)] -= bottleneck; cap[(v, u)] += bottleneck; v = u
        flow += int(bottleneck)
    return flow == sum(q for q, _ in reqs) == sum(q for _, q in its)


class AP2MerchantVerifier:
    """Merchant side: verify a closed Checkout Mandate before accepting an agent's order.
    The merchant supplies the checkout JWT it issued, so a swapped cart cannot pass."""

    def __init__(self, merchant_id: str, merchant_jwk: dict, clock: Callable[[], float] | None = None):
        self.merchant_id, self.merchant_jwk = merchant_id, merchant_jwk
        self.clock = clock or time.time
        self.seen_nonces: set[tuple[str, str]] = set()

    def verify(self, presentation: str, issued_checkout_jwt: str, user_jwk: dict) -> dict:
        now = self.clock()
        head, sep, kb_jwt = presentation.rpartition("~")
        if not sep or not kb_jwt:
            raise AP2Error("missing_closed_mandate", "presentation has no key-binding JWT")
        open_claims, issuer_part = sd_jwt_verify(presentation, user_jwk)
        if open_claims.get("vct") != "mandate.checkout.open.1":
            raise AP2Error("wrong_vct", "open mandate vct must be mandate.checkout.open.1")
        if "exp" in open_claims and now > open_claims["exp"]:
            raise AP2Error("open_mandate_expired", "the open Checkout Mandate has expired")
        agent_jwk = (open_claims.get("cnf") or {}).get("jwk")
        if not agent_jwk:
            raise AP2Error("missing_cnf", "open mandate has no cnf.jwk for the agent")
        closed = jwt_verify(kb_jwt, agent_jwk, typ="kb+jwt")
        if closed.get("vct") != "mandate.checkout.1":
            raise AP2Error("wrong_vct", "closed mandate vct must be mandate.checkout.1")
        if closed.get("sd_hash") != sha256_b64u(issuer_part):
            raise AP2Error("binding_mismatch", "sd_hash does not bind the closed mandate to this open mandate")
        if closed.get("aud") != "merchant":
            raise AP2Error("wrong_audience", "closed Checkout Mandate aud must be merchant")
        if not isinstance(closed.get("iat"), (int, float)) or abs(now - closed["iat"]) > 300:
            raise AP2Error("stale_closed_mandate", "iat must be within 5 minutes of now")
        key = (sha256_b64u(issuer_part), closed.get("nonce") or "")
        if not closed.get("nonce") or key in self.seen_nonces:
            raise AP2Error("replay", "nonce missing or already used for this open mandate")
        if closed.get("checkout_jwt") != issued_checkout_jwt:
            raise AP2Error("checkout_mismatch", "the mandate covers a different checkout than the one issued")
        if closed.get("checkout_hash") != sha256_b64u(issued_checkout_jwt):
            raise AP2Error("checkout_hash_mismatch", "checkout_hash does not match the checkout_jwt")
        checkout = jwt_verify(issued_checkout_jwt, self.merchant_jwk)
        for c in open_claims.get("constraints", []):
            t = c.get("type")
            if t == "checkout.allowed_merchants":
                allowed = c.get("allowed") or []
                if not allowed:
                    raise AP2Error("constraint_invalid", "allowed_merchants revealed no entries")
                if not any(m.get("id") == self.merchant_id for m in allowed):
                    raise AP2Error("merchant_not_allowed", f"merchant {self.merchant_id!r} is not allowed")
            elif t == "checkout.line_items":
                if not line_items_satisfied(c.get("items", []), checkout.get("line_items", [])):
                    raise AP2Error("line_items_mismatch", "the cart does not match the authorised items and quantities")
            else:
                raise AP2Error("unknown_constraint", f"unsupported constraint type {t!r}")
        self.seen_nonces.add(key)
        return {"checkout": checkout, "transaction_id": transaction_id_for(issued_checkout_jwt)}
