"""HTTP API for UPI Lab (FastAPI). Amounts are integer paise."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from importlib import resources
from typing import Optional

import httpx
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from . import __version__
from .ledger import FAILURE_CODES, LabError, Ledger
from .testdata import IndiaFaker

DISCLAIMER = "UPI Lab is a test simulator. It is not affiliated with NPCI or any bank and never moves real money."


class OpenAccount(BaseModel):
    holder: str
    vpa: str = Field(examples=["asha@labbank"])
    bank: str = "Lab Bank"
    balance: int = Field(100_000, ge=0, description="Opening balance in paise")
    pin: str = "1234"


class Pay(BaseModel):
    payer_vpa: str
    payee_vpa: str
    amount: int = Field(gt=0, description="Paise")
    pin: str
    note: Optional[str] = None


class Collect(BaseModel):
    payee_vpa: str
    payer_vpa: str
    amount: int = Field(gt=0)
    note: Optional[str] = None
    ttl_seconds: int = Field(600, gt=0, le=86400)


class CollectResponse(BaseModel):
    approve: bool
    pin: Optional[str] = None


class Refund(BaseModel):
    amount: Optional[int] = Field(None, gt=0)


class GrantIn(BaseModel):
    owner_vpa: str
    pin: str
    agent_id: str
    per_txn_limit: int = Field(gt=0)
    total_limit: int = Field(gt=0)
    allowed_payees: list[str] = []
    ttl_seconds: int = Field(86400, gt=0)


class AgentPay(BaseModel):
    grant_id: str
    agent_id: str
    payee_vpa: str
    amount: int = Field(gt=0)
    note: Optional[str] = None


class MandateIn(BaseModel):
    payer_vpa: str
    pin: str
    payee_vpa: str
    max_amount: int = Field(gt=0)
    frequency: str = Field("MONTHLY", description="ONETIME, DAILY, WEEKLY, MONTHLY, YEARLY or AS_PRESENTED")
    valid_days: int = Field(365, gt=0, le=3650)
    purpose: Optional[str] = None


class MandateStatus(BaseModel):
    status: str = Field(description="ACTIVE, PAUSED or REVOKED")
    pin: str


class Notice(BaseModel):
    amount: int = Field(gt=0)


class AP2User(BaseModel):
    vpa: str
    jwk: dict = Field(description="The user's P-256 public JWK used to sign open Payment Mandates")


class AP2Merchant(BaseModel):
    id: str
    name: str
    vpa: str
    jwk: Optional[dict] = Field(None, description="Merchant key for verifying Checkout JWTs (optional)")


class AP2Mandate(BaseModel):
    presentation: str = Field(description="Open Payment Mandate SD-JWT + closed mandate KB-JWT")
    checkout_jwt: Optional[str] = None


class AP2CheckoutVerify(BaseModel):
    merchant_id: str
    user_vpa: str = Field(description="VPA whose registered key signed the open Checkout Mandate")
    presentation: str
    checkout_jwt: str = Field(description="The checkout JWT the merchant issued")


class Fault(BaseModel):
    vpa: str
    code: str
    times: int = Field(1, ge=1, le=1000)


class Webhook(BaseModel):
    url: str
    secret: str = Field(min_length=8)


def create_app(ledger: Ledger | None = None, seed_demo: bool = True) -> FastAPI:
    ledger = ledger or Ledger(os.environ.get("UPILAB_DB", ":memory:"))
    app = FastAPI(title="UPI Lab", version=__version__,
                  description=DISCLAIMER + "\n\nAll amounts are integer paise (₹1 = 100).")
    app.state.ledger = ledger
    hooks: list[Webhook] = []
    cursor = {"seq": 0}

    if seed_demo and ledger.total_money() == 0:
        seed(ledger)

    def deliver():
        while True:
            time.sleep(0.5)
            if not hooks:
                continue
            for ev in ledger.events(after=cursor["seq"], limit=200):
                cursor["seq"] = ev["seq"]
                body = json.dumps(ev).encode()
                for h in list(hooks):
                    sig = hmac.new(h.secret.encode(), body, hashlib.sha256).hexdigest()
                    try:
                        httpx.post(h.url, content=body, timeout=3,
                                   headers={"content-type": "application/json", "x-upilab-signature": sig})
                    except httpx.HTTPError:
                        pass

    threading.Thread(target=deliver, daemon=True).start()

    def err(e: Exception):
        if isinstance(e, LabError):
            raise HTTPException(404 if e.code == "INVALID_VPA" else 403, {"code": e.code, "message": str(e)})
        if isinstance(e, KeyError):
            raise HTTPException(404, {"code": "NOT_FOUND", "message": f"{e.args[0]} not found"})
        raise HTTPException(422, {"code": "INVALID_REQUEST", "message": str(e)})

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard():
        return resources.files("upilab").joinpath("dashboard.html").read_text()

    @app.get("/healthz")
    def health():
        return {"ok": True, "version": __version__, "disclaimer": DISCLAIMER}

    @app.get("/v1/failure-codes")
    def codes():
        return FAILURE_CODES

    @app.post("/v1/accounts", status_code=201)
    def open_account(b: OpenAccount):
        try:
            return ledger.open_account(b.holder, b.bank, b.balance, b.vpa, b.pin)
        except Exception as e:
            err(e)

    @app.get("/v1/vpas/{vpa}")
    def resolve(vpa: str):
        try:
            return ledger.resolve(vpa)
        except Exception as e:
            err(e)

    @app.get("/v1/vpas/{vpa}/balance")
    def balance(vpa: str):
        try:
            return {"vpa": vpa, "balance": ledger.balance(vpa)}
        except Exception as e:
            err(e)

    @app.post("/v1/payments")
    def pay(b: Pay, idempotency_key: Optional[str] = Header(None)):
        try:
            return ledger.pay(b.payer_vpa, b.payee_vpa, b.amount, b.pin, b.note, idempotency_key)
        except Exception as e:
            err(e)

    @app.get("/v1/payments/{txn_id}")
    def status(txn_id: str):
        try:
            return ledger.status(txn_id)
        except Exception as e:
            err(e)

    @app.post("/v1/payments/{txn_id}/refunds")
    def refund(txn_id: str, b: Refund):
        try:
            return ledger.refund(txn_id, b.amount)
        except Exception as e:
            err(e)

    @app.post("/v1/collect", status_code=201)
    def collect(b: Collect):
        try:
            return ledger.request_collect(b.payee_vpa, b.payer_vpa, b.amount, b.note, b.ttl_seconds)
        except Exception as e:
            err(e)

    @app.get("/v1/collect/{cid}")
    def get_collect(cid: str):
        try:
            return ledger.get_collect(cid)
        except Exception as e:
            err(e)

    @app.post("/v1/collect/{cid}/respond")
    def respond(cid: str, b: CollectResponse):
        try:
            return ledger.respond_collect(cid, b.approve, b.pin)
        except Exception as e:
            err(e)

    @app.post("/v1/grants", status_code=201)
    def grant(b: GrantIn):
        try:
            return ledger.create_grant(b.owner_vpa, b.pin, b.agent_id, b.per_txn_limit, b.total_limit,
                                       b.allowed_payees, b.ttl_seconds)
        except Exception as e:
            err(e)

    @app.get("/v1/grants/{gid}")
    def get_grant(gid: str):
        try:
            return ledger.get_grant(gid)
        except Exception as e:
            err(e)

    @app.post("/v1/grants/{gid}/revoke")
    def revoke(gid: str):
        try:
            return ledger.revoke_grant(gid)
        except Exception as e:
            err(e)

    @app.post("/v1/agent-payments")
    def agent_pay(b: AgentPay, idempotency_key: Optional[str] = Header(None)):
        try:
            return ledger.agent_pay(b.grant_id, b.agent_id, b.payee_vpa, b.amount, b.note, idempotency_key)
        except Exception as e:
            err(e)

    @app.post("/v1/mandates", status_code=201)
    def mandate(b: MandateIn):
        try:
            return ledger.create_mandate(b.payer_vpa, b.pin, b.payee_vpa, b.max_amount, b.frequency, b.valid_days, b.purpose)
        except Exception as e:
            err(e)

    @app.get("/v1/mandates/{mid}")
    def get_mandate(mid: str):
        try:
            return ledger.get_mandate(mid)
        except Exception as e:
            err(e)

    @app.post("/v1/mandates/{mid}/status")
    def mandate_status(mid: str, b: MandateStatus):
        try:
            return ledger.set_mandate_status(mid, b.status.upper(), b.pin)
        except Exception as e:
            err(e)

    @app.post("/v1/mandates/{mid}/notices", status_code=201)
    def notice(mid: str, b: Notice):
        try:
            return ledger.notify_debit(mid, b.amount)
        except Exception as e:
            err(e)

    @app.post("/v1/mandate-notices/{nid}/execute")
    def execute(nid: str):
        try:
            return ledger.execute_debit(nid)
        except Exception as e:
            err(e)

    @app.post("/v1/clock/advance")
    def advance(seconds: float = Query(gt=0, le=10 * 365 * 86400)):
        """Move simulated time forward (for testing expiries, notices and periods)."""
        ledger.clock.offset += seconds
        return {"now": ledger.clock.now(), "offset": ledger.clock.offset}

    # ---- AP2 v0.2 Payment Mandates settled on UPI -------------------------------
    from . import ap2 as _ap2
    cp = _ap2.AP2CredentialProvider(ledger)
    app.state.ap2 = cp

    @app.get("/v1/ap2/jwks")
    def ap2_jwks():
        """Public key of UPI Lab's credential provider, for verifying Payment Receipts."""
        return {"keys": [{**cp.jwk, "alg": "ES256", "use": "sig", "kid": "upi-lab-cp"}]}

    @app.post("/v1/ap2/users", status_code=201)
    def ap2_user(b: AP2User):
        try:
            cp.register_user(b.vpa, b.jwk)
            return {"ok": True}
        except (_ap2.AP2Error, Exception) as e:
            err(e)

    @app.post("/v1/ap2/merchants", status_code=201)
    def ap2_merchant(b: AP2Merchant):
        try:
            cp.register_merchant(b.id, b.name, b.vpa, b.jwk)
            return {"ok": True}
        except Exception as e:
            err(e)

    @app.post("/v1/ap2/payment-mandates")
    def ap2_pay(b: AP2Mandate):
        """Verify a closed AP2 Payment Mandate against its open mandate and settle it on UPI.
        Always returns a signed Payment Receipt; check claims.status."""
        return cp.process(b.presentation, b.checkout_jwt)

    @app.post("/v1/ap2/checkout/verify")
    def ap2_checkout_verify(b: AP2CheckoutVerify):
        """Merchant side: verify a closed Checkout Mandate against the checkout you issued."""
        m = cp.merchants.get(b.merchant_id)
        if not m or not m.jwk:
            raise HTTPException(404, {"code": "NOT_FOUND", "message": "merchant not registered with a key"})
        if b.user_vpa not in cp.user_keys:
            raise HTTPException(404, {"code": "NOT_FOUND", "message": "user key not registered"})
        verifiers = app.state.__dict__.setdefault("ap2_merchant_verifiers", {})
        v = verifiers.setdefault(b.merchant_id, _ap2.AP2MerchantVerifier(b.merchant_id, m.jwk, clock=ledger.clock.now))
        try:
            out = v.verify(b.presentation, b.checkout_jwt, cp.user_keys[b.user_vpa])
            return {"valid": True, "transaction_id": out["transaction_id"], "checkout": out["checkout"]}
        except _ap2.AP2Error as e:
            return {"valid": False, "error": e.code, "error_description": e.description}

    @app.post("/v1/ap2/demo")
    def ap2_demo():
        """Run a complete AP2 flow server-side with fresh keys and return every artifact."""
        user, agent, merchant = _ap2.Key(), _ap2.Key(), _ap2.Key()
        cp.register_user("asha@labbank", user.jwk)
        cp.register_merchant("m-chaipoint", "Chai Point Demo", "chaipoint@labbank", merchant.jwk)
        now = ledger.clock.now()
        constraints = [{"type": "payment.allowed_payees", "allowed": [{"id": "m-chaipoint", "name": "Chai Point Demo"}]},
                       {"type": "payment.amount_range", "currency": "INR", "max": 20_000},
                       {"type": "payment.budget", "currency": "INR", "max": 30_000}]
        open_pm = _ap2.issue_open_payment_mandate(user, agent.jwk, constraints, now=now)
        steps = []
        for amount in (12_000, 25_000, 15_000, 8_000):
            checkout = _ap2.merchant_checkout_jwt(merchant, {"order_id": f"demo-{amount}", "total": amount, "currency": "INR"})
            closed = _ap2.close_payment_mandate(open_pm, agent, transaction_id=_ap2.transaction_id_for(checkout),
                                                payee={"id": "m-chaipoint", "name": "Chai Point Demo"}, amount=amount,
                                                currency="INR", payment_instrument={"type": "upi", "vpa": "asha@labbank"},
                                                now=now)
            r = cp.process(closed, checkout)
            steps.append({"amount": amount, "status": r["claims"]["status"], "error": r["claims"].get("error"),
                          "receipt": r["receipt"]})
        return {"open_mandate": open_pm, "constraints": constraints, "steps": steps}

    @app.post("/v1/faults")
    def fault(b: Fault):
        try:
            ledger.inject_fault(b.vpa, b.code, b.times)
            return {"ok": True}
        except Exception as e:
            err(e)

    @app.post("/v1/webhooks", status_code=201)
    def webhook(b: Webhook):
        hooks.append(b)
        return {"ok": True, "count": len(hooks)}

    @app.get("/v1/events")
    def events(after: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=500)):
        return ledger.events(after, limit)

    @app.get("/v1/testdata/person")
    def person(seed: Optional[int] = None):
        return IndiaFaker(seed).person()

    return app


def seed(ledger: Ledger) -> None:
    """A small demo world: two customers, two merchants."""
    ledger.open_account("Asha Iyer", "Lab Bank", 500_000, "asha@labbank")
    ledger.open_account("Ravi Menon", "Test Pay Bank", 250_000, "ravi@testpay")
    ledger.open_account("Chai Point Demo", "Lab Bank", 0, "chaipoint@labbank")
    ledger.open_account("Book Nook Demo", "Mock Fin", 0, "booknook@mockfin")


app = create_app()
