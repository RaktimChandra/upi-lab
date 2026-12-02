from fastapi.testclient import TestClient

from upilab.api import create_app
from upilab.ledger import Ledger


def client():
    return TestClient(create_app(Ledger(), seed_demo=True))


def test_health_and_dashboard():
    c = client()
    assert c.get("/healthz").json()["ok"] is True
    assert "UPI <span>Lab</span>" in c.get("/").text


def test_payment_flow_over_http():
    c = client()
    r = c.post("/v1/payments", json={"payer_vpa": "asha@labbank", "payee_vpa": "ravi@testpay", "amount": 5000, "pin": "1234"},
               headers={"idempotency-key": "abc"})
    assert r.status_code == 200 and r.json()["status"] == "SUCCESS"
    again = c.post("/v1/payments", json={"payer_vpa": "asha@labbank", "payee_vpa": "ravi@testpay", "amount": 5000, "pin": "1234"},
                   headers={"idempotency-key": "abc"})
    assert again.json()["txn_id"] == r.json()["txn_id"]
    assert c.get(f"/v1/payments/{r.json()['txn_id']}").json()["amount"] == 5000
    assert c.get("/v1/vpas/asha@labbank/balance").json()["balance"] == 495_000


def test_agent_grant_over_http():
    c = client()
    g = c.post("/v1/grants", json={"owner_vpa": "asha@labbank", "pin": "1234", "agent_id": "a1",
                                   "per_txn_limit": 15000, "total_limit": 30000,
                                   "allowed_payees": ["chaipoint@labbank"]}).json()
    ok = c.post("/v1/agent-payments", json={"grant_id": g["id"], "agent_id": "a1", "payee_vpa": "chaipoint@labbank", "amount": 12000}).json()
    bad = c.post("/v1/agent-payments", json={"grant_id": g["id"], "agent_id": "a1", "payee_vpa": "booknook@mockfin", "amount": 100}).json()
    assert ok["status"] == "SUCCESS" and bad["failure_code"] == "GRANT_PAYEE_NOT_ALLOWED"
    types = [e["type"] for e in c.get("/v1/events").json()]
    assert "grant.created" in types and "agent_payment.success" in types and "agent_payment.failed" in types


def test_errors_are_structured():
    c = client()
    assert c.get("/v1/vpas/nobody@labbank").status_code == 404
    assert c.get("/v1/payments/txn_missing").json()["detail"]["code"] == "NOT_FOUND"
    r = c.post("/v1/grants", json={"owner_vpa": "asha@labbank", "pin": "0000", "agent_id": "x", "per_txn_limit": 1, "total_limit": 1})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "WRONG_PIN"
    assert c.post("/v1/payments", json={"payer_vpa": "a@b", "payee_vpa": "c@d", "amount": -1, "pin": "1"}).status_code == 422


def test_testdata_endpoint():
    c = client()
    assert c.get("/v1/testdata/person?seed=3").json() == c.get("/v1/testdata/person?seed=3").json()
