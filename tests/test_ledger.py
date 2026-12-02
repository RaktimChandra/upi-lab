import random
import threading

import pytest

from upilab.ledger import Clock, LabError, Ledger
from upilab.testdata import IndiaFaker, gstin_valid, verhoeff_valid


@pytest.fixture
def lab():
    l = Ledger()
    l.open_account("Asha", "Lab Bank", 100_000, "asha@labbank", "1111")
    l.open_account("Ravi", "Test Pay", 50_000, "ravi@testpay", "2222")
    l.open_account("Shop", "Lab Bank", 0, "shop@labbank", "3333")
    l.open_account("Other", "Lab Bank", 0, "other@labbank", "4444")
    return l


def test_pay_moves_money(lab):
    r = lab.pay("asha@labbank", "ravi@testpay", 2_500, "1111")
    assert r["status"] == "SUCCESS" and len(r["rrn"]) == 12
    assert lab.balance("asha@labbank") == 97_500 and lab.balance("ravi@testpay") == 52_500


@pytest.mark.parametrize("payer,payee,amount,pin,code", [
    ("asha@labbank", "ravi@testpay", 10_000_000, "1111", "INSUFFICIENT_FUNDS"),
    ("asha@labbank", "ravi@testpay", 100, "9999", "WRONG_PIN"),
    ("asha@labbank", "ghost@labbank", 100, "1111", "INVALID_VPA"),
    ("asha@labbank", "asha@labbank", 100, "1111", "SELF_PAYMENT"),
])
def test_pay_failures_leave_balances_alone(lab, payer, payee, amount, pin, code):
    before = lab.total_money(), lab.balance("asha@labbank")
    r = lab.pay(payer, payee, amount, pin)
    assert (r["status"], r["failure_code"]) == ("FAILED", code)
    assert (lab.total_money(), lab.balance("asha@labbank")) == before


def test_bad_amounts_rejected(lab):
    for bad in (0, -5, 1.5):
        with pytest.raises(ValueError):
            lab.pay("asha@labbank", "ravi@testpay", bad, "1111")


def test_idempotency_key_returns_same_payment(lab):
    a = lab.pay("asha@labbank", "ravi@testpay", 1_000, "1111", idempotency_key="k1")
    b = lab.pay("asha@labbank", "ravi@testpay", 1_000, "1111", idempotency_key="k1")
    assert a["txn_id"] == b["txn_id"] and lab.balance("asha@labbank") == 99_000


def test_fault_injection_is_consumed(lab):
    lab.inject_fault("asha@labbank", "BANK_TIMEOUT", times=2)
    codes = [lab.pay("asha@labbank", "ravi@testpay", 100, "1111")["failure_code"] for _ in range(3)]
    assert codes == ["BANK_TIMEOUT", "BANK_TIMEOUT", None]


def test_refunds_partial_then_capped(lab):
    t = lab.pay("asha@labbank", "shop@labbank", 10_000, "1111")
    assert lab.refund(t["txn_id"], 4_000)["status"] == "SUCCESS"
    assert lab.refund(t["txn_id"])["amount"] == 6_000
    with pytest.raises(ValueError):
        lab.refund(t["txn_id"], 1)
    assert lab.balance("asha@labbank") == 100_000 and lab.balance("shop@labbank") == 0


def test_collect_approve_decline_expire(lab):
    c = lab.request_collect("shop@labbank", "asha@labbank", 3_000, "order 7")
    assert lab.respond_collect(c["id"], True, "1111")["status"] == "PAID"
    d = lab.request_collect("shop@labbank", "asha@labbank", 3_000)
    assert lab.respond_collect(d["id"], False)["status"] == "DECLINED"
    e = lab.request_collect("shop@labbank", "asha@labbank", 3_000, ttl_seconds=60)
    lab.clock.offset += 61
    assert lab.get_collect(e["id"])["status"] == "EXPIRED"
    with pytest.raises(ValueError):
        lab.respond_collect(e["id"], True, "1111")


def test_grant_rules(lab):
    g = lab.create_grant("asha@labbank", "1111", "bot", per_txn_limit=5_000, total_limit=8_000,
                         allowed_payees=["shop@labbank"], ttl_seconds=3600)
    pay = lambda **kw: lab.agent_pay(**{"grant_id": g["id"], "agent_id": "bot", "payee_vpa": "shop@labbank", "amount": 1_000, **kw})
    assert pay(amount=5_000)["status"] == "SUCCESS"
    assert pay(amount=5_001)["failure_code"] == "GRANT_PER_TXN_LIMIT"
    assert pay(payee_vpa="other@labbank")["failure_code"] == "GRANT_PAYEE_NOT_ALLOWED"
    assert pay(agent_id="evil")["failure_code"] == "GRANT_WRONG_AGENT"
    assert pay(amount=3_000)["status"] == "SUCCESS"
    assert pay(amount=1)["failure_code"] == "GRANT_TOTAL_LIMIT"
    assert lab.get_grant(g["id"])["remaining"] == 0
    assert lab.balance("shop@labbank") == 8_000


def test_grant_expiry_and_revocation(lab):
    g = lab.create_grant("asha@labbank", "1111", "bot", 1_000, 5_000, ttl_seconds=60)
    lab.revoke_grant(g["id"])
    assert lab.agent_pay(g["id"], "bot", "shop@labbank", 100)["failure_code"] == "GRANT_REVOKED"
    h = lab.create_grant("asha@labbank", "1111", "bot", 1_000, 5_000, ttl_seconds=60)
    lab.clock.offset += 61
    assert lab.agent_pay(h["id"], "bot", "shop@labbank", 100)["failure_code"] == "GRANT_EXPIRED"


def test_grant_needs_owner_pin(lab):
    with pytest.raises(LabError):
        lab.create_grant("asha@labbank", "0000", "bot", 100, 100)


def test_failed_agent_payment_does_not_consume_budget(lab):
    g = lab.create_grant("ravi@testpay", "2222", "bot", 60_000, 60_000)
    assert lab.agent_pay(g["id"], "bot", "shop@labbank", 60_000)["failure_code"] == "INSUFFICIENT_FUNDS"
    assert lab.get_grant(g["id"])["spent"] == 0


def test_concurrent_agent_payments_never_overspend(lab):
    g = lab.create_grant("asha@labbank", "1111", "bot", 1_000, 10_000)
    results = []
    def worker():
        for _ in range(10):
            results.append(lab.agent_pay(g["id"], "bot", "shop@labbank", 1_000)["status"])
    threads = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in threads]; [t.join() for t in threads]
    assert results.count("SUCCESS") == 10
    assert lab.balance("shop@labbank") == 10_000 and lab.get_grant(g["id"])["spent"] == 10_000


def test_money_is_conserved_under_random_operations(lab):
    rng = random.Random(7)
    start = lab.total_money()
    vpas = ["asha@labbank", "ravi@testpay", "shop@labbank", "other@labbank"]
    pins = {"asha@labbank": "1111", "ravi@testpay": "2222", "shop@labbank": "3333", "other@labbank": "4444"}
    done = []
    for _ in range(500):
        a, b = rng.sample(vpas, 2)
        r = lab.pay(a, b, rng.randint(1, 30_000), pins[a] if rng.random() > .1 else "bad")
        if r["status"] == "SUCCESS":
            done.append(r["txn_id"])
        if done and rng.random() < .1:
            try:
                lab.refund(rng.choice(done))
            except ValueError:
                pass
        assert lab.total_money() == start
        assert all(lab.balance(v) >= 0 for v in vpas)


def test_testdata_checksums():
    f = IndiaFaker(seed=1)
    for _ in range(200):
        assert verhoeff_valid(f.aadhaar())
        assert gstin_valid(f.gstin())
    assert not verhoeff_valid("234123412341")  # arbitrary digits almost always fail
    p = f.person()
    assert p["vpa"].count("@") == 1 and len(p["pan"]) == 10 and p["mobile"][0] in "6789"
    assert IndiaFaker(seed=5).person() == IndiaFaker(seed=5).person()


def test_known_gstin_check_digit():
    # Widely published sample GSTIN used in documentation
    assert gstin_valid("27AAPFU0939F1ZV")
