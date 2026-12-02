import json

import pytest

from upilab import ap2
from upilab.ap2 import (AP2CredentialProvider, Key, b64u, b64u_dec, close_payment_mandate, issue_open_payment_mandate,
                        jwt_sign, merchant_checkout_jwt, sd_jwt_issue, sd_jwt_present, sd_jwt_verify,
                        transaction_id_for)
from upilab.ledger import Ledger

CHAI = {"id": "m-chai", "name": "Chai Point"}
BOOKS = {"id": "m-books", "name": "Book Nook"}
UPI = {"type": "upi", "vpa": "asha@labbank"}


@pytest.fixture
def world():
    lab = Ledger()
    lab.open_account("Asha", "Lab Bank", 1_000_000, "asha@labbank", "1111")
    lab.open_account("Chai Point", "Lab Bank", 0, "chai@labbank", "0")
    lab.open_account("Book Nook", "Lab Bank", 0, "books@labbank", "0")
    user, agent, merchant = Key(), Key(), Key()
    cp = AP2CredentialProvider(lab)
    cp.register_user("asha@labbank", user.jwk)
    cp.register_merchant("m-chai", "Chai Point", "chai@labbank", merchant.jwk)
    cp.register_merchant("m-books", "Book Nook", "books@labbank")
    return lab, cp, user, agent, merchant


def standard_constraints():
    return [
        {"type": "payment.allowed_payees", "allowed": [CHAI]},
        {"type": "payment.amount_range", "currency": "INR", "max": 20_000, "min": 100},
        {"type": "payment.budget", "currency": "INR", "max": 30_000},
    ]


def pay(world, open_pm, amount=12_000, payee=CHAI, checkout=None, **kw):
    lab, cp, user, agent, merchant = world
    checkout_jwt = checkout or merchant_checkout_jwt(merchant, {"order_id": b64u(b"o" + str(amount).encode()), "total": amount})
    closed = close_payment_mandate(open_pm, kw.pop("agent_key", agent), transaction_id=kw.pop("tid", transaction_id_for(checkout_jwt)),
                                   payee=payee, amount=amount, currency=kw.pop("currency", "INR"),
                                   payment_instrument=kw.pop("instrument", UPI), now=lab.clock.now(), **kw)
    return cp.process(closed, checkout_jwt)


def test_happy_path_settles_on_upi_and_returns_signed_receipt(world):
    lab, cp, user, agent, merchant = world
    open_pm = issue_open_payment_mandate(user, agent.jwk, standard_constraints(), now=lab.clock.now())
    r = pay(world, open_pm)
    assert r["claims"]["status"] == "Success", r["claims"]
    assert lab.balance("chai@labbank") == 12_000
    # receipt is a valid ES256 JWT from the credential provider
    assert ap2.jwt_verify(r["receipt"], cp.jwk)["payment_id"] == r["claims"]["payment_id"]
    assert len(r["claims"]["psp_confirmation_id"]) == 12


def test_budget_tracks_across_payments(world):
    lab, cp, user, agent, merchant = world
    open_pm = issue_open_payment_mandate(user, agent.jwk, standard_constraints(), now=lab.clock.now())
    assert pay(world, open_pm, 15_000)["claims"]["status"] == "Success"
    assert pay(world, open_pm, 15_000)["claims"]["status"] == "Success"
    r = pay(world, open_pm, 100)
    assert r["claims"]["error"] == "budget_exceeded"
    assert lab.balance("chai@labbank") == 30_000


@pytest.mark.parametrize("kwargs,code", [
    ({"payee": BOOKS}, "payee_not_allowed"),
    ({"amount": 25_000}, "amount_out_of_range"),
    ({"amount": 50}, "amount_out_of_range"),
    ({"currency": "USD"}, "invalid_amount"),
    ({"tid": "not-the-checkout-hash"}, "transaction_mismatch"),
    ({"instrument": {"type": "card", "vpa": "asha@labbank"}}, "unknown_instrument"),
])
def test_constraint_and_binding_violations(world, kwargs, code):
    lab, cp, user, agent, merchant = world
    open_pm = issue_open_payment_mandate(user, agent.jwk, standard_constraints(), now=lab.clock.now())
    r = pay(world, open_pm, **kwargs)
    assert (r["claims"]["status"], r["claims"]["error"]) == ("Error", code)
    assert lab.balance("chai@labbank") == 0 and lab.balance("books@labbank") == 0


def test_wrong_agent_key_is_rejected(world):
    lab, cp, user, agent, merchant = world
    open_pm = issue_open_payment_mandate(user, agent.jwk, standard_constraints(), now=lab.clock.now())
    assert pay(world, open_pm, agent_key=Key())["claims"]["error"] == "bad_signature"


def test_open_mandate_signed_by_someone_else_is_rejected(world):
    lab, cp, user, agent, merchant = world
    forged = issue_open_payment_mandate(Key(), agent.jwk, standard_constraints(), now=lab.clock.now())
    assert pay(world, forged)["claims"]["error"] == "bad_signature"


def test_tampering_with_the_open_mandate_breaks_the_signature(world):
    lab, cp, user, agent, merchant = world
    open_pm = issue_open_payment_mandate(user, agent.jwk, standard_constraints(), now=lab.clock.now())
    jwt, rest = open_pm.split("~", 1)
    h, p, s = jwt.split(".")
    payload = json.loads(b64u_dec(p))
    payload["constraints"][2]["max"] = 10_000_000  # raise the budget
    tampered = ".".join([h, b64u(json.dumps(payload).encode()), s]) + "~" + rest
    assert pay(world, tampered)["claims"]["error"] == "bad_signature"


def test_closed_mandate_cannot_be_moved_to_another_open_mandate(world):
    lab, cp, user, agent, merchant = world
    a = issue_open_payment_mandate(user, agent.jwk, standard_constraints(), now=lab.clock.now())
    b = issue_open_payment_mandate(user, agent.jwk, standard_constraints(), now=lab.clock.now())
    checkout = merchant_checkout_jwt(merchant, {"order_id": "x"})
    closed_for_a = close_payment_mandate(a, agent, transaction_id=transaction_id_for(checkout), payee=CHAI,
                                         amount=1_000, currency="INR", payment_instrument=UPI, now=lab.clock.now())
    kb = closed_for_a.rpartition("~")[2]
    spliced = b + kb
    assert cp.process(spliced, checkout)["claims"]["error"] == "binding_mismatch"


def test_replay_is_rejected(world):
    lab, cp, user, agent, merchant = world
    open_pm = issue_open_payment_mandate(user, agent.jwk, standard_constraints(), now=lab.clock.now())
    checkout = merchant_checkout_jwt(merchant, {"order_id": "once"})
    closed = close_payment_mandate(open_pm, agent, transaction_id=transaction_id_for(checkout), payee=CHAI,
                                   amount=1_000, currency="INR", payment_instrument=UPI, now=lab.clock.now())
    assert cp.process(closed, checkout)["claims"]["status"] == "Success"
    assert cp.process(closed, checkout)["claims"]["error"] == "replay"
    assert lab.balance("chai@labbank") == 1_000


def test_expiry_and_stale_closed_mandates(world):
    lab, cp, user, agent, merchant = world
    open_pm = issue_open_payment_mandate(user, agent.jwk, standard_constraints(), ttl_seconds=60, now=lab.clock.now())
    lab.clock.offset += 61
    assert pay(world, open_pm)["claims"]["error"] == "open_mandate_expired"
    fresh = issue_open_payment_mandate(user, agent.jwk, standard_constraints(), now=lab.clock.now())
    checkout = merchant_checkout_jwt(merchant, {"order_id": "stale"})
    old = close_payment_mandate(fresh, agent, transaction_id=transaction_id_for(checkout), payee=CHAI, amount=1_000,
                                currency="INR", payment_instrument=UPI, now=lab.clock.now() - 3600)
    assert cp.process(old, checkout)["claims"]["error"] == "stale_closed_mandate"


def test_recurrence_and_execution_window(world):
    lab, cp, user, agent, merchant = world
    cons = [{"type": "payment.agent_recurrence", "frequency": "MONTHLY", "max_occurrences": 2},
            {"type": "payment.execution_date", "not_before": "2026-12-01", "not_after": "2027-03-31"}]
    open_pm = issue_open_payment_mandate(user, agent.jwk, cons, ttl_seconds=400 * 86400, now=lab.clock.now())
    assert pay(world, open_pm, 1_000, execution_date="2026-12-05")["claims"]["status"] == "Success"
    assert pay(world, open_pm, 1_000, execution_date="2026-12-06")["claims"]["error"] == "recurrence_too_soon"
    lab.clock.offset += 31 * 86400
    assert pay(world, open_pm, 1_000, execution_date="2027-04-02")["claims"]["error"] == "execution_date_out_of_window"
    assert pay(world, open_pm, 1_000, execution_date="2027-01-06")["claims"]["status"] == "Success"
    lab.clock.offset += 31 * 86400
    assert pay(world, open_pm, 1_000, execution_date="2027-02-06")["claims"]["error"] == "recurrence_exhausted"


def test_selective_disclosure_hides_other_payees_but_still_verifies(world):
    lab, cp, user, agent, merchant = world
    cons = [{"type": "payment.allowed_payees", "allowed": [CHAI, BOOKS]}]
    full = issue_open_payment_mandate(user, agent.jwk, cons, now=lab.clock.now())
    # the agent reveals only the payee it is paying
    only_chai = sd_jwt_present(full, keep=lambda d: d[-1] == CHAI)
    assert full.count("~") == 3 and only_chai.count("~") == 2
    assert pay(world, only_chai)["claims"]["status"] == "Success"
    # revealing nothing makes the constraint invalid rather than permissive
    none = sd_jwt_present(full, keep=lambda d: False)
    assert pay(world, none)["claims"]["error"] == "constraint_invalid"


def test_forged_disclosure_is_rejected(world):
    lab, cp, user, agent, merchant = world
    cons = [{"type": "payment.allowed_payees", "allowed": [CHAI]}]
    full = issue_open_payment_mandate(user, agent.jwk, cons, now=lab.clock.now())
    fake = b64u(json.dumps(["salt", BOOKS]).encode())
    with_fake = full + fake + "~"
    assert pay(world, with_fake, payee=BOOKS)["claims"]["error"] == "unreferenced_disclosure"


def test_merchant_checkout_signature_is_checked(world):
    lab, cp, user, agent, merchant = world
    open_pm = issue_open_payment_mandate(user, agent.jwk, standard_constraints(), now=lab.clock.now())
    forged_checkout = jwt_sign({"order_id": "forged"}, Key())
    assert pay(world, open_pm, checkout=forged_checkout)["claims"]["error"] == "bad_signature"


def test_sd_jwt_roundtrip_object_claims():
    k = Key()
    token = sd_jwt_issue({"a": 1, "secret": "x", "keep": [1, 2]}, k, ["secret"])
    claims, _ = sd_jwt_verify(token, k.jwk)
    assert claims == {"a": 1, "secret": "x", "keep": [1, 2]}
    hidden, _ = sd_jwt_verify(sd_jwt_present(token, keep=lambda d: False), k.jwk)
    assert hidden == {"a": 1, "keep": [1, 2]}
