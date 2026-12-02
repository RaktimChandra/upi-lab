import pytest

from upilab.ap2 import (AP2Error, AP2MerchantVerifier, Key, close_checkout_mandate, issue_open_checkout_mandate,
                        jwt_sign, line_items_satisfied, merchant_checkout_jwt, sd_jwt_present)

CHAI_SHOP = {"id": "m-chai", "name": "Chai Point"}
OTHER = {"id": "m-other", "name": "Other Store"}
MASALA = {"id": "sku-masala", "title": "Masala chai"}
GINGER = {"id": "sku-ginger", "title": "Ginger chai"}
SAMOSA = {"id": "sku-samosa", "title": "Samosa"}


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def setup():
    user, agent, merchant = Key(), Key(), Key()
    clock = Clock()
    verifier = AP2MerchantVerifier("m-chai", merchant.jwk, clock=clock)
    cons = [{"type": "checkout.allowed_merchants", "allowed": [CHAI_SHOP, OTHER]},
            {"type": "checkout.line_items", "items": [
                {"id": "r1", "acceptable_items": [MASALA, GINGER], "quantity": 2},
                {"id": "r2", "acceptable_items": [SAMOSA], "quantity": 1}]}]
    open_cm = issue_open_checkout_mandate(user, agent.jwk, cons, now=clock())
    return user, agent, merchant, clock, verifier, open_cm


def cart(merchant, *lines):
    return merchant_checkout_jwt(merchant, {"order_id": "o1", "merchant": CHAI_SHOP,
                                            "line_items": [{"id": i, "quantity": q} for i, q in lines]})


def test_matching_cart_is_accepted(setup):
    user, agent, merchant, clock, verifier, open_cm = setup
    checkout = cart(merchant, ("sku-masala", 1), ("sku-ginger", 1), ("sku-samosa", 1))
    closed = close_checkout_mandate(open_cm, agent, checkout, now=clock())
    out = verifier.verify(closed, checkout, user.jwk)
    assert out["checkout"]["order_id"] == "o1" and len(out["transaction_id"]) == 43


@pytest.mark.parametrize("lines", [
    [("sku-masala", 3), ("sku-samosa", 1)],          # one chai too many
    [("sku-masala", 2)],                             # samosa missing
    [("sku-masala", 2), ("sku-samosa", 1), ("sku-cake", 1)],  # unauthorised extra item
    [("sku-samosa", 3)],                             # samosa can't stand in for chai
])
def test_cart_that_breaks_line_items_is_rejected(setup, lines):
    user, agent, merchant, clock, verifier, open_cm = setup
    checkout = cart(merchant, *lines)
    closed = close_checkout_mandate(open_cm, agent, checkout, now=clock())
    with pytest.raises(AP2Error) as e:
        verifier.verify(closed, checkout, user.jwk)
    assert e.value.code == "line_items_mismatch"


def test_swapped_cart_is_rejected(setup):
    user, agent, merchant, clock, verifier, open_cm = setup
    agreed = cart(merchant, ("sku-masala", 2), ("sku-samosa", 1))
    other = cart(merchant, ("sku-ginger", 2), ("sku-samosa", 1))
    closed = close_checkout_mandate(open_cm, agent, other, now=clock())
    with pytest.raises(AP2Error) as e:
        verifier.verify(closed, agreed, user.jwk)
    assert e.value.code == "checkout_mismatch"


def test_merchant_not_in_allowed_list(setup):
    user, agent, merchant, clock, _, _ = setup
    verifier = AP2MerchantVerifier("m-chai", merchant.jwk, clock=clock)
    open_cm = issue_open_checkout_mandate(user, agent.jwk, [{"type": "checkout.allowed_merchants", "allowed": [OTHER]}], now=clock())
    checkout = cart(merchant, ("sku-masala", 1))
    with pytest.raises(AP2Error) as e:
        verifier.verify(close_checkout_mandate(open_cm, agent, checkout, now=clock()), checkout, user.jwk)
    assert e.value.code == "merchant_not_allowed"


def test_selective_disclosure_reveals_only_this_merchant(setup):
    user, agent, merchant, clock, verifier, open_cm = setup
    only_chai = sd_jwt_present(open_cm, keep=lambda d: d[-1] == CHAI_SHOP)
    checkout = cart(merchant, ("sku-masala", 2), ("sku-samosa", 1))
    verifier.verify(close_checkout_mandate(only_chai, agent, checkout, now=clock()), checkout, user.jwk)
    nothing = sd_jwt_present(open_cm, keep=lambda d: False)
    with pytest.raises(AP2Error) as e:
        verifier.verify(close_checkout_mandate(nothing, agent, checkout, now=clock()), checkout, user.jwk)
    assert e.value.code == "constraint_invalid"


def test_replay_wrong_audience_forged_checkout_and_expiry(setup):
    user, agent, merchant, clock, verifier, open_cm = setup
    checkout = cart(merchant, ("sku-masala", 2), ("sku-samosa", 1))
    closed = close_checkout_mandate(open_cm, agent, checkout, now=clock())
    verifier.verify(closed, checkout, user.jwk)
    with pytest.raises(AP2Error) as e:
        verifier.verify(closed, checkout, user.jwk)
    assert e.value.code == "replay"
    with pytest.raises(AP2Error) as e:
        verifier.verify(close_checkout_mandate(open_cm, agent, checkout, aud="credential-provider", now=clock()), checkout, user.jwk)
    assert e.value.code == "wrong_audience"
    forged = jwt_sign({"order_id": "x", "line_items": [{"id": "sku-masala", "quantity": 2}, {"id": "sku-samosa", "quantity": 1}]}, Key())
    with pytest.raises(AP2Error) as e:
        verifier.verify(close_checkout_mandate(open_cm, agent, forged, now=clock()), forged, user.jwk)
    assert e.value.code == "bad_signature"
    clock.t += 3601
    with pytest.raises(AP2Error) as e:
        verifier.verify(close_checkout_mandate(open_cm, agent, checkout, now=clock()), checkout, user.jwk)
    assert e.value.code == "open_mandate_expired"


def test_wrong_agent_key(setup):
    user, agent, merchant, clock, verifier, open_cm = setup
    checkout = cart(merchant, ("sku-masala", 2), ("sku-samosa", 1))
    with pytest.raises(AP2Error) as e:
        verifier.verify(close_checkout_mandate(open_cm, Key(), checkout, now=clock()), checkout, user.jwk)
    assert e.value.code == "bad_signature"


# max-flow matching edge cases: a greedy matcher gets these wrong
def test_matching_needs_reassignment_not_greedy():
    reqs = [{"acceptable_items": [MASALA, GINGER], "quantity": 1},
            {"acceptable_items": [MASALA], "quantity": 1}]
    items = [{"id": "sku-masala", "quantity": 1}, {"id": "sku-ginger", "quantity": 1}]
    # greedy would give masala to r1 and leave r2 unsatisfied; max-flow finds ginger->r1, masala->r2
    assert line_items_satisfied(reqs, items)


def test_one_unit_cannot_serve_two_requirements():
    reqs = [{"acceptable_items": [MASALA], "quantity": 1}, {"acceptable_items": [MASALA], "quantity": 1}]
    assert not line_items_satisfied(reqs, [{"id": "sku-masala", "quantity": 1}])
    assert line_items_satisfied(reqs, [{"id": "sku-masala", "quantity": 2}])


def test_empty_cases():
    assert line_items_satisfied([], [])
    assert not line_items_satisfied([], [{"id": "x", "quantity": 1}])
