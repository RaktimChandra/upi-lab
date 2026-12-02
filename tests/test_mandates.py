import pytest

from upilab.ledger import NOTICE_SECONDS, LabError, Ledger


@pytest.fixture
def lab():
    l = Ledger()
    l.open_account("Asha", "Lab Bank", 1_000_000, "asha@labbank", "1111")
    l.open_account("OTT", "Lab Bank", 0, "ott@labbank", "2222")
    return l


def debit(lab, mid, amount, wait=NOTICE_SECONDS + 1):
    n = lab.notify_debit(mid, amount)
    lab.clock.offset += wait
    return lab.execute_debit(n["id"])


def test_monthly_mandate_lifecycle(lab):
    m = lab.create_mandate("asha@labbank", "1111", "ott@labbank", 49_900, "MONTHLY", purpose="subscription")
    assert m["status"] == "ACTIVE" and m["umn"].startswith("LAB")
    assert debit(lab, m["id"], 49_900)["status"] == "SUCCESS"
    # a second debit in the same month is refused
    assert debit(lab, m["id"], 100)["failure_code"] == "MANDATE_PERIOD_USED"
    lab.clock.offset += 30 * 86400
    assert debit(lab, m["id"], 49_900)["status"] == "SUCCESS"
    assert lab.balance("ott@labbank") == 99_800


def test_notice_must_be_24h_old(lab):
    m = lab.create_mandate("asha@labbank", "1111", "ott@labbank", 10_000)
    assert debit(lab, m["id"], 5_000, wait=3600)["failure_code"] == "MANDATE_NOTICE_TOO_RECENT"
    assert lab.balance("ott@labbank") == 0


def test_amount_cap(lab):
    m = lab.create_mandate("asha@labbank", "1111", "ott@labbank", 10_000)
    assert debit(lab, m["id"], 10_001)["failure_code"] == "MANDATE_AMOUNT_EXCEEDED"


def test_pause_resume_revoke(lab):
    m = lab.create_mandate("asha@labbank", "1111", "ott@labbank", 10_000, "AS_PRESENTED")
    lab.set_mandate_status(m["id"], "PAUSED", "1111")
    assert debit(lab, m["id"], 1_000)["failure_code"] == "MANDATE_NOT_ACTIVE"
    lab.set_mandate_status(m["id"], "ACTIVE", "1111")
    assert debit(lab, m["id"], 1_000)["status"] == "SUCCESS"
    assert debit(lab, m["id"], 1_000)["status"] == "SUCCESS"  # AS_PRESENTED has no period limit
    lab.set_mandate_status(m["id"], "REVOKED", "1111")
    with pytest.raises(ValueError):
        lab.set_mandate_status(m["id"], "ACTIVE", "1111")
    with pytest.raises(LabError):
        lab.set_mandate_status(m["id"], "PAUSED", "0000")


def test_onetime_completes_and_expiry(lab):
    m = lab.create_mandate("asha@labbank", "1111", "ott@labbank", 5_000, "ONETIME", valid_days=5)
    assert debit(lab, m["id"], 5_000)["status"] == "SUCCESS"
    assert lab.get_mandate(m["id"])["status"] == "COMPLETED"
    e = lab.create_mandate("asha@labbank", "1111", "ott@labbank", 5_000, valid_days=1)
    assert debit(lab, e["id"], 1_000, wait=2 * 86400)["failure_code"] == "MANDATE_NOT_ACTIVE"


def test_notice_cannot_be_executed_twice(lab):
    m = lab.create_mandate("asha@labbank", "1111", "ott@labbank", 5_000, "AS_PRESENTED")
    n = lab.notify_debit(m["id"], 1_000)
    lab.clock.offset += NOTICE_SECONDS + 1
    lab.execute_debit(n["id"])
    with pytest.raises(ValueError):
        lab.execute_debit(n["id"])
