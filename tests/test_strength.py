from wifiscope.strength import Verdict, rate


def test_not_cracked_is_strong():
    r = rate(cracked=False, elapsed_seconds=3600.0, password=None)
    assert r.verdict is Verdict.STRONG


def test_instant_crack_is_critical():
    r = rate(cracked=True, elapsed_seconds=0.5, password="123456")
    assert r.verdict is Verdict.CRITICAL


def test_minutes_crack_is_weak():
    r = rate(cracked=True, elapsed_seconds=120.0, password="welcome1")
    assert r.verdict is Verdict.WEAK


def test_hours_crack_is_moderate():
    r = rate(cracked=True, elapsed_seconds=4 * 3600, password="cleverpass1")
    assert r.verdict is Verdict.MODERATE


def test_days_crack_is_moderate_with_advice():
    r = rate(cracked=True, elapsed_seconds=2 * 86_400, password="longerpass!")
    assert r.verdict is Verdict.MODERATE
    assert "WPA3" in r.recommendation or "enterprise" in r.recommendation
