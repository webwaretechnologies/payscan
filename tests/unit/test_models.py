import pytest

from conftest import make_finding
from payscan.core.models import Location, Severity


def test_severity_parse_and_order():
    assert Severity.parse("HIGH") is Severity.HIGH
    assert Severity.parse(" critical ") is Severity.CRITICAL
    assert Severity.parse("bogus", default=Severity.LOW) is Severity.LOW
    with pytest.raises(ValueError):
        Severity.parse("bogus")
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.INFO.rank
    assert Severity.ordered()[0] is Severity.CRITICAL


def test_fingerprint_ignores_line_moves_and_whitespace():
    a = make_finding(location=Location("app.py", 10), snippet="x  =  1")
    b = make_finding(location=Location("app.py", 99), snippet="x = 1")
    c = make_finding(location=Location("other.py", 10), snippet="x = 1")
    assert a.fingerprint == b.fingerprint
    assert a.fingerprint != c.fingerprint
    assert len(a.fingerprint) == 32


def test_to_dict_defaults_end_line():
    d = make_finding(location=Location("a.py", 4), confidence="", checklist="").to_dict()
    assert d["end_line"] == 4
    assert d["confidence"] is None and d["checklist"] is None
    assert d["severity"] == "critical"
    assert d["fingerprint"]


def test_summary_counts(sample_result):
    s = sample_result.summary()
    assert s == {"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0, "total": 2}
