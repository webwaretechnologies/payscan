from conftest import make_finding
from payscan.core.models import Location, Severity
from payscan.core.normalize import dedupe, filter_min_severity, normalize, sort_findings


def test_dedupe_same_rule_file_line():
    a = make_finding(engine_rule_id="ps-wh-001-python")
    b = make_finding(engine_rule_id="ps-wh-001-python-alt")
    c = make_finding(location=Location("app.py", 11))
    assert len(dedupe([a, b, c])) == 2


def test_filter_and_sort():
    hi = make_finding(severity=Severity.HIGH, location=Location("b.py", 1))
    crit = make_finding(severity=Severity.CRITICAL, location=Location("z.py", 5))
    low = make_finding(severity=Severity.LOW, location=Location("a.py", 1))
    assert filter_min_severity([hi, crit, low], Severity.HIGH) == [hi, crit]
    assert sort_findings([low, hi, crit]) == [crit, hi, low]
    assert normalize([low, hi, crit], Severity.MEDIUM) == [crit, hi]
