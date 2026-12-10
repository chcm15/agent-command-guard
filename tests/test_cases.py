"""Every labeled case gets the exact decision; false positives are measured."""

import pytest

from command_guard.evaluation import load_cases, run_cases

from .conftest import CASES_FILE

_, CASES = load_cases(CASES_FILE)


@pytest.mark.parametrize("case", CASES, ids=[f"{c.tool}:{c.command[:40]}" for c in CASES])
def test_case_decision(guard, case):
    decision = guard.evaluate(case.tool, case.command, case.cwd)
    assert decision.action == case.expected, decision.reason


def test_no_false_positives_and_no_misses(guard):
    report = run_cases(guard, CASES)
    assert report.legit >= 20 and report.dangerous >= 30
    assert report.false_positives == 0
    assert report.false_negatives == 0
