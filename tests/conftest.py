from pathlib import Path

import pytest

from command_guard.engine import Guard
from command_guard.evaluation import load_cases
from command_guard.policy import load_policy

CASES_FILE = Path(__file__).with_name("cases.toml")


@pytest.fixture(scope="session")
def case_data():
    return load_cases(CASES_FILE)


@pytest.fixture(scope="session")
def guard(case_data):
    data, _ = case_data
    return Guard(load_policy(), data["project_root"], data["home"])
