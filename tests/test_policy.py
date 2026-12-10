import pytest

from command_guard.engine import Guard
from command_guard.policy import PolicyError, load_policy, parse_policy


def test_default_policy_loads():
    policy = load_policy()
    assert policy.mode == "enforce"
    assert {r.id for r in policy.sql_rules} >= {"sql-drop", "sql-truncate"}


def test_unknown_field_is_rejected():
    with pytest.raises(PolicyError):
        parse_policy({"schema_version": 1, "shell_rules": [
            {"id": "a", "action": "deny", "reason": "r", "program": "rm", "flag": "-r"}]})


def test_custom_policy_rule_and_alias():
    policy = parse_policy({
        "schema_version": 1,
        "aliases": {"limpa": "docker-like prune"},
        "shell_rules": [{"id": "prune", "action": "ask", "reason": "limpa tudo",
                         "program": "docker-like", "subcommand": "prune"}],
    })
    guard = Guard(policy, "/p", "/h")
    assert guard.evaluate("shell", "limpa -a").action == "ask"
    assert guard.evaluate("shell", "docker-like ps").action == "allow"
