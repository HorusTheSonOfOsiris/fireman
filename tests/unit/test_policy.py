import pytest
from pydantic import ValidationError

from fireman.model import Policy
from fireman.util.validators import ANY


def _rule(order_id: int, name: str | None = None) -> dict:
    return {
        "order_id": order_id,
        "name": name,
        "action": "accept",
        "sources": [ANY],
        "destinations": [ANY],
        "services": [ANY],
    }


def test_valid_policy():
    policy = Policy.model_validate({"name": "in", "rules": [_rule(0, "a"), _rule(1, "b")]})
    assert [r.name for r in policy.rules] == ["a", "b"]


def test_unnamed_rules_are_fine():
    """Names are optional, so any number of rules may lack one."""
    policy = Policy.model_validate({"name": "in", "rules": [_rule(10), _rule(20), _rule(30, "c")]})
    assert [r.name for r in policy.rules] == [None, None, "c"]


def test_empty_rules_allowed():
    assert Policy(name="in").rules == ()


@pytest.mark.parametrize(
    ("rules", "message"),
    [
        ([_rule(0, "a"), _rule(0, "b")], "duplicate rule order_id 0"),
        ([_rule(0, "a"), _rule(1, "a")], "duplicate rule name 'a'"),
    ],
)
def test_policy_problem(rules, message):
    with pytest.raises(ValidationError, match=message):
        Policy.model_validate({"name": "in", "rules": rules})


def test_default_action():
    """A policy denies unmatched traffic unless told otherwise; only the three actions are accepted."""
    assert Policy(name="in").default_action == "deny"
    for value in ("accept", "deny", "unknown"):
        assert Policy.model_validate({"name": "in", "default_action": value}).default_action == value
    for bad in ("allow", "ACCEPT", None, True):
        with pytest.raises(ValidationError, match="default_action"):
            Policy.model_validate({"name": "in", "default_action": bad})
