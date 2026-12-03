"""Test the rule model."""

from collections.abc import Sequence

import pytest
from hypothesis import given
from pydantic import ValidationError

from fireman.model import Inventory, PortEntry, Rule
from fireman.util.validators import ANY
from tests.strategies import REF_NEGATE_FIELDS, rules

REF_FIELDS = list(REF_NEGATE_FIELDS)
BASE: dict[str, object] = {
    "order_id": 1,
    "name": "web-in",
    "action": "accept",
    "sources": (ANY,),
    "destinations": ("web",),
    "services": ("https",),
}


def rule_data(**changes: object) -> dict[str, object]:
    """Return valid rule input with ``changes`` applied."""
    return {**BASE, **changes}


def assert_invalid(data: dict[str, object], error_type: str, loc: tuple[str | int, ...]) -> str:
    """Assert ``data`` fails with exactly one error of ``error_type`` at ``loc``, and return its message."""
    with pytest.raises(ValidationError) as err:
        Rule.model_validate(data)
    (error,) = err.value.errors()
    assert (error["type"], error["loc"]) == (error_type, loc)
    return error["msg"]


# Valid rules


@given(rule=rules())
def test_valid_round_trip(rule: Rule):
    """A valid rule validates back from its dump unchanged."""
    assert Rule.model_validate(rule.model_dump()) == rule


def test_defaults():
    """Description defaults to empty and nothing is negated."""
    rule = Rule.model_validate(BASE)
    assert rule.description == ""
    assert (rule.source_negate, rule.destination_negate, rule.service_negate) == (False, False, False)


@pytest.mark.parametrize("field", REF_FIELDS)
def test_refs_list_accepted(field: str):
    """Names given as a list are stored as a tuple."""
    assert getattr(Rule.model_validate(rule_data(**{field: ["a", "b"]})), field) == ("a", "b")


# order_id


@pytest.mark.parametrize("order_id", [0, 1, 10**9])
def test_order_id_valid(order_id: int):
    """``order_id`` is 0 or more."""
    assert Rule.model_validate(rule_data(order_id=order_id)).order_id == order_id


def test_order_id_negative():
    """Negative ``order_id`` is rejected."""
    assert_invalid(rule_data(order_id=-1), "greater_than_equal", ("order_id",))


@pytest.mark.parametrize("order_id", [True, 1.0, "1", None])
def test_order_id_must_be_int(order_id: object):
    """``order_id`` is not converted from bools, floats or strings."""
    assert_invalid(rule_data(order_id=order_id), "int_type", ("order_id",))


# action


@pytest.mark.parametrize("action", ["accept", "deny"])
def test_action_valid(action: str):
    """``accept`` and ``deny`` are the only actions."""
    assert Rule.model_validate(rule_data(action=action)).action == action


@pytest.mark.parametrize("action", ["ACCEPT", "Deny", "allow", "drop", "reject", ""])
def test_action_invalid(action: str):
    """Other actions, and other casings, are rejected."""
    assert_invalid(rule_data(action=action), "literal_error", ("action",))


# name and description


def test_name_follows_name_rules():
    """Rule names follow the shared ``NameT`` rules."""
    assert_invalid(rule_data(name=" web-in"), "value_error", ("name",))


@pytest.mark.parametrize("description", ["", "  padded  ", "multi\nline", "x" * 1024])
def test_description_stored_unchanged(description: str):
    """Descriptions are free text up to 1024 characters and are not stripped."""
    assert Rule.model_validate(rule_data(description=description)).description == description


def test_description_too_long():
    """Descriptions over 1024 characters are rejected."""
    assert_invalid(rule_data(description="x" * 1025), "string_too_long", ("description",))


def test_description_must_be_str():
    """Non-string descriptions are not converted."""
    assert_invalid(rule_data(description=1), "string_type", ("description",))


# sources, destinations, services


@pytest.mark.parametrize("field", REF_FIELDS)
def test_refs_empty(field: str):
    """Each reference list needs at least one name."""
    assert_invalid(rule_data(**{field: ()}), "too_short", (field,))


@pytest.mark.parametrize("field", REF_FIELDS)
def test_refs_limit(field: str):
    """512 names are accepted, more are rejected."""
    names = tuple(f"m{i}" for i in range(513))
    assert len(getattr(Rule.model_validate(rule_data(**{field: names[:512]})), field)) == 512
    assert_invalid(rule_data(**{field: names}), "too_long", (field,))


@pytest.mark.parametrize("field", REF_FIELDS)
def test_refs_duplicates_rejected(field: str):
    """Duplicate names are rejected, not removed."""
    assert_invalid(rule_data(**{field: ("a", "b", "a")}), "value_error", (field,))


@pytest.mark.parametrize("field", REF_FIELDS)
def test_any_alone_accepted(field: str):
    """``ANY`` on its own is valid in every reference list."""
    assert getattr(Rule.model_validate(rule_data(**{field: (ANY,)})), field) == (ANY,)


@pytest.mark.parametrize("field", REF_FIELDS)
@pytest.mark.parametrize("names", [(ANY, "web-server"), ("web-server", ANY), ("a", ANY, "b")])
def test_any_with_other_names_stored_as_written(field: str, names: Sequence[str]):
    """``ANY`` mixed with other names is accepted and stored unchanged; the redundancy is for analysis to report."""
    assert getattr(Rule.model_validate(rule_data(**{field: names})), field) == tuple(names)


def test_any_is_case_sensitive():
    """Only the exact ``ANY`` value is reserved; other casings are ordinary names."""
    assert Rule.model_validate(rule_data(sources=(ANY.upper(), "web"))).sources == (ANY.upper(), "web")


@pytest.mark.parametrize("field", REF_FIELDS)
@pytest.mark.parametrize(
    ("member", "error_type"),
    [(" a", "value_error"), ("", "string_too_short"), (1, "string_type")],
)
def test_ref_names_follow_name_rules(field: str, member: object, error_type: str):
    """Referenced names follow the shared ``NameT`` rules."""
    if field == "services":
        # Services are names or entries: strings are checked as names, anything else as an entry.
        if not isinstance(member, str):
            assert_invalid(rule_data(services=("ok", member)), "model_type", ("services", 1, "entry", "protocol"))
            return
        assert_invalid(rule_data(services=("ok", member)), error_type, ("services", 1, "name"))
        return
    assert_invalid(rule_data(**{field: ("ok", member)}), error_type, (field, 1))


def test_service_entries_accepted():
    """A service list can mix names and entry mappings."""
    entry = {"protocol": 6, "ports": (443, 443)}
    rule = Rule.model_validate(rule_data(services=("https", entry)))
    assert rule.services[0] == "https"
    assert rule.services[1] == PortEntry(protocol=6, ports=(443, 443))
    assert Rule.model_validate(rule.model_dump()) == rule


def test_duplicate_service_entries_rejected():
    """The same entry twice is a duplicate, like a repeated name."""
    entry = {"protocol": 6, "ports": (443, 443)}
    with pytest.raises(ValidationError, match="duplicate"):
        Rule.model_validate(rule_data(services=(entry, entry)))


# Negation


@pytest.mark.parametrize(("field", "negate"), REF_NEGATE_FIELDS.items())
def test_negate_names_accepted(field: str, negate: str):
    """Named references can be negated."""
    rule = Rule.model_validate(rule_data(**{field: ("web",), negate: True}))
    assert getattr(rule, negate) is True


@pytest.mark.parametrize(("field", "negate"), REF_NEGATE_FIELDS.items())
@pytest.mark.parametrize("names", [(ANY,), (ANY, "web-server"), ("web-server", ANY)])
def test_negate_any_rejected(field: str, negate: str, names: Sequence[str]):
    """Negating a list containing ``ANY`` would match nothing, so it is rejected, mixed or not."""
    msg = assert_invalid(rule_data(**{field: names, negate: True}), "value_error", ())
    assert msg.endswith(f"{field} cannot negate {ANY!r}, it would match nothing")


@pytest.mark.parametrize("negate", REF_NEGATE_FIELDS.values())
@pytest.mark.parametrize("value", ["yes", "true", "on", 1, 0, None])
def test_negate_must_be_bool(negate: str, value: object):
    """Negate flags accept only real bools, never strings or ints."""
    assert_invalid(rule_data(**{negate: value}), "bool_type", (negate,))


# Model config


def test_extra_field_forbidden():
    """Unknown fields are rejected rather than silently dropped."""
    assert_invalid(rule_data(colour="red"), "extra_forbidden", ("colour",))


def test_frozen():
    """Fields cannot be reassigned after creation."""
    rule = Rule.model_validate(BASE)
    with pytest.raises(ValidationError):
        rule.action = "deny"  # ty: ignore[invalid-assignment]


def test_hashable():
    """Equal rules hash equally."""
    first = Rule.model_validate(BASE)
    second = Rule.model_validate(rule_data(destinations=["web"]))
    assert first == second
    assert len({first, second}) == 1


@pytest.mark.parametrize("literal", ["10.0.0.0/255.0.0.0", "10.0.0.0/0.255.255.255", "10.0.0.0/08"])
def test_literal_network_not_cidr_rejected(literal: str):
    """A rule literal must be in CIDR form too, so one network can't pass ``unique`` under several spellings."""
    rule = rule_data(sources=(literal,), destinations=("10.0.0.0/8",), services=(ANY,))
    firewall = {"name": "edge", "policies": [{"name": "inbound", "rules": [rule]}]}
    with pytest.raises(ValidationError, match="unknown address name or invalid address"):
        Inventory.model_validate({"firewalls": [firewall]})
