"""Test address and service groups."""

from collections.abc import Sequence

import pytest
from hypothesis import given
from pydantic import TypeAdapter, ValidationError

from fireman.model import AddressGroup, GroupT, ServiceGroup
from tests.strategies import group_fields, groups

GROUP = TypeAdapter(GroupT)
GROUP_TYPES = [AddressGroup, ServiceGroup]
FIELDS = ["include", "exclude"]


def assert_invalid(
    model: type[AddressGroup | ServiceGroup], data: dict[str, object], error_type: str, loc: tuple[str | int, ...]
) -> None:
    """Assert building ``model`` from ``data`` fails with exactly one error of ``error_type`` at ``loc``."""
    with pytest.raises(ValidationError) as err:
        model.model_validate(data)
    (error,) = err.value.errors()
    assert (error["type"], error["loc"]) == (error_type, loc)


def group_data(field: str, names: Sequence[object]) -> dict[str, object]:
    """Build group input with ``names`` in ``field``; ``include`` gets a valid name when testing ``exclude``."""
    data: dict[str, object] = {"name": "g", "include": ("x",)}
    data[field] = names
    return data


# Valid groups


@pytest.mark.parametrize("model", GROUP_TYPES)
@given(fields=group_fields())
def test_valid_round_trip(
    model: type[AddressGroup | ServiceGroup], fields: tuple[str, tuple[str, ...], tuple[str, ...]]
):
    """Valid name, include and exclude are stored unchanged and in order."""
    name, include, exclude = fields
    group = model(name=name, include=include, exclude=exclude)
    assert (group.name, group.include, group.exclude) == (name, include, exclude)


@given(group=groups)
def test_dict_selects_matching_type(group: AddressGroup | ServiceGroup):
    """A dumped group validates back through ``GroupT`` to the same type and value."""
    restored = GROUP.validate_python(group.model_dump())
    assert type(restored) is type(group)
    assert restored == group


@pytest.mark.parametrize(("model", "kind"), [(AddressGroup, "address"), (ServiceGroup, "service")])
def test_kind_defaults(model: type[AddressGroup | ServiceGroup], kind: str):
    """Each group type sets its own ``kind`` when built directly."""
    assert model(name="g", include=("a",)).kind == kind


def test_exclude_defaults_to_empty():
    """Without ``exclude``, nothing is excluded."""
    assert AddressGroup(name="g", include=("a",)).exclude == ()


@pytest.mark.parametrize("field", FIELDS)
def test_list_accepted(field: str):
    """Names given as a list are stored as a tuple."""
    group = AddressGroup.model_validate(group_data(field, ["a", "b"]))
    assert getattr(group, field) == ("a", "b")


# Group union


@pytest.mark.parametrize(
    ("data", "error_type"),
    [
        ({"name": "g", "include": ["a"]}, "union_tag_not_found"),
        ({"kind": "zone", "name": "g", "include": ["a"]}, "union_tag_invalid"),
        ({"kind": "Address", "name": "g", "include": ["a"]}, "union_tag_invalid"),
    ],
)
def test_group_kind_required_and_exact(data: dict[str, object], error_type: str):
    """Dicts must name a known ``kind`` exactly; there is no default or case folding."""
    with pytest.raises(ValidationError) as err:
        GROUP.validate_python(data)
    (error,) = err.value.errors()
    assert error["type"] == error_type


@pytest.mark.parametrize(("model", "other"), [(AddressGroup, "service"), (ServiceGroup, "address")])
def test_kind_cannot_be_changed(model: type[AddressGroup | ServiceGroup], other: str):
    """A group type rejects the other type's ``kind``."""
    assert_invalid(model, {"name": "g", "include": ["a"], "kind": other}, "literal_error", ("kind",))


def test_same_fields_different_kind_not_equal():
    """Address and service groups with the same fields are different groups."""
    assert AddressGroup(name="g", include=("a",)) != ServiceGroup(name="g", include=("a",))


# Include and exclude


@pytest.mark.parametrize("model", GROUP_TYPES)
def test_include_required(model: type[AddressGroup | ServiceGroup]):
    """``include`` is required; a group of only exclusions is rejected."""
    assert_invalid(model, {"name": "g", "exclude": ("a",)}, "missing", ("include",))


@pytest.mark.parametrize("model", GROUP_TYPES)
def test_include_empty(model: type[AddressGroup | ServiceGroup]):
    """``include`` needs at least one name."""
    assert_invalid(model, {"name": "g", "include": ()}, "too_short", ("include",))


@pytest.mark.parametrize("model", GROUP_TYPES)
@pytest.mark.parametrize("field", FIELDS)
def test_names_limit(model: type[AddressGroup | ServiceGroup], field: str):
    """512 names are accepted in either list, more are rejected."""
    names = tuple(f"m{i}" for i in range(513))
    assert len(getattr(model.model_validate(group_data(field, names[:512])), field)) == 512
    assert_invalid(model, group_data(field, names), "too_long", (field,))


@pytest.mark.parametrize("model", GROUP_TYPES)
@pytest.mark.parametrize("field", FIELDS)
def test_duplicates_rejected(model: type[AddressGroup | ServiceGroup], field: str):
    """Duplicate names are rejected, not removed, and the error names each duplicate once."""
    with pytest.raises(ValidationError) as err:
        model.model_validate(group_data(field, ("a", "b", "a", "c", "b", "a")))
    (error,) = err.value.errors()
    assert (error["type"], error["loc"]) == ("value_error", (field,))
    assert error["msg"].endswith("duplicate values: 'a', 'b'")


@pytest.mark.parametrize("model", GROUP_TYPES)
@pytest.mark.parametrize("field", FIELDS)
def test_self_reference_rejected(model: type[AddressGroup | ServiceGroup], field: str):
    """A group cannot include or exclude itself, and the error says which."""
    with pytest.raises(ValidationError) as err:
        model.model_validate(group_data(field, ("a", "g")))
    (error,) = err.value.errors()
    assert (error["type"], error["loc"]) == ("value_error", ())
    assert error["msg"].endswith(f"group 'g' cannot {field} itself")


@pytest.mark.parametrize("model", GROUP_TYPES)
def test_include_exclude_overlap_rejected(model: type[AddressGroup | ServiceGroup]):
    """A name cannot be both included and excluded, and the error names each overlap."""
    with pytest.raises(ValidationError) as err:
        model(name="g", include=("a", "b", "c"), exclude=("c", "d", "a"))
    (error,) = err.value.errors()
    assert (error["type"], error["loc"]) == ("value_error", ())
    assert error["msg"].endswith("names both included and excluded: 'a', 'c'")


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize(
    ("member", "error_type"),
    [
        (" a", "value_error"),
        ("a\n", "value_error"),
        ("", "string_too_short"),
        (1, "string_type"),
    ],
)
def test_names_follow_name_rules(field: str, member: object, error_type: str):
    """Included and excluded names follow the shared ``NameT`` rules and are not stripped or converted."""
    assert_invalid(AddressGroup, group_data(field, ("ok", member)), error_type, (field, 1))


# Name and model config


def test_name_follows_name_rules():
    """Group names follow the shared ``NameT`` rules."""
    assert_invalid(AddressGroup, {"name": " g", "include": ("a",)}, "value_error", ("name",))


def test_extra_field_forbidden():
    """Unknown fields, including the old ``members``, are rejected rather than silently dropped."""
    assert_invalid(AddressGroup, {"name": "g", "include": ("a",), "members": ("b",)}, "extra_forbidden", ("members",))


def test_frozen():
    """Fields cannot be reassigned after creation."""
    group = AddressGroup(name="g", include=("a",))
    with pytest.raises(ValidationError):
        group.name = "h"  # ty: ignore[invalid-assignment]


def test_hashable():
    """Equal groups hash equally, whether built directly or from a dict."""
    first = AddressGroup(name="g", include=("a", "b"), exclude=("c",))
    second = GROUP.validate_python({"kind": "address", "name": "g", "include": ["a", "b"], "exclude": ["c"]})
    assert first == second
    assert len({first, second}) == 1
