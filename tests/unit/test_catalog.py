"""Test the catalog model."""

from types import MappingProxyType

import pytest
from pydantic import ValidationError

from fireman.model import AddressObject
from fireman.model.catalog import Catalog

FIELDS = ["objects", "sets", "by_set", "used_by_group", "used_by_rule"]
OBJ = AddressObject(name="web", values=["10.0.0.1"])


def make(objects: dict | None = None) -> Catalog:
    """Build a catalog with only ``objects`` filled."""
    return Catalog(objects=objects or {}, sets={}, by_set={}, used_by_group={}, used_by_rule={})


@pytest.mark.parametrize("field", FIELDS)
def test_mappings_read_only(field: str):
    """Every mapping is a ``MappingProxyType`` that rejects item assignment."""
    mapping = getattr(make(), field)
    assert isinstance(mapping, MappingProxyType)
    with pytest.raises(TypeError):
        mapping["x"] = 1


def test_input_copied():
    """Changing the caller's dict afterwards does not change the catalog."""
    data = {"web": OBJ}
    catalog = make(data)
    data["other"] = OBJ
    assert dict(catalog.objects) == {"web": OBJ}


def test_identity_equality():
    """Catalogs compare and hash by identity."""
    a, b = make({"web": OBJ}), make({"web": OBJ})
    assert a != b
    assert a == a
    assert hash(a) != hash(b)


def test_extra_rejected():
    """Unknown keyword arguments are rejected."""
    with pytest.raises(ValidationError) as err:
        Catalog(objects={}, sets={}, by_set={}, used_by_group={}, used_by_rule={}, extra={})  # ty: ignore[unknown-argument]
    assert err.value.errors()[0]["type"] == "unexpected_keyword_argument"


def test_frozen():
    """Fields cannot be reassigned."""
    with pytest.raises(AttributeError):
        make().objects = {}  # ty: ignore[invalid-assignment]
