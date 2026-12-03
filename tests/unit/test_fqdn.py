"""Test FQDN validation, the FQDN object and its place in Objects."""

from datetime import UTC, datetime
from ipaddress import IPv4Address

import pytest
from pydantic import ValidationError

from fireman.model import FqdnObject, Objects
from fireman.util.validators import fqdn_validator


@pytest.mark.parametrize("value", ["example.com", "Host-1.Example.org", "a.b.c.d", "a" * 63 + ".com", "x.c0m"])
def test_fqdn_good(value: str):
    """Valid names are returned exactly as written."""
    assert fqdn_validator(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "example",
        "10.0.0.1",
        "-a.com",
        "a-.com",
        "*.a.com",
        "a..com",
        "a.com.",
        "a" * 64 + ".com",
        "ä.com",
        "a b.com",
        "example.com\n",
        "a.example.com\r",
    ]
    + [".".join(["abc"] * 64)],
)
def test_fqdn_bad(value: str):
    """Names that break any rule are rejected, not fixed."""
    with pytest.raises(ValueError, match="FQDN|label"):
        fqdn_validator(value)


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        ({}, "addresses\n  Field required"),
        ({"addresses": []}, "Tuple should have at least 1 item after validation, not 0"),
    ],
    ids=["missing", "empty"],
)
def test_addresses_required(extra: dict, message: str):
    """An FQDN without addresses can't be analysed, so it is rejected."""
    with pytest.raises(ValidationError, match=message):
        FqdnObject.model_validate({"name": "cdn", "fqdn": "cdn.example.com", **extra})


def test_addresses_and_time_are_strict():
    """Bad addresses and naive datetimes are rejected."""
    with pytest.raises(ValidationError):
        FqdnObject(name="a", fqdn="a.com", addresses=("10.0.0.1/24",))
    with pytest.raises(ValidationError):
        FqdnObject(name="a", fqdn="a.com", addresses=("10.0.0.1",), resolved_at=datetime(2026, 1, 1))  # noqa: DTZ001
    obj = FqdnObject(name="a", fqdn="a.com", addresses=("10.0.0.1",), resolved_at=datetime(2026, 1, 1, tzinfo=UTC))
    assert obj.addresses == (IPv4Address("10.0.0.1"),)


def test_objects_names_and_kinds():
    """FQDN names share the namespace and count as addresses."""
    fqdn = {"name": "x", "fqdn": "x.example.com", "addresses": ["10.0.0.1"]}
    assert Objects.model_validate({"fqdns": [fqdn]}).kinds["x"] == "address"
    with pytest.raises(ValidationError, match="duplicate name 'x'"):
        Objects.model_validate({"fqdns": [fqdn], "addresses": [{"name": "x", "values": ["10.0.0.1"]}]})


def test_fqdn_object_addresses_limit():
    """512 addresses are accepted, more are rejected."""
    data = {"name": "x", "fqdn": "example.com"}
    assert len(FqdnObject.model_validate({**data, "addresses": ("10.0.0.1",) * 512}).addresses) == 512
    with pytest.raises(ValidationError) as e:
        FqdnObject.model_validate({**data, "addresses": ("10.0.0.1",) * 513})
    assert [(x["type"], x["loc"]) for x in e.value.errors()] == [("too_long", ("addresses",))]
