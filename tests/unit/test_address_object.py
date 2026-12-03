"""Test the address object."""

from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from fireman.model import AddressObject
from tests.strategies import ip_values, visible_chars, visible_text

IP = IPv4Address("192.168.10.1")


def assert_invalid(data: dict[str, object], error_type: str, loc: tuple[str | int, ...]) -> None:
    """Assert ``data`` fails validation with exactly one error of ``error_type`` at ``loc``."""
    with pytest.raises(ValidationError) as err:
        AddressObject.model_validate(data)
    (error,) = err.value.errors()
    assert (error["type"], error["loc"]) == (error_type, loc)


@given(name=visible_text.filter(lambda s: len(s) <= 1024), values=st.lists(ip_values, min_size=1, max_size=100))
def test_valid_round_trip(name: str, values: list[IPv4Address | IPv4Network]):
    """Valid input is stored unchanged."""
    obj = AddressObject(name=name, values=tuple(values))
    assert obj.name == name
    assert obj.values == tuple(values)


@given(st.text(alphabet=visible_chars, min_size=1025, max_size=2048))
def test_name_too_long(name: str):
    """Names over 1024 characters are rejected."""
    assert_invalid({"name": name, "values": (IP,)}, "string_too_long", ("name",))


def test_name_empty():
    """Empty names are rejected."""
    assert_invalid({"name": "", "values": (IP,)}, "string_too_short", ("name",))


@pytest.mark.parametrize("name", [" ", "\t\n ", " web", "web ", "\tweb\n", "we\nb"])
def test_name_whitespace_rejected(name: str):
    """Whitespace-only names, surrounding whitespace and line breaks are rejected, not stripped."""
    assert_invalid({"name": name, "values": (IP,)}, "value_error", ("name",))


def test_name_inner_spaces_allowed():
    """Spaces inside a name are kept."""
    assert AddressObject(name="web servers", values=(IP,)).name == "web servers"


def test_name_must_be_str():
    """Non-string names are not coerced."""
    assert_invalid({"name": 123, "values": (IP,)}, "string_type", ("name",))


def test_values_empty():
    """At least one value is required."""
    assert_invalid({"name": "x", "values": ()}, "too_short", ("values",))


def test_values_limit():
    """512 values are accepted, more are rejected."""
    assert len(AddressObject(name="x", values=(IP,) * 512).values) == 512
    assert_invalid({"name": "x", "values": (IP,) * 513}, "too_long", ("values",))


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("10.0.0.1", IPv4Address("10.0.0.1")),
        ("10.0.0.0/24", IPv4Network("10.0.0.0/24")),
        ("10.0.0.1/32", IPv4Network("10.0.0.1/32")),
        ("0.0.0.0/0", IPv4Network("0.0.0.0/0")),
    ],
)
def test_values_from_strings(raw: str, expected: IPv4Address | IPv4Network):
    """Address and network strings are parsed to their ``ipaddress`` type."""
    assert AddressObject(name="x", values=(raw,)).values == (expected,)


@pytest.mark.parametrize("raw", ["10.0.0.1/24", "10.0.0.1/33", "10.0.0.256/24", "not-an-ip/8"])
def test_values_invalid_network(raw: str):
    """Networks with host bits set or malformed CIDR are rejected, not normalised."""
    assert_invalid({"name": "x", "values": (IP, raw)}, "ip_v4_network", ("values", 1, "network"))


@pytest.mark.parametrize("raw", ["10.0.0.0/255.0.0.0", "10.0.0.0/0.255.255.255", "10.0.0.0/08"])
def test_values_network_not_cidr_rejected(raw: str):
    """Netmasks, hostmasks and zero-padded prefixes are rejected, not rewritten to ``10.0.0.0/8``."""
    with pytest.raises(ValidationError) as err:
        AddressObject(name="x", values=(IP, raw))
    (error,) = err.value.errors()
    assert (error["type"], error["loc"]) == ("value_error", ("values", 1, "network"))
    assert error["msg"].endswith(f"{raw!r} is not in CIDR form; write '10.0.0.0/8'")


def test_values_network_instance_accepted():
    """An ``IPv4Network`` is taken as is, whatever string built it."""
    net = IPv4Network("10.0.0.0/255.0.0.0")
    assert AddressObject(name="x", values=(net,)).values == (IPv4Network("10.0.0.0/8"),)


@pytest.mark.parametrize("raw", ["010.0.0.1", "10.0.0.01"])
def test_values_address_leading_zeros_rejected(raw: str):
    """Zero-padded octets are rejected rather than read as decimal or octal."""
    assert_invalid({"name": "x", "values": (IP, raw)}, "ip_v4_address", ("values", 1, "address"))


@pytest.mark.parametrize("raw", ["10.0.0.256", "not-an-ip", ""])
def test_values_invalid_address(raw: str):
    """Malformed address strings are rejected."""
    assert_invalid({"name": "x", "values": (IP, raw)}, "ip_v4_address", ("values", 1, "address"))


@pytest.mark.parametrize(
    ("raw", "error_type", "kind"),
    [
        ("2001:db8::1", "ip_v4_address", "address"),
        (IPv6Address("2001:db8::1"), "ip_v4_address", "address"),
        ("2001:db8::/64", "ip_v4_network", "network"),
        (IPv6Network("2001:db8::/64"), "ip_v4_network", "network"),
    ],
)
def test_values_ipv6_rejected(raw: str | IPv6Address | IPv6Network, error_type: str, kind: str):
    """IPv6 is not supported."""
    assert_invalid({"name": "x", "values": (IP, raw)}, error_type, ("values", 1, kind))


@pytest.mark.parametrize("raw", [123, True, 1.5, None])
def test_values_non_ip_types_rejected(raw: object):
    """Non-string, non-``ipaddress`` values are rejected rather than converted (e.g. ``123`` to ``0.0.0.123``)."""
    assert_invalid({"name": "x", "values": (IP, raw)}, "union_tag_not_found", ("values", 1))


def test_extra_field_forbidden():
    """Unknown fields are rejected rather than silently dropped."""
    assert_invalid({"name": "x", "values": (IP,), "colour": "red"}, "extra_forbidden", ("colour",))


def test_frozen():
    """Fields cannot be reassigned after creation."""
    obj = AddressObject(name="x", values=(IP,))
    with pytest.raises(ValidationError):
        obj.name = "y"  # ty: ignore[invalid-assignment]


def test_hashable():
    """Equal objects hash equally, so they can be used in sets and as dict keys."""
    first = AddressObject(name="x", values=(IP,))
    second = AddressObject(name="x", values=("192.168.10.1",))
    assert first == second
    assert len({first, second}) == 1
