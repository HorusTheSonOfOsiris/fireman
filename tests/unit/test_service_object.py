"""Test the service object and its entry types."""

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import BaseModel, ValidationError

from fireman.model import IcmpEntry, PortEntry, ProtocolEntry, ServiceObject
from fireman.util.validators import IPV6_ONLY_PROTOCOLS, PORT_PROTOCOLS
from tests.strategies import service_entries, visible_text

HTTP = PortEntry(protocol=6, ports=(80, 80))


def assert_entry_invalid(entry: object, error_type: str, loc: tuple[str | int, ...]) -> None:
    """Assert ``entry`` fails with exactly one error of ``error_type`` at ``("entries", 1, *loc)``.

    The entry is placed after a valid one, so pydantic does not add a ``too_short``
    error for the collection.
    """
    with pytest.raises(ValidationError) as err:
        ServiceObject.model_validate({"name": "x", "entries": [HTTP, entry]})
    (error,) = err.value.errors()
    assert (error["type"], error["loc"]) == (error_type, ("entries", 1, *loc))


def assert_model_invalid(model: type[BaseModel], data: dict[str, object], error_type: str, loc: tuple[str, ...]):
    """Assert building ``model`` directly from ``data`` fails with exactly one error."""
    with pytest.raises(ValidationError) as err:
        model.model_validate(data)
    (error,) = err.value.errors()
    assert (error["type"], error["loc"]) == (error_type, loc)


# ServiceObject


@given(name=visible_text.filter(lambda s: len(s) <= 1024), entries=st.lists(service_entries, min_size=1, max_size=100))
def test_valid_round_trip(name: str, entries: list[PortEntry | IcmpEntry | ProtocolEntry]):
    """Entries given as models are stored unchanged and in order."""
    obj = ServiceObject(name=name, entries=tuple(entries))
    assert obj.name == name
    assert obj.entries == tuple(entries)


@given(entries=st.lists(service_entries, min_size=1, max_size=100))
def test_dict_entries_select_matching_type(entries: list[PortEntry | IcmpEntry | ProtocolEntry]):
    """Entries given as dicts become the same entry type as the original model."""
    obj = ServiceObject.model_validate({"name": "x", "entries": [e.model_dump() for e in entries]})
    assert obj.entries == tuple(entries)
    assert [type(e) for e in obj.entries] == [type(e) for e in entries]


def test_name_uses_shared_name_rules():
    """Names follow the shared ``NameT`` rules: no surrounding whitespace."""
    with pytest.raises(ValidationError) as err:
        ServiceObject(name=" web", entries=(HTTP,))
    (error,) = err.value.errors()
    assert (error["type"], error["loc"]) == ("value_error", ("name",))
    assert error["msg"].endswith("name must not start or end with whitespace or contain a line break")


@pytest.mark.parametrize(
    "brk", ["\n", "\r", "\r\n", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"]
)
@pytest.mark.parametrize("name", ["a{}b", "a{}"])
def test_name_rejects_any_line_break(brk: str, name: str):
    """Anything ``splitlines`` splits on is a line break, inside a name or at its end."""
    with pytest.raises(ValidationError, match="contain a line break"):
        ServiceObject(name=name.format(brk), entries=(HTTP,))


def test_entries_empty():
    """At least one entry is required."""
    assert_model_invalid(ServiceObject, {"name": "x", "entries": ()}, "too_short", ("entries",))


def test_entries_limit():
    """512 entries are accepted, more are rejected."""
    assert len(ServiceObject(name="x", entries=(HTTP,) * 512).entries) == 512
    assert_model_invalid(ServiceObject, {"name": "x", "entries": (HTTP,) * 513}, "too_long", ("entries",))


def test_extra_field_forbidden():
    """Unknown fields are rejected rather than silently dropped."""
    assert_model_invalid(
        ServiceObject, {"name": "x", "entries": (HTTP,), "colour": "red"}, "extra_forbidden", ("colour",)
    )


def test_frozen():
    """Fields cannot be reassigned after creation."""
    obj = ServiceObject(name="x", entries=(HTTP,))
    with pytest.raises(ValidationError):
        obj.name = "y"  # ty: ignore[invalid-assignment]


def test_hashable():
    """Equal objects hash equally, whether entries were given as models or dicts."""
    first = ServiceObject(name="x", entries=(HTTP, IcmpEntry(protocol=1, icmp_type=8)))
    second = ServiceObject.model_validate(
        {"name": "x", "entries": [{"protocol": 6, "ports": (80, 80)}, {"protocol": 1, "icmp_type": 8}]}
    )
    assert first == second
    assert len({first, second}) == 1


# Entry type selection


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        *[({"protocol": p, "ports": (1, 2)}, PortEntry) for p in sorted(PORT_PROTOCOLS)],
        ({"protocol": 1, "icmp_type": 8}, IcmpEntry),
        ({"protocol": 47}, ProtocolEntry),
    ],
)
def test_entry_type_selected_by_protocol(entry: dict[str, object], expected: type[BaseModel]):
    """The protocol number decides which entry type is used."""
    obj = ServiceObject.model_validate({"name": "x", "entries": [entry]})
    assert type(obj.entries[0]) is expected


@pytest.mark.parametrize(
    ("protocol", "tag"),
    [(True, "icmp"), (1.0, "protocol"), ("6", "protocol"), (None, "protocol"), ([6], "protocol")],
)
def test_protocol_must_be_int(protocol: object, tag: str):
    """Bools, floats, strings and other types are not converted to protocol numbers."""
    entry = {"protocol": protocol} if tag == "protocol" else {"protocol": protocol, "icmp_type": 8}
    assert_entry_invalid(entry, "int_type", (tag, "protocol"))


def test_protocol_missing():
    """An entry without a protocol is rejected."""
    assert_entry_invalid({}, "missing", ("protocol", "protocol"))


# PortEntry


@pytest.mark.parametrize("ports", [(0, 0), (80, 80), (80, 443), (0, 65535), (65535, 65535), [80, 443]])
def test_port_range_valid(ports: tuple[int, int] | list[int]):
    """Inclusive ranges within 0-65535 are accepted; a single port is ``(p, p)``."""
    assert PortEntry(protocol=6, ports=tuple(ports)).ports == tuple(ports)


@pytest.mark.parametrize("ports", [(443, 80), (-1, 80), (80, 65536), (-5, -1), (65536, 70000)])
def test_port_range_out_of_bounds_or_reversed(ports: tuple[int, int]):
    """Ports outside 0-65535 or a range that starts after it ends are rejected."""
    assert_entry_invalid({"protocol": 6, "ports": ports}, "value_error", ("port", "ports"))


@pytest.mark.parametrize("ports", [80, "80", "80-443", None])
def test_port_range_must_be_pair(ports: object):
    """Ports are never parsed from single values or strings."""
    assert_entry_invalid({"protocol": 6, "ports": ports}, "tuple_type", ("port", "ports"))


@pytest.mark.parametrize(("ports", "index"), [(("80", 443), 0), ((True, 80), 0), ((80, 443.0), 1)])
def test_port_values_must_be_int(ports: tuple[object, object], index: int):
    """Port numbers must be real ints, not strings, bools or floats."""
    assert_entry_invalid({"protocol": 6, "ports": ports}, "int_type", ("port", "ports", index))


def test_port_range_missing():
    """Port protocols require a port range."""
    assert_entry_invalid({"protocol": 6}, "missing", ("port", "ports"))


def test_port_entry_rejects_icmp_fields():
    """ICMP fields are not allowed on port entries."""
    assert_entry_invalid({"protocol": 6, "ports": (80, 80), "icmp_type": 8}, "extra_forbidden", ("port", "icmp_type"))


@pytest.mark.parametrize("protocol", [1, 47])
def test_port_entry_direct_rejects_other_protocols(protocol: int):
    """Building a ``PortEntry`` directly with a non-port protocol fails."""
    assert_model_invalid(PortEntry, {"protocol": protocol, "ports": (80, 80)}, "value_error", ("protocol",))


# IcmpEntry


def test_icmp_type_only_matches_all_codes():
    """Without a code, an ICMP entry covers every code of its type."""
    assert IcmpEntry(protocol=1, icmp_type=8).icmp_code is None


@pytest.mark.parametrize(("icmp_type", "icmp_code"), [(0, 0), (8, 0), (3, 4), (255, 255)])
def test_icmp_type_and_code_valid(icmp_type: int, icmp_code: int):
    """Type and code are each 0-255."""
    entry = IcmpEntry(protocol=1, icmp_type=icmp_type, icmp_code=icmp_code)
    assert (entry.icmp_type, entry.icmp_code) == (icmp_type, icmp_code)


@pytest.mark.parametrize(
    ("field", "value"), [("icmp_type", -1), ("icmp_type", 256), ("icmp_code", -1), ("icmp_code", 256)]
)
def test_icmp_values_out_of_range(field: str, value: int):
    """ICMP type and code outside 0-255 are rejected."""
    entry = {"protocol": 1, "icmp_type": 8, field: value}
    assert_entry_invalid(entry, "value_error", ("icmp", field))


@pytest.mark.parametrize("field", ["icmp_type", "icmp_code"])
@pytest.mark.parametrize("value", [True, 8.0, "8"])
def test_icmp_values_must_be_int(field: str, value: object):
    """ICMP type and code must be real ints."""
    entry = {"protocol": 1, "icmp_type": 8, field: value}
    assert_entry_invalid(entry, "int_type", ("icmp", field))


def test_icmp_without_type_matches_all_icmp():
    """Without a type or code, an ICMP entry covers all of ICMP."""
    entry = IcmpEntry(protocol=1)
    assert (entry.icmp_type, entry.icmp_code) == (None, None)


def test_icmp_code_needs_type():
    """A code without a type is rejected."""
    assert_entry_invalid({"protocol": 1, "icmp_code": 0}, "value_error", ("icmp",))
    with pytest.raises(ValidationError, match="needs an icmp_type"):
        IcmpEntry(protocol=1, icmp_code=0)


def test_icmp_entry_rejects_ports():
    """Ports are not allowed on ICMP entries."""
    assert_entry_invalid({"protocol": 1, "icmp_type": 8, "ports": (1, 2)}, "extra_forbidden", ("icmp", "ports"))


@pytest.mark.parametrize("protocol", [6, 47])
def test_icmp_entry_direct_rejects_other_protocols(protocol: int):
    """Building an ``IcmpEntry`` directly with a non-ICMP protocol fails."""
    assert_model_invalid(IcmpEntry, {"protocol": protocol, "icmp_type": 8}, "value_error", ("protocol",))


# ProtocolEntry


@pytest.mark.parametrize("protocol", [0, 41, 47, 50, 51, 139, 255])
def test_other_protocol_valid(protocol: int):
    """Protocols without their own entry type are matched by number alone."""
    assert ProtocolEntry(protocol=protocol).protocol == protocol


@pytest.mark.parametrize("protocol", [-1, 256])
def test_other_protocol_out_of_range(protocol: int):
    """Protocol numbers outside 0-255 are rejected."""
    assert_entry_invalid({"protocol": protocol}, "value_error", ("protocol", "protocol"))


@pytest.mark.parametrize("protocol", sorted(IPV6_ONLY_PROTOCOLS))
def test_ipv6_only_protocols_rejected(protocol: int):
    """IPv6-only protocols such as ICMPv6 (58) are rejected."""
    assert_entry_invalid({"protocol": protocol}, "value_error", ("protocol", "protocol"))


@pytest.mark.parametrize("field", ["ports", "icmp_type"])
def test_protocol_entry_rejects_extra_fields(field: str):
    """Ports and ICMP fields are not allowed on plain protocol entries."""
    assert_entry_invalid({"protocol": 47, field: 1}, "extra_forbidden", ("protocol", field))


@pytest.mark.parametrize("protocol", [1, 6, 17, 33, 132])
def test_protocol_entry_direct_rejects_dedicated_protocols(protocol: int):
    """Building a ``ProtocolEntry`` directly for ICMP or a port protocol fails."""
    assert_model_invalid(ProtocolEntry, {"protocol": protocol}, "value_error", ("protocol",))


@pytest.mark.parametrize(
    ("entry", "error_type", "loc"),
    [
        ({"protocol": 6, "ports": (80, 80), "source_ports": (2, 1)}, "value_error", ("port", "source_ports")),
        ({"protocol": 6, "ports": (80, 80), "source_ports": (0, "1")}, "int_type", ("port", "source_ports", 1)),
        ({"protocol": 1, "source_ports": (1, 1)}, "extra_forbidden", ("icmp", "source_ports")),
        ({"protocol": 47, "source_ports": (1, 1)}, "extra_forbidden", ("protocol", "source_ports")),
    ],
)
def test_source_ports_invalid(entry: dict, error_type: str, loc: tuple) -> None:
    """Source ports are validated like ports, and only port protocols have them."""
    assert_entry_invalid(entry, error_type, loc)
