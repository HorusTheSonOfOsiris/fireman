"""Test the traffic set model."""

from ipaddress import IPv4Address, IPv4Network
from typing import Any

import pytest
from hypothesis import given, settings

from fireman.bdd import BDD
from fireman.build import tcp, traffic
from fireman.model import IcmpEntry, PortEntry, ProtocolEntry
from fireman.model.traffic_set import TrafficSet
from fireman.util.validators import ANY
from tests.strategies import traffic_blocks

SLOW = settings(max_examples=50, deadline=None)
NET = IPv4Network("10.0.0.0/24")
HOST = IPv4Address("192.168.1.1")


def build(bdd: BDD, blocks: tuple) -> TrafficSet:
    """Build a set from ``traffic_blocks`` output."""
    return TrafficSet.from_blocks(bdd, *blocks)


# from_blocks


@pytest.mark.parametrize("axis", ["sources", "destinations", "services"])
@pytest.mark.parametrize("bad", ["10.0.0.0/8", "ANY"])
def test_strings_other_than_any_raise(bdd: BDD, axis: str, bad: str):
    """A stray string is an error, not a silently empty axis."""
    args = {"sources": [NET], "destinations": [HOST], "services": [ProtocolEntry(protocol=50)]}
    args[axis] = [bad]
    with pytest.raises(ValueError, match="got string"):
        TrafficSet.from_blocks(bdd, **args)


@pytest.mark.parametrize("axis", ["sources", "destinations", "services"])
def test_string_next_to_any_raises(bdd: BDD, axis: str):
    """ANY does not hide a stray string beside it."""
    args: dict[str, Any] = {"sources": [ANY], "destinations": [ANY], "services": [ANY]}
    args[axis] = [ANY, "10.0.0.0/8"]
    with pytest.raises(ValueError, match="got string"):
        TrafficSet.from_blocks(bdd, **args)


@pytest.mark.parametrize("empty", ["sources", "destinations", "services"])
def test_empty_axis_gives_empty_set(bdd: BDD, empty: str):
    """An empty sequence on any axis gives the empty set."""
    args = {"sources": [NET], "destinations": [HOST], "services": [ProtocolEntry(protocol=50)]}
    args[empty] = []
    assert TrafficSet.from_blocks(bdd, **args).node == bdd.dd.false()


def test_port_entry(bdd: BDD):
    """A port entry sets the protocol and port range."""
    got = TrafficSet.from_blocks(bdd, [NET], [HOST], [PortEntry(protocol=6, ports=(80, 90))])
    expected = (
        bdd.addresses("src", [NET])
        & bdd.addresses("dst", [HOST])
        & bdd.range("protocol", 6, 6)
        & bdd.range("port", 80, 90)
    )
    assert got.node == expected


def test_protocol_entry_leaves_ports_free(bdd: BDD):
    """Other protocols do not constrain the port bits."""
    got = TrafficSet.from_blocks(bdd, [NET], [HOST], [ProtocolEntry(protocol=50)])
    assert got.node == bdd.addresses("src", [NET]) & bdd.addresses("dst", [HOST]) & bdd.range("protocol", 50, 50)


@pytest.mark.parametrize("icmp_type", [0, 8, 255])
def test_icmp_without_code_covers_all_codes(bdd: BDD, icmp_type: int):
    """No ICMP code means every code of the type."""
    got = TrafficSet.from_blocks(bdd, [NET], [HOST], [IcmpEntry(protocol=1, icmp_type=icmp_type)])
    ports = bdd.range("port", icmp_type << 8, icmp_type << 8 | 255)
    expected = bdd.addresses("src", [NET]) & bdd.addresses("dst", [HOST]) & bdd.range("protocol", 1, 1) & ports
    assert got.node == expected


def test_icmp_with_code(bdd: BDD):
    """An ICMP code narrows the port bits to one value."""
    got = TrafficSet.from_blocks(bdd, [NET], [HOST], [IcmpEntry(protocol=1, icmp_type=3, icmp_code=3)])
    ports = bdd.range("port", 3 << 8 | 3, 3 << 8 | 3)
    expected = bdd.addresses("src", [NET]) & bdd.addresses("dst", [HOST]) & bdd.range("protocol", 1, 1) & ports
    assert got.node == expected


def test_icmp_without_type_is_all_icmp(bdd: BDD):
    """No ICMP type matches the same traffic as listing every type."""
    got = TrafficSet.from_blocks(bdd, [NET], [HOST], [IcmpEntry(protocol=1)])
    every_type = TrafficSet.from_blocks(bdd, [NET], [HOST], [IcmpEntry(protocol=1, icmp_type=t) for t in range(256)])
    assert got == every_type
    assert got.node == bdd.addresses("src", [NET]) & bdd.addresses("dst", [HOST]) & bdd.range("protocol", 1, 1)


# ANY


def test_any_everywhere_is_everything(bdd: BDD):
    """``ANY`` on every axis matches all traffic."""
    assert TrafficSet.from_blocks(bdd, [ANY], [ANY], [ANY]) == TrafficSet.everything(bdd)


def test_any_leaves_other_axes_fixed(bdd: BDD):
    """``ANY`` frees only its own axis."""
    dst, svc = [IPv4Network("1.2.3.4/32")], [PortEntry(protocol=6, ports=(443, 443))]
    assert TrafficSet.from_blocks(bdd, [ANY], dst, svc) == TrafficSet.from_blocks(
        bdd, [IPv4Network("0.0.0.0/0")], dst, svc
    )


def test_any_service_covers_ipv6_only_protocols(bdd: BDD):
    """``ANY`` services include protocols no entry can name, such as 58."""
    got = TrafficSet.from_blocks(bdd, [NET], [HOST], [ANY])
    assert got.node & bdd.range("protocol", 58, 58) != bdd.dd.false()


def test_any_absorbs_other_values(bdd: BDD):
    """``ANY`` mixed with other values is the same as ``ANY`` alone, on every axis."""
    svc = [ProtocolEntry(protocol=50)]
    assert TrafficSet.from_blocks(bdd, [ANY, NET], [HOST], svc) == TrafficSet.from_blocks(bdd, [ANY], [HOST], svc)
    assert TrafficSet.from_blocks(bdd, [NET], [HOST, ANY], svc) == TrafficSet.from_blocks(bdd, [NET], [ANY], svc)
    assert TrafficSet.from_blocks(bdd, [NET], [HOST], [*svc, ANY]) == TrafficSet.from_blocks(bdd, [NET], [HOST], [ANY])


# Set algebra


@SLOW
@given(a=traffic_blocks(), b=traffic_blocks())
def test_operators_match_methods(bdd: BDD, a: tuple, b: tuple):
    """``|``, ``&`` and ``-`` equal union, intersection and difference."""
    x, y = build(bdd, a), build(bdd, b)
    assert x | y == x.union(y)
    assert x & y == x.intersection(y)
    assert x - y == x.difference(y)


@SLOW
@given(a=traffic_blocks(), b=traffic_blocks())
def test_algebra_laws(bdd: BDD, a: tuple, b: tuple):
    """Set laws: union and intersection commute, x - x and (x - y) & y are empty, (x | y) - x equals y - x."""
    x, y = build(bdd, a), build(bdd, b)
    empty = bdd.dd.false()
    assert x & y == y & x
    assert x | y == y | x
    assert (x - x).node == empty
    assert ((x - y) & y).node == empty
    assert (x | y) - x == y - x


@SLOW
@given(blocks=traffic_blocks())
def test_same_blocks_equal_and_hash(bdd: BDD, blocks: tuple):
    """Sets built twice from the same blocks are equal and hash alike."""
    x, y = build(bdd, blocks), build(bdd, blocks)
    assert x == y
    assert hash(x) == hash(y)


def test_frozen(bdd: BDD):
    """The node cannot be reassigned."""
    x = TrafficSet.from_blocks(bdd, [NET], [HOST], [ProtocolEntry(protocol=50)])
    with pytest.raises(AttributeError):
        x.node = bdd.dd.true()  # ty: ignore[invalid-assignment]


def test_internal_results_match_validated(bdd: BDD):
    """Sets built without validation equal and hash like validated ones, and stay frozen."""
    x = TrafficSet.from_blocks(bdd, [NET], [HOST], [ProtocolEntry(protocol=50)])
    y = TrafficSet.from_blocks(bdd, [HOST], [NET], [ProtocolEntry(protocol=50)])
    union = x | y
    checked = TrafficSet(bdd, union.node)
    assert union == checked
    assert hash(union) == hash(checked)
    assert union.rows == checked.rows
    with pytest.raises(AttributeError):
        union.bdd = bdd  # ty: ignore[invalid-assignment]


def test_is_empty(bdd: BDD):
    """Only the empty set is empty."""
    x = TrafficSet.from_blocks(bdd, [NET], [HOST], [ProtocolEntry(protocol=50)])
    assert TrafficSet.nothing(bdd).is_empty
    assert (x - x).is_empty
    assert not x.is_empty
    assert not TrafficSet.everything(bdd).is_empty


def test_source_ports(bdd: BDD):
    """Source ports constrain their own axis; leaving them out matches every source port."""
    limited = traffic(bdd, [ANY], [ANY], PortEntry(protocol=6, ports=(80, 80), source_ports=(1024, 65535)))
    assert limited.node == bdd.range("protocol", 6, 6) & bdd.range("port", 80, 80) & bdd.range("sport", 1024, 65535)
    assert (limited - traffic(bdd, [ANY], [ANY], tcp(80))).is_empty
    assert not (traffic(bdd, [ANY], [ANY], tcp(80)) - limited).is_empty
    assert limited.project("service") == limited
    assert limited.project("src") == TrafficSet.everything(bdd)


# repr and BDD checks


def test_repr_shows_formatted_rows(bdd: BDD):
    """``repr`` shows addresses and services as text."""
    s = TrafficSet.from_blocks(bdd, [NET], [HOST], [PortEntry(protocol=6, ports=(80, 80))])
    assert repr(s) == (
        "TrafficSet(rows=(FormattedTraffic(sources=('10.0.0.0/24',), "
        "destinations=('192.168.1.1/32',), services=('tcp 80',)),))"
    )
    assert s.rows is s.rows
    assert repr(TrafficSet.nothing(bdd)) == "TrafficSet(rows=())"


@pytest.mark.parametrize("op", ["__or__", "__and__", "__sub__"])
def test_mixing_bdds_raises(bdd: BDD, op: str):
    """Combining sets from different BDDs raises."""
    other = TrafficSet.everything(BDD(nodes=1 << 10, cache=1 << 8, threads=1))
    with pytest.raises(ValueError, match="different BDDs"):
        getattr(TrafficSet.everything(bdd), op)(other)


def test_project_and_widen(bdd: BDD):
    """Projection recovers one axis of a product; widening adds values per axis, not just the union."""
    a = traffic(bdd, ["10.0.0.0/8"], ["172.16.0.0/12"], tcp(80))
    b = traffic(bdd, ["192.168.0.0/16"], ["172.16.0.0/12"], tcp(443))
    assert a.project("src") == traffic(bdd, ["10.0.0.0/8"], [ANY], ANY)
    assert a.project("service") == traffic(bdd, [ANY], [ANY], tcp(80))
    widened = a.widen(b)
    assert widened == traffic(bdd, ["10.0.0.0/8", "192.168.0.0/16"], ["172.16.0.0/12"], tcp(80), tcp(443))
    assert widened != a | b
