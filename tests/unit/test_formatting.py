"""Test formatting of BDD traffic sets as text."""

from ipaddress import IPv4Address, IPv4Network
from operator import and_, or_, sub

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from fireman.bdd import BDD, FormattedTraffic, TrafficFormatter
from fireman.model import IcmpEntry, PortEntry, ProtocolEntry
from fireman.model.traffic_set import TrafficSet
from tests.parsing import parse_row
from tests.strategies import traffic_blocks

SLOW = settings(max_examples=50, deadline=None)
A, B = IPv4Network("10.0.0.0/24"), IPv4Network("10.0.1.0/24")
X, Y = IPv4Address("192.168.1.1"), IPv4Address("192.168.1.2")
TCP80 = PortEntry(protocol=6, ports=(80, 80))


def fmt(bdd: BDD, src: list, dst: list, services: list) -> list[FormattedTraffic]:
    """Format the set built from the given blocks."""
    return TrafficFormatter(bdd).set(TrafficSet.from_blocks(bdd, src, dst, services).node)


def row(src: tuple, dst: tuple, services: tuple) -> FormattedTraffic:
    """Shorthand for an expected row."""
    return FormattedTraffic(src, dst, services)


# Concrete cases


def test_empty_set(bdd: BDD):
    """The empty set has no rows."""
    assert TrafficFormatter(bdd).set(bdd.dd.false()) == []


def test_everything(bdd: BDD):
    """The full set is one row with ``any`` services and unshortened addresses."""
    assert TrafficFormatter(bdd).set(bdd.dd.true()) == [row(("0.0.0.0/0",), ("0.0.0.0/0",), ("any",))]


@pytest.mark.parametrize(
    ("services", "expected"),
    [
        ([TCP80], ("tcp 80",)),
        ([PortEntry(protocol=6, ports=(80, 90))], ("tcp 80-90",)),
        ([IcmpEntry(protocol=1, icmp_type=8)], ("icmp type 8",)),
        ([IcmpEntry(protocol=1, icmp_type=3, icmp_code=3)], ("icmp type 3 code 3",)),
        ([IcmpEntry(protocol=1)], ("icmp",)),
        ([ProtocolEntry(protocol=50), ProtocolEntry(protocol=51)], ("50-51",)),
        ([ProtocolEntry(protocol=50), ProtocolEntry(protocol=52)], ("esp", "52")),
        ([ProtocolEntry(protocol=47)], ("gre",)),
        ([PortEntry(protocol=6, ports=(0, 65535)), ProtocolEntry(protocol=7)], ("tcp", "7")),
        ([PortEntry(protocol=6, ports=(0, 65535)), PortEntry(protocol=17, ports=(0, 65535))], ("tcp", "udp")),
    ],
)
def test_services(bdd: BDD, services: list, expected: tuple):
    """Services read as protocol, port or ICMP text; port protocols never join into ranges."""
    assert fmt(bdd, [A], [X], services) == [row(("10.0.0.0/24",), ("192.168.1.1/32",), expected)]


def test_rows_merge_sources_with_same_destination_and_service(bdd: BDD):
    """A->X and B->X with one service become one row with both sources."""
    node = TrafficSet.from_blocks(bdd, [A], [X], [TCP80]) | TrafficSet.from_blocks(bdd, [B], [X], [TCP80])
    assert TrafficFormatter(bdd).set(node.node) == [row(("10.0.0.0/23",), ("192.168.1.1/32",), ("tcp 80",))]


def test_rows_stay_apart_for_different_destinations(bdd: BDD):
    """A->X and B->Y stay two rows."""
    node = TrafficSet.from_blocks(bdd, [A], [X], [TCP80]) | TrafficSet.from_blocks(bdd, [B], [Y], [TCP80])
    assert TrafficFormatter(bdd).set(node.node) == [
        row(("10.0.0.0/24",), ("192.168.1.1/32",), ("tcp 80",)),
        row(("10.0.1.0/24",), ("192.168.1.2/32",), ("tcp 80",)),
    ]


# Round trip


@SLOW
@given(
    blocks=st.lists(traffic_blocks(), min_size=1, max_size=3),
    ops=st.lists(st.sampled_from([or_, and_, sub]), min_size=2, max_size=2),
)
def test_round_trip(bdd: BDD, blocks: list, ops: list):
    """Parsing every set row rebuilds the original node."""
    sets = [TrafficSet.from_blocks(bdd, *b) for b in blocks]
    result = sets[0]
    for op, other in zip(ops, sets[1:], strict=False):
        result = op(result, other)
    formatter = TrafficFormatter(bdd)

    rebuilt = bdd.dd.false()
    for formatted in formatter.set(result.node):
        rebuilt |= parse_row(bdd, formatted)
    assert rebuilt == result.node
