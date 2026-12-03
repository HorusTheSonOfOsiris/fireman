"""Test the traffic set builders."""

from ipaddress import IPv4Network

import pytest

from fireman.bdd import BDD
from fireman.build import ANY, ICMP_ANY, TCP_ANY, UDP_ANY, icmp, tcp, traffic, udp
from fireman.model import IcmpEntry, PortEntry
from fireman.model.traffic_set import TrafficSet


def test_traffic_matches_from_blocks(bdd: BDD):
    """``traffic`` builds the same set as ``from_blocks`` with parsed networks."""
    got = traffic(bdd, ["10.0.0.0/8", "192.168.1.1"], ["0.0.0.0/0"], tcp(80, 443), udp(53), icmp(8))
    expected = TrafficSet.from_blocks(
        bdd,
        [IPv4Network("10.0.0.0/8"), IPv4Network("192.168.1.1/32")],
        [IPv4Network("0.0.0.0/0")],
        [tcp(80, 443), udp(53), icmp(8)],
    )
    assert got == expected


def test_host_bits_set_rejected(bdd: BDD):
    """Networks with host bits set are rejected, not truncated."""
    with pytest.raises(ValueError, match="host bits set"):
        traffic(bdd, ["10.0.0.1/8"], ["1.2.3.4"], tcp(80))


def test_port_entries():
    """A missing ``hi`` means the single port ``lo``."""
    assert udp(53) == PortEntry(protocol=17, ports=(53, 53))
    assert tcp(80, 443).ports == (80, 443)
    assert tcp(22).ports == (22, 22)


def test_source_ports():
    """``tcp`` and ``udp`` take an optional source port range."""
    assert tcp(80, source_ports=(1024, 65535)).source_ports == (1024, 65535)
    assert udp(53, 54, source_ports=(53, 53)) == PortEntry(protocol=17, ports=(53, 54), source_ports=(53, 53))
    assert tcp(80).source_ports is None


def test_icmp_without_code():
    """``icmp`` with only a type leaves the code empty."""
    entry = icmp(8)
    assert entry.protocol == 1
    assert entry.icmp_code is None


def test_icmp_any():
    """``icmp()`` with no type is all of ICMP, the same as every type listed."""
    assert ICMP_ANY == icmp()
    assert ICMP_ANY.icmp_type is None
    assert ICMP_ANY.icmp_code is None


def test_icmp_any_traffic(bdd: BDD):
    """``ICMP_ANY`` covers exactly every ICMP type."""
    every_type = traffic(bdd, ["10.0.0.0/8"], ["0.0.0.0/0"], *[icmp(t) for t in range(256)])
    assert traffic(bdd, ["10.0.0.0/8"], ["0.0.0.0/0"], ICMP_ANY) == every_type


def test_any_constants(bdd: BDD):
    """The ``*_ANY`` constants cover every TCP and UDP port and all of ICMP."""
    everything = IPv4Network("0.0.0.0/0")
    expected = TrafficSet.from_blocks(
        bdd,
        [everything],
        [everything],
        [PortEntry(protocol=6, ports=(0, 65535)), PortEntry(protocol=17, ports=(0, 65535)), IcmpEntry(protocol=1)],
    )
    assert traffic(bdd, [ANY], [ANY], TCP_ANY, UDP_ANY, ICMP_ANY) == expected


def test_any_everywhere_is_everything(bdd: BDD):
    """``ANY`` on every axis is all traffic."""
    assert traffic(bdd, [ANY], [ANY], ANY) == TrafficSet.everything(bdd)


def test_any_address_matches_full_network(bdd: BDD):
    """``ANY`` as an address is the same as ``0.0.0.0/0``."""
    assert traffic(bdd, [ANY], ["1.2.3.4"], tcp(443)) == traffic(bdd, ["0.0.0.0/0"], ["1.2.3.4"], tcp(443))
