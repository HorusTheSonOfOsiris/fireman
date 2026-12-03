"""Builders for writing service entries and traffic sets by hand, in scripts, tests and requests."""

from __future__ import annotations

from ipaddress import IPv4Network
from typing import TYPE_CHECKING

from fireman import model as m
from fireman.util.validators import ANY, ICMP_PROTOCOL, MAX_PORT, MIN_PORT, AnyT

if TYPE_CHECKING:
    from fireman.bdd import BDD


def tcp(lo: int, hi: int | None = None, *, source_ports: tuple[int, int] | None = None) -> m.PortEntry:
    """TCP ports ``lo`` to ``hi``, or just ``lo`` when ``hi`` is left out; any source port unless given."""
    return m.PortEntry(protocol=6, ports=(lo, lo if hi is None else hi), source_ports=source_ports)


def udp(lo: int, hi: int | None = None, *, source_ports: tuple[int, int] | None = None) -> m.PortEntry:
    """UDP ports ``lo`` to ``hi``, or just ``lo`` when ``hi`` is left out; any source port unless given."""
    return m.PortEntry(protocol=17, ports=(lo, lo if hi is None else hi), source_ports=source_ports)


def icmp(icmp_type: int | None = None, icmp_code: int | None = None) -> m.IcmpEntry:
    """ICMP of one type and optional code, or all of ICMP when called with no type."""
    return m.IcmpEntry(protocol=ICMP_PROTOCOL, icmp_type=icmp_type, icmp_code=icmp_code)


ICMP_ANY = icmp()
"""Every ICMP type and code, for use with ``traffic``."""
TCP_ANY = tcp(MIN_PORT, MAX_PORT)
"""Every TCP port."""
UDP_ANY = udp(MIN_PORT, MAX_PORT)
"""Every UDP port."""


def _address(value: str) -> IPv4Network | AnyT:
    """``ANY`` as is, anything else parsed strictly as a network."""
    return ANY if value == ANY else IPv4Network(value)


def traffic(
    bdd: BDD,
    sources: list[str],
    destinations: list[str],
    *services: m.ServiceEntryT | AnyT,
) -> m.TrafficSet:
    """Build a traffic set from address strings and service entries.

    Bind ``bdd`` once with ``functools.partial(traffic, bdd)``.

    Args:
        bdd: Manager the set is built in.
        sources: Network strings, e.g. ``["10.0.0.0/8"]``. A bare address means a /32, ``ANY`` any address.
        destinations: Same as ``sources``.
        *services: Service entries, e.g. ``tcp(80)`` or ``icmp(8)``, or ``ANY`` for any service.

    Returns:
        The traffic from any source to any destination on any of the services.

    Raises:
        ValueError: If an address is not valid IPv4 or a network has host bits set.
    """
    return m.TrafficSet.from_blocks(
        bdd,
        [_address(s) for s in sources],
        [_address(d) for d in destinations],
        list(services),
    )
