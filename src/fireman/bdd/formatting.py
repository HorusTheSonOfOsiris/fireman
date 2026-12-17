"""Format BDD sets as text."""

from __future__ import annotations

from ipaddress import IPv4Address, summarize_address_range
from itertools import pairwise
from typing import TYPE_CHECKING, Literal

from pydantic import ConfigDict
from pydantic.dataclasses import dataclass

from fireman.bdd.icmp import IcmpCodec
from fireman.bdd.manager import BDD
from fireman.bdd.ranges import RangeT, merge_ranges, span
from fireman.util.validators import ANY, ICMP_PROTOCOL, PORT_PROTOCOLS, PROTOCOL_NAMES

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from oxidd.bdd import BDDFunction

    from fireman.bdd.manager import BDDPathT

type AddressKeyT = tuple[RangeT, ...]
"""Merged address ranges of one source or destination group."""

type PortPartT = tuple[tuple[RangeT, ...], tuple[RangeT, ...]]
"""Merged ``(source port ranges, port-bit ranges)``: every pairing of the two matches."""

type ServiceKeyT = tuple[tuple[int, tuple[PortPartT, ...]], ...]
"""Sorted ``(protocol, port parts)`` pairs, used to compare services exactly."""

type RowT = tuple[AddressKeyT, AddressKeyT, ServiceKeyT]
"""One ``(sources, destinations, services)`` row."""


@dataclass(frozen=True)
class FormattedTraffic:
    """Traffic as text.

    Attributes:
        sources: Source networks in CIDR form, e.g. ``"10.0.0.0/24"``.
        destinations: Destination networks in CIDR form, e.g. ``"192.168.1.0/30"``.
        services: Protocol names (numbers if unnamed), optionally with ports or ICMP
            types and codes, e.g. ``"tcp"``, ``"tcp 80"`` or ``"icmp type 3 code 3"``.
            A source port limit follows as ``sport``, e.g. ``"tcp 80 sport 1024-65535"``.
    """

    sources: tuple[str, ...]
    destinations: tuple[str, ...]
    services: tuple[str, ...]


@dataclass(frozen=True, config=ConfigDict(arbitrary_types_allowed=True, extra="forbid"))
class TrafficFormatter:
    """Formats BDD traffic sets as text.

    Services come out in ascending protocol order, named where ``PROTOCOL_NAMES``
    knows the number. A protocol that matches every port is shown alone (``"tcp"``,
    ``"gre"``), and neighbouring ones that are neither ICMP nor port-based collapse
    into numeric ranges like ``"50-51"``. Otherwise ICMP reads ``"icmp type 8 code 0"``
    and port protocols ``"tcp 80"`` or ``"tcp 80-443"``, followed by ``"sport N-M"``
    when only some source ports match (``"tcp sport 53"`` if every destination port
    does). If everything matches, the services are just ``ANY``.

    Attributes:
        bdd: Manager the formatted nodes and paths come from.
    """

    bdd: BDD

    def addresses(self, ranges: Iterable[RangeT]) -> list[str]:
        """Format IPv4 ranges (``src`` or ``dst``) as the fewest CIDR networks.

        Args:
            ranges: Inclusive ranges of addresses as integers.

        Returns:
            The networks as text, range by range.
        """
        return [str(n) for lo, hi in ranges for n in summarize_address_range(IPv4Address(lo), IPv4Address(hi))]

    def _has_ports(self, protocol: int) -> bool:
        """Whether the port bits mean something for this protocol."""
        return protocol == ICMP_PROTOCOL or protocol in PORT_PROTOCOLS

    def _by_protocol(self, path: BDDPathT) -> dict[int, PortPartT]:
        """Source port and port-bit ranges for each protocol number on one path."""
        full = (self.bdd.full_range("port"),)
        sports = tuple(self.bdd.ranges("sport", path))
        ports = tuple(self.bdd.ranges("port", path))
        by_protocol: dict[int, PortPartT] = {}
        for lo, hi in self.bdd.ranges("protocol", path):
            for p in range(lo, hi + 1):
                # port bits mean nothing for other protocols, source ports for ICMP too
                by_protocol[p] = (sports if p in PORT_PROTOCOLS else full, ports if self._has_ports(p) else full)
        return by_protocol

    def _port_parts(self, parts: Iterable[PortPartT]) -> tuple[PortPartT, ...]:
        """Rewrite one protocol's parts so that equal sets give equal results.

        Source ports are cut wherever any part starts or ends, each piece takes
        the union of the ports covering it, and pieces with the same ports are
        joined again.
        """
        by_sports: dict[tuple[RangeT, ...], list[RangeT]] = {}
        for sports, ports in parts:
            by_sports.setdefault(tuple(merge_ranges(sports)), []).extend(ports)
        if len(by_sports) == 1:  # the usual case: nothing to cut
            return tuple((sports, tuple(merge_ranges(ports))) for sports, ports in by_sports.items())

        cuts = sorted({cut for sports in by_sports for lo, hi in sports for cut in (lo, hi + 1)})
        by_ports: dict[tuple[RangeT, ...], list[RangeT]] = {}
        for lo, end in pairwise(cuts):
            covering = [p for sports, ports in by_sports.items() if any(a <= lo <= b for a, b in sports) for p in ports]
            if covering:
                by_ports.setdefault(tuple(merge_ranges(covering)), []).append((lo, end - 1))
        return tuple(sorted((tuple(merge_ranges(sports)), ports) for ports, sports in by_ports.items()))

    def _services(self, by_protocol: Mapping[int, tuple[PortPartT, ...]]) -> list[str]:
        """Format one source and destination group's services.

        Args:
            by_protocol: Port parts for each protocol number.

        Returns:
            Service strings, following the rules in the class docstring.
        """
        full = (self.bdd.full_range("port"),)
        every_port: tuple[PortPartT, ...] = ((full, full),)
        protocol_count = 1 << self.bdd.axis_bits["protocol"]
        if len(by_protocol) == protocol_count and all(parts == every_port for parts in by_protocol.values()):
            return [ANY]

        def name(p: int) -> str:
            return PROTOCOL_NAMES.get(p, str(p))

        def runs(protocols: list[int]) -> list[str]:
            # a lone protocol gets its name, a range stays numeric
            return [name(lo) if lo == hi else span(lo, hi) for lo, hi in merge_ranges((p, p) for p in protocols)]

        services: list[str] = []
        collapsible: list[int] = []  # consecutive "all" protocols that may join into ranges
        for p in sorted(by_protocol):
            parts = by_protocol[p]
            if parts == every_port and not self._has_ports(p):
                collapsible.append(p)
                continue
            services.extend(runs(collapsible))
            collapsible = []
            for sports, ports in parts:
                services.extend(self._port_texts(name(p), p, sports, ports))
        services.extend(runs(collapsible))
        return services

    def _port_texts(self, name: str, protocol: int, sports: tuple[RangeT, ...], ports: tuple[RangeT, ...]) -> list[str]:
        """Format one port part of a protocol."""
        full = (self.bdd.full_range("port"),)
        if ports == full:
            heads = [name]
        elif protocol == ICMP_PROTOCOL:
            heads = [f"{name} {item}" for item in IcmpCodec.format(list(ports))]
        else:
            heads = [f"{name} {span(lo, hi)}" for lo, hi in ports]
        if sports == full:
            return heads
        return [f"{head} sport {span(lo, hi)}" for head in heads for lo, hi in sports]

    def set(self, node: BDDFunction) -> list[FormattedTraffic]:
        """Format a whole BDD set as a short list of rows.

        Shared BDD nodes split one set into many paths, so paths are merged:
        ranges are joined, paths with the same sources and destinations become
        one row, then rows with the same services are merged (see
        :meth:`_merge_rows`).

        Args:
            node: BDD of the traffic set.

        Returns:
            One row per distinct source and destination group, sorted. Empty if the set is empty.
        """
        groups: dict[tuple[AddressKeyT, AddressKeyT], dict[int, list[PortPartT]]] = {}
        for path in self.bdd.paths(node):
            src = tuple(merge_ranges(self.bdd.ranges("src", path)))
            dst = tuple(merge_ranges(self.bdd.ranges("dst", path)))
            by_protocol = groups.setdefault((src, dst), {})
            for p, part in self._by_protocol(path).items():
                by_protocol.setdefault(p, []).append(part)

        merged_rows = self._merge_rows(
            [
                (src, dst, tuple(sorted((p, self._port_parts(parts)) for p, parts in by_protocol.items())))
                for (src, dst), by_protocol in groups.items()
            ]
        )
        return [
            FormattedTraffic(
                tuple(self.addresses(src)), tuple(self.addresses(dst)), tuple(self._services(dict(services_key)))
            )
            for src, dst, services_key in merged_rows
        ]

    def _join(self, rows: list[RowT], side: Literal["src", "dst"]) -> list[RowT]:
        """Join rows that share services and the other side, combining their ``side`` addresses."""
        grouped: dict[tuple[AddressKeyT, ServiceKeyT], list[RangeT]] = {}
        for src, dst, services in rows:
            kept, joined = (dst, src) if side == "src" else (src, dst)
            grouped.setdefault((kept, services), []).extend(joined)
        out: list[RowT] = []
        for (kept, services), ranges in grouped.items():
            merged = tuple(merge_ranges(ranges))
            out.append((merged, kept, services) if side == "src" else (kept, merged, services))
        return out

    def _merge_rows(self, rows: list[RowT]) -> list[RowT]:
        """Merge rows with identical services: join sources, then destinations, until stable."""
        # Exact: rows with identical services and the same other side join without adding
        # traffic. Greedy, so the row count is small but not guaranteed minimal.
        while True:
            before = len(rows)
            rows = self._join(self._join(rows, "src"), "dst")
            if len(rows) == before:
                return sorted(rows)
