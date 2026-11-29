"""Format BDD sets as text."""

from __future__ import annotations

from ipaddress import IPv4Address, summarize_address_range
from typing import TYPE_CHECKING, Literal

from pydantic import ConfigDict
from pydantic.dataclasses import dataclass

from fireman.bdd.icmp import IcmpCodec
from fireman.bdd.manager import BDD
from fireman.bdd.ranges import merge_ranges, span
from fireman.util.validators import ANY, ICMP_PROTOCOL, PORT_PROTOCOLS, PROTOCOL_NAMES

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from oxidd.bdd import BDDFunction

    from fireman.bdd.manager import BDDPathT
    from fireman.bdd.ranges import RangeT

type AddressKeyT = tuple[RangeT, ...]
"""Merged address ranges of one source or destination group."""

type ServiceKeyT = tuple[tuple[int, tuple[RangeT, ...]], ...]
"""Sorted ``(protocol, merged port-bit ranges)`` pairs, used to compare services exactly."""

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
    and port protocols ``"tcp 80"`` or ``"tcp 80-443"``. If everything matches, the
    services are just ``ANY``.

    Attributes:
        bdd: Manager the formatted nodes and paths come from.
    """

    bdd: BDD

    def addresses(self, ranges: Iterable[RangeT]) -> list[str]:
        """Format IPv4 ranges (``src`` or ``dst``) as the fewest CIDR networks."""
        return [str(n) for lo, hi in ranges for n in summarize_address_range(IPv4Address(lo), IPv4Address(hi))]

    def _has_ports(self, protocol: int) -> bool:
        """Whether the port bits mean something for this protocol."""
        return protocol == ICMP_PROTOCOL or protocol in PORT_PROTOCOLS

    def _by_protocol(self, path: BDDPathT) -> dict[int, list[RangeT]]:
        """Port-bit ranges for each protocol number on one path."""
        full_ports = self.bdd.full_range("port")
        ports = self.bdd.ranges("port", path)
        by_protocol: dict[int, list[RangeT]] = {}
        for lo, hi in self.bdd.ranges("protocol", path):
            for p in range(lo, hi + 1):
                # port bits mean nothing for other protocols
                by_protocol[p] = list(ports) if self._has_ports(p) else [full_ports]
        return by_protocol

    def _services(self, by_protocol: Mapping[int, Iterable[RangeT]]) -> list[str]:
        """Format one source and destination group's services.

        Args:
            by_protocol: Port-bit ranges for each protocol number.

        Returns:
            Service strings, following the rules in the class docstring.
        """
        full_ports = self.bdd.full_range("port")
        protocol_count = 1 << self.bdd.axis_bits["protocol"]
        merged_by_protocol = {p: merge_ranges(ranges) for p, ranges in by_protocol.items()}
        if len(merged_by_protocol) == protocol_count and all(m == [full_ports] for m in merged_by_protocol.values()):
            return [ANY]

        def name(p: int) -> str:
            return PROTOCOL_NAMES.get(p, str(p))

        def runs(protocols: list[int]) -> list[str]:
            # a lone protocol gets its name, a range stays numeric
            return [name(lo) if lo == hi else span(lo, hi) for lo, hi in merge_ranges((p, p) for p in protocols)]

        services: list[str] = []
        collapsible: list[int] = []  # consecutive "all" protocols that may join into ranges
        for p in sorted(merged_by_protocol):
            merged = merged_by_protocol[p]
            matches_all = merged == [full_ports]
            if matches_all and not self._has_ports(p):
                collapsible.append(p)
                continue
            services.extend(runs(collapsible))
            collapsible = []
            if matches_all:
                services.append(name(p))
            elif p == ICMP_PROTOCOL:
                services.extend(f"{name(p)} {item}" for item in IcmpCodec.format(merged))
            else:
                services.extend(f"{name(p)} {span(lo, hi)}" for lo, hi in merged)
        services.extend(runs(collapsible))
        return services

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
        groups: dict[tuple[AddressKeyT, AddressKeyT], dict[int, list[RangeT]]] = {}
        for path in self.bdd.paths(node):
            src = tuple(merge_ranges(self.bdd.ranges("src", path)))
            dst = tuple(merge_ranges(self.bdd.ranges("dst", path)))
            by_protocol = groups.setdefault((src, dst), {})
            for p, ports in self._by_protocol(path).items():
                by_protocol.setdefault(p, []).extend(ports)

        merged_rows = self._merge_rows(
            [
                (src, dst, tuple(sorted((p, tuple(merge_ranges(r))) for p, r in by_protocol.items())))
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
