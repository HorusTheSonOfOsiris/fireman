"""Traffic set model."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import field
from functools import cached_property, reduce
from ipaddress import IPv4Address, IPv4Network
from operator import and_, or_
from typing import Literal, override

from oxidd.bdd import BDDFunction
from pydantic import ConfigDict
from pydantic.dataclasses import dataclass

from fireman.bdd import BDD, FormattedTraffic, IcmpCodec, TrafficFormatter
from fireman.model.service_object import IcmpEntry, PortEntry, ServiceEntryT
from fireman.util.validators import ANY, AnyT


@dataclass(frozen=True, config=ConfigDict(arbitrary_types_allowed=True, extra="forbid"))
class TrafficSet:
    """A set of traffic, stored as one BDD over the ``src``, ``dst``, ``sport``, ``port`` and ``protocol`` axes.

    Build a set with :meth:`from_blocks`. An axis the set does not constrain
    matches every value. Sets combine with :meth:`union`, :meth:`intersection`
    and :meth:`difference`, or the operators ``|``, ``&`` and ``-``; both sides
    must come from the same :class:`~fireman.bdd.BDD`. Instances are
    immutable and hashable, and ``repr`` shows the traffic as text.

    Attributes:
        bdd: Manager the set was built in. Not part of equality.
        node: BDD that is true for every packet in the set.
    """

    bdd: BDD = field(compare=False)
    node: BDDFunction

    @classmethod
    def _wrap(cls, bdd: BDD, node: BDDFunction) -> TrafficSet:
        """Build a set from a node we made ourselves, skipping validation."""
        new = object.__new__(cls)
        object.__setattr__(new, "bdd", bdd)
        object.__setattr__(new, "node", node)
        return new

    @property
    def is_empty(self) -> bool:
        """Whether the set holds no traffic."""
        return not self.node.satisfiable()

    @classmethod
    def everything(cls, bdd: BDD) -> TrafficSet:
        """Build the set of all traffic.

        Args:
            bdd: Manager to build the set in.

        Returns:
            A set that matches every packet.
        """
        return cls._wrap(bdd, bdd.dd.true())

    @classmethod
    def nothing(cls, bdd: BDD) -> TrafficSet:
        """Build the empty set.

        Args:
            bdd: Manager to build the set in.

        Returns:
            A set that matches no packet.
        """
        return cls._wrap(bdd, bdd.dd.false())

    @classmethod
    def from_blocks(
        cls,
        bdd: BDD,
        sources: Sequence[IPv4Address | IPv4Network | AnyT],
        destinations: Sequence[IPv4Address | IPv4Network | AnyT],
        services: Sequence[ServiceEntryT | AnyT],
    ) -> TrafficSet:
        """Build the set of traffic from any source, to any destination, matching any service.

        Each axis is the union of its values, and the axes are intersected.
        :data:`~fireman.util.validators.ANY` anywhere in an axis leaves that
        axis free. An empty sequence is still an empty union, so the result is
        the empty set. Values are the already validated
        ``AddressObject.values`` and ``ServiceObject.entries``; nothing is parsed.

        Args:
            bdd: Manager to build the set in.
            sources: Source addresses and networks, or ``ANY``.
            destinations: Destination addresses and networks, or ``ANY``.
            services: Service entries, or ``ANY``.

        Returns:
            The traffic set.

        Raises:
            ValueError: If an axis holds a string other than ``ANY``.
        """
        return cls._wrap(
            bdd,
            cls._addresses(bdd, "src", sources)
            & cls._addresses(bdd, "dst", destinations)
            & cls._services(bdd, services),
        )

    def union(self, other: TrafficSet) -> TrafficSet:
        """Return the traffic in either set.

        Args:
            other: Set to combine with, from the same BDD.

        Returns:
            The union of both sets.

        Raises:
            ValueError: If the sets come from different BDDs.
        """
        return TrafficSet._wrap(self.bdd, self.node | self._same_bdd(other).node)

    def intersection(self, other: TrafficSet) -> TrafficSet:
        """Return the traffic in both sets.

        Args:
            other: Set to combine with, from the same BDD.

        Returns:
            The intersection of both sets.

        Raises:
            ValueError: If the sets come from different BDDs.
        """
        return TrafficSet._wrap(self.bdd, self.node & self._same_bdd(other).node)

    def difference(self, other: TrafficSet) -> TrafficSet:
        """Return the traffic in this set but not in ``other``.

        Args:
            other: Set to remove, from the same BDD.

        Returns:
            This set minus ``other``.

        Raises:
            ValueError: If the sets come from different BDDs.
        """
        return TrafficSet._wrap(self.bdd, self.node & ~self._same_bdd(other).node)

    def project(self, axis: Literal["src", "dst", "service"]) -> TrafficSet:
        """Keep only ``axis`` and leave the others free.

        Exact for a product of axes, which every :meth:`from_blocks` set is.
        ``"service"`` keeps both ports and protocol together, since ports only
        mean something for their protocol.

        Args:
            axis: Axis to keep.

        Returns:
            The set's values on ``axis``, with every other axis unconstrained.
        """
        keep = ("sport", "port", "protocol") if axis == "service" else (axis,)
        drop = [name for name in self.bdd.axis_bits if name not in keep]
        return TrafficSet._wrap(self.bdd, self.node.exists(self.bdd.cube(*drop)))

    def widen(self, other: TrafficSet) -> TrafficSet:
        """Return this set with ``other``'s values added to each axis.

        Like adding ``other``'s sources, destinations and services to a rule's
        fields, so the result can hold more than ``self | other``.

        Args:
            other: Set whose values to add, from the same BDD.

        Returns:
            The product of the per-axis unions.

        Raises:
            ValueError: If the sets come from different BDDs.
        """
        other = self._same_bdd(other)
        axes: tuple[Literal["src", "dst", "service"], ...] = ("src", "dst", "service")
        return reduce(and_, (self.project(axis) | other.project(axis) for axis in axes))

    @cached_property
    def rows(self) -> tuple[FormattedTraffic, ...]:
        """The set as formatted rows, computed once per instance."""
        return tuple(TrafficFormatter(self.bdd).set(self.node))

    @override
    def __repr__(self) -> str:
        """Show the traffic as formatted rows."""
        return f"TrafficSet(rows={self.rows!r})"

    def _same_bdd(self, other: TrafficSet) -> TrafficSet:
        """Return ``other`` if it shares this set's BDD, else raise ``ValueError``."""
        if other.bdd is not self.bdd:
            msg = "traffic sets come from different BDDs"
            raise ValueError(msg)
        return other

    def __or__(self, other: TrafficSet) -> TrafficSet:
        """Return ``self.union(other)``."""
        return self.union(other)

    def __and__(self, other: TrafficSet) -> TrafficSet:
        """Return ``self.intersection(other)``."""
        return self.intersection(other)

    def __sub__(self, other: TrafficSet) -> TrafficSet:
        """Return ``self.difference(other)``."""
        return self.difference(other)

    @classmethod
    def _addresses(
        cls, bdd: BDD, axis: Literal["src", "dst"], values: Sequence[IPv4Address | IPv4Network | AnyT]
    ) -> BDDFunction:
        """Build the BDD for one address axis; ``ANY`` leaves the axis free.

        Args:
            bdd: Manager to build the BDD in.
            axis: ``"src"`` or ``"dst"``.
            values: Addresses and networks, or ``ANY``.

        Returns:
            The union of the values, or true if ``ANY`` is among them.

        Raises:
            ValueError: If a value is a string other than ``ANY``.
        """
        bad = next((v for v in values if isinstance(v, str) and v != ANY), None)
        if bad is not None:
            raise ValueError(f"{axis}: expected IPv4Address or IPv4Network, got string {bad!r} (see build.traffic)")
        if ANY in values:
            return bdd.dd.true()
        return bdd.addresses(axis, [v for v in values if not isinstance(v, str)])

    @classmethod
    def _services(cls, bdd: BDD, entries: Sequence[ServiceEntryT | AnyT]) -> BDDFunction:
        """Build the BDD that is true for traffic matching any of ``entries``.

        Args:
            bdd: Manager to build the BDD in.
            entries: Service entries, or ``ANY``.

        Returns:
            The union of the entries, or true if ``ANY`` is among them.

        Raises:
            ValueError: If an entry is a string other than ``ANY``.
        """
        loose = list[object](entries)  # callers may ignore the types
        bad = next((e for e in loose if isinstance(e, str) and e != ANY), None)
        if bad is not None:
            raise ValueError(f"services: expected a service entry, got string {bad!r}")
        if ANY in entries:
            return bdd.dd.true()
        return reduce(or_, (cls._entry(bdd, e) for e in entries if not isinstance(e, str)), bdd.dd.false())

    @classmethod
    def _entry(cls, bdd: BDD, entry: ServiceEntryT) -> BDDFunction:
        """Build the BDD that is true for traffic matching one service entry.

        Every entry sets the protocol. A port entry also sets the port range,
        and the source port range if it has one.
        An ICMP entry sets its type and code in the port bits (see
        :attr:`~fireman.bdd.IcmpCodec.CODE_BITS`); no type means all of
        ICMP. Any other protocol leaves the port bits free.

        Args:
            bdd: Manager to build the BDD in.
            entry: Service entry.

        Returns:
            The BDD for the entry.
        """
        protocol = bdd.range("protocol", entry.protocol, entry.protocol)
        if isinstance(entry, PortEntry):
            node = protocol & bdd.range("port", *entry.ports)
            return node if entry.source_ports is None else node & bdd.range("sport", *entry.source_ports)
        if isinstance(entry, IcmpEntry):
            return protocol & bdd.range("port", *IcmpCodec.encode(entry.icmp_type, entry.icmp_code))
        return protocol
