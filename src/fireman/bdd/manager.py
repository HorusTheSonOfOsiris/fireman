"""BDD manager holding the variables for each traffic axis."""

from __future__ import annotations

from dataclasses import KW_ONLY, field
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal

import structlog
from oxidd.bdd import BDDFunction, BDDManager
from pydantic import ConfigDict, Field, StrictInt
from pydantic.dataclasses import dataclass

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from fireman.bdd.ranges import RangeT

logger = structlog.get_logger()

type BDDPathT = dict[str, bool]
"""One BDD path as ``{var_name: value}``; variables missing from it are free."""

DEFAULT_NODES = 1 << 26
"""Default node ceiling; oxidd does not preallocate it (about 20 MB up front)."""
DEFAULT_CACHE = 1 << 20
"""Default operation cache size."""
DEFAULT_THREADS = 1
"""Default worker threads."""


@dataclass(frozen=True, eq=False, config=ConfigDict(arbitrary_types_allowed=True))
class BDD:
    """An oxidd BDD manager with named variables for each traffic axis.

    Also encodes integer ranges into BDDs and decodes paths back into ranges.

    Each axis gets one variable per bit, named ``{axis}_{bit}`` with bit 0
    the least significant. The most significant bit is created first so it
    sits at the top of the diagram, which lets ranges with a common prefix
    share nodes. All BDDs that are combined must come from the same
    instance.

    Attributes:
        nodes: Capacity for inner nodes.
        cache: Capacity of the apply cache.
        threads: Number of worker threads.
        src: Source address variables, indexed by bit.
        dst: Destination address variables, indexed by bit.
        sport: Source port variables, indexed by bit.
        port: Destination port variables (ICMP type and code), indexed by bit.
        protocol: Protocol variables, indexed by bit.
        dd: The underlying oxidd manager.
    """

    IPv4_BITS: ClassVar[int] = 32
    PORT_BITS: ClassVar[int] = 16
    PROTOCOL_BITS: ClassVar[int] = 8
    _: KW_ONLY
    nodes: Annotated[StrictInt, Field(gt=0)] = DEFAULT_NODES
    cache: Annotated[StrictInt, Field(gt=0)] = DEFAULT_CACHE
    threads: Annotated[StrictInt, Field(gt=0)] = DEFAULT_THREADS
    src: list[BDDFunction] = field(init=False)
    dst: list[BDDFunction] = field(init=False)
    sport: list[BDDFunction] = field(init=False)
    port: list[BDDFunction] = field(init=False)
    protocol: list[BDDFunction] = field(init=False)
    dd: BDDManager = field(init=False)

    def __post_init__(self) -> None:
        """Create the manager and one variable per bit of each axis."""
        logger.debug("creating bdd manager", nodes=self.nodes, cache=self.cache, threads=self.threads)
        object.__setattr__(self, "dd", BDDManager(self.nodes, self.cache, self.threads))

        for key, bits in self.axis_bits.items():
            ids = self.dd.add_named_vars(f"{key}_{i}" for i in reversed(range(bits)))
            object.__setattr__(self, key, [self.dd.var(x) for x in ids][::-1])
        logger.debug("bdd manager ready", variables=sum(self.axis_bits.values()))

    def gc(self) -> int:
        """Collect dead nodes.

        Returns:
            How many nodes were removed.
        """
        removed = self.dd.gc()
        logger.debug("collected bdd nodes", removed=removed)
        return removed

    @property
    def access_functions(self) -> dict[str, list[BDDFunction]]:
        """Variables of each axis, indexed by bit."""
        return {axis: getattr(self, axis) for axis in self.axis_bits}

    @property
    def axis_bits(self) -> dict[str, int]:
        """Width of each axis in bits."""
        return {
            "src": self.IPv4_BITS,
            "dst": self.IPv4_BITS,
            "sport": self.PORT_BITS,
            "port": self.PORT_BITS,
            "protocol": self.PROTOCOL_BITS,
        }

    def range_to_prefixes(self, lo: int, hi: int, bits: int) -> list[tuple[int, int]]:
        """Split an inclusive range into aligned prefix blocks.

        Args:
            lo: First value of the range.
            hi: Last value of the range.
            bits: Width of the axis in bits.

        Returns:
            ``(start, prefix_len)`` pairs that together cover exactly ``[lo, hi]``.

        Raises:
            ValueError: If the range is empty or does not fit in ``bits``.
        """
        if not 0 <= lo <= hi < (1 << bits):
            raise ValueError(f"invalid range {lo}-{hi} for {bits} bits")
        out = []
        while lo <= hi:
            k = bits
            while lo % (1 << k) or lo + (1 << k) - 1 > hi:
                k -= 1
            out.append((lo, bits - k))
            lo += 1 << k
        return out

    def cube(self, *axes: str) -> BDDFunction:
        """Conjunction of every variable of ``axes``, as quantifiers expect.

        Args:
            axes: Axis names, e.g. ``"src"`` or ``"port"``.

        Returns:
            The variable set as one BDD.
        """
        out = self.dd.true()
        for axis in axes:
            for var in self.access_functions[axis]:
                out &= var
        return out

    def range(self, axis: str, lo: int, hi: int) -> BDDFunction:
        """Build the BDD for an inclusive range on one axis.

        Args:
            axis: Axis name, e.g. ``"src"`` or ``"port"``.
            lo: First value of the range.
            hi: Last value of the range.

        Returns:
            BDD that is true exactly for values in ``[lo, hi]`` on ``axis``.
        """
        axis_function = self.access_functions[axis]
        bits = self.axis_bits[axis]
        formula = self.dd.false()  # start empty
        for start, prefix_len in self.range_to_prefixes(lo, hi, bits):
            cube = self.dd.true()  # one block
            for i in range(bits - 1, bits - prefix_len - 1, -1):
                bit_is_true = bool((start >> i) & 1)
                cube = cube & (axis_function[i] if bit_is_true else ~axis_function[i])
            formula = formula | cube  # OR the blocks

        return formula

    def addresses(self, axis: Literal["src", "dst"], values: Iterable[IPv4Address | IPv4Network]) -> BDDFunction:
        """Build the BDD that is true when the ``axis`` address is any of ``values``.

        Args:
            axis: ``"src"`` or ``"dst"``.
            values: Addresses and networks.

        Returns:
            The union of the address ranges.
        """
        node = self.dd.false()
        for value in values:
            if isinstance(value, IPv4Address):
                low = high = int(value)
            else:
                low, high = int(value.network_address), int(value.broadcast_address)
            node |= self.range(axis, low, high)
        return node

    def full_range(self, axis: str) -> RangeT:
        """Return the range covering every value of an axis.

        Args:
            axis: Axis name, e.g. ``"src"`` or ``"port"``.

        Returns:
            ``(0, max_value)`` for the axis width.
        """
        return (0, (1 << self.axis_bits[axis]) - 1)

    def paths(self, node: BDDFunction) -> Iterator[BDDPathT]:
        """Yield every path from ``node`` to the true end node.

        Args:
            node: BDD to walk.

        Yields:
            One path per route to true. Variables not in a path are free on it.
        """
        return self._walk(node, {})

    def _walk(self, u: BDDFunction, fixed: BDDPathT) -> Iterator[BDDPathT]:
        """Recursive worker for :meth:`paths`.

        Args:
            u: BDD to walk.
            fixed: Variable values already set on the way to ``u``.

        Yields:
            Paths from ``u`` to the true end node.
        """
        v = u.node_var()
        if v is None:  # reached an end node (True or False)
            if u.valid():  # valid() = "always true", so this is the True end
                yield fixed
            return  # the False end: nothing to yield
        cofactors = u.cofactors()  # (true branch, false branch) — true FIRST
        if cofactors is None:  # only None for end nodes, handled above
            return
        hi, lo = cofactors
        name = u.manager.var_name(v)
        yield from self._walk(lo, {**fixed, name: False})
        yield from self._walk(hi, {**fixed, name: True})

    def ranges(self, axis: str, path: BDDPathT) -> list[RangeT]:
        """Convert one path into inclusive ranges on one axis.

        Args:
            axis: Axis name, e.g. ``"src"`` or ``"port"``.
            path: One path from :meth:`paths`.

        Returns:
            ``(start, end)`` ranges covering every value of ``axis`` on ``path``.
        """
        bits = self.axis_bits[axis]
        prefix = axis + "_"  # axis names must not extend another by "_"
        fixed = {int(k[len(prefix) :]): v for k, v in path.items() if k.startswith(prefix)}

        c = sum(1 << i for i, v in fixed.items() if v)  # fixed bits, free bits as 0
        lowest = min(fixed, default=bits)  # no fixed bits -> whole axis
        size = 1 << lowest

        starts = [c]
        for i in range(lowest + 1, bits):
            if i not in fixed:  # a free bit above the lowest fixed one
                starts = starts + [s + (1 << i) for s in starts]  # keep each start, plus a copy with bit i set
        return [(s, s + size - 1) for s in starts]
