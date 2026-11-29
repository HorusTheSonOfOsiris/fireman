"""ICMP type and code encoding in the port bits."""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar

from fireman.bdd.ranges import span

if TYPE_CHECKING:
    from collections.abc import Iterable

    from fireman.bdd.ranges import RangeT


class IcmpCodec:
    """Encodes ICMP types and codes into port-bit values and formats them back."""

    CODE_BITS: ClassVar[int] = 8
    """ICMP has no ports, so type and code live in the port bits as ``type << CODE_BITS | code``."""

    CODE_MASK: ClassVar[int] = (1 << CODE_BITS) - 1
    """Mask for the code part, 255."""

    @classmethod
    def encode(cls, icmp_type: int | None, icmp_code: int | None) -> RangeT:
        """Encode an optional ICMP type and code as a port-bit range.

        Args:
            icmp_type: ICMP type, or ``None`` for every type.
            icmp_code: ICMP code, or ``None`` for every code of the type.

        Returns:
            Inclusive port-bit range; the whole port axis when there is no type.

        Raises:
            ValueError: If a code is given without a type.
        """
        if icmp_type is None:
            if icmp_code is not None:
                msg = "an ICMP code needs an ICMP type"
                raise ValueError(msg)
            return 0, cls.CODE_MASK << cls.CODE_BITS | cls.CODE_MASK
        value = icmp_type << cls.CODE_BITS
        if icmp_code is None:
            return value, value | cls.CODE_MASK
        value |= icmp_code
        return value, value

    @classmethod
    def format(cls, ranges: Iterable[RangeT]) -> list[str]:
        """Format port-bit ranges holding ICMP ``type << CODE_BITS | code`` as types and codes.

        Each range is split into a partial first type, a run of whole types and
        a partial last type. Whole types read ``"type 4"`` or ``"type 4-8"``,
        partial ones ``"type 3 code 3"`` or ``"type 3 code 2-255"``.

        Examples:
            - ``[(2048, 2303)]`` -> ``["type 8"]``
            - ``[(771, 771)]`` -> ``["type 3 code 3"]``
            - ``[(768, 1023)]`` -> ``["type 3"]``
            - ``[(770, 1024)]`` -> ``["type 3 code 2-255", "type 4 code 0"]``
            - ``[(0, 65535)]`` -> ``["type 0-255"]``
            - ``[(770, 2303)]`` -> ``["type 3 code 2-255", "type 4-8"]``

        Args:
            ranges: Inclusive ``(start, end)`` ranges of port-bit values.

        Returns:
            One string per whole-type run or partial type, in order.
        """
        out: list[str] = []
        for lo, hi in ranges:
            value = lo
            while value <= hi:
                icmp_type = value >> cls.CODE_BITS
                first_code = value & cls.CODE_MASK
                type_end = value | cls.CODE_MASK
                if first_code or hi < type_end:
                    end = min(hi, type_end)
                    out.append(f"type {icmp_type} code {span(first_code, end & cls.CODE_MASK)}")
                    value = end + 1
                else:
                    last_type = ((hi + 1) >> cls.CODE_BITS) - 1
                    out.append(f"type {span(icmp_type, last_type)}")
                    value = (last_type + 1) << cls.CODE_BITS
        return out
