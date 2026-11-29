"""Test the ICMP type and code codec."""

import pytest
from hypothesis import given

from fireman.bdd import IcmpCodec, RangeT
from fireman.bdd.ranges import merge_ranges
from tests.parsing import parse_icmp
from tests.strategies import port_ranges

# encode


@pytest.mark.parametrize(
    ("icmp_type", "icmp_code", "expected"),
    [
        (8, None, (2048, 2303)),
        (3, 3, (771, 771)),
        (0, None, (0, 255)),
        (0, 0, (0, 0)),
        (255, 255, (65535, 65535)),
        (255, None, (65280, 65535)),
    ],
)
def test_encode(icmp_type: int, icmp_code: int | None, expected: RangeT) -> None:
    """A type is shifted by 8 bits; no code means every code of the type."""
    assert IcmpCodec.encode(icmp_type, icmp_code) == expected


def test_encode_without_type_covers_all_icmp():
    """No type means every type and code, the whole port axis."""
    assert IcmpCodec.encode(None, None) == (0, 65535)


def test_encode_code_without_type_rejected():
    """A code makes no sense without a type."""
    with pytest.raises(ValueError, match="needs an ICMP type"):
        IcmpCodec.encode(None, 3)


# format


@pytest.mark.parametrize(
    ("ranges", "expected"),
    [
        ([(2048, 2303)], ["type 8"]),
        ([(771, 771)], ["type 3 code 3"]),
        ([(768, 1023)], ["type 3"]),
        ([(770, 1024)], ["type 3 code 2-255", "type 4 code 0"]),
        ([(0, 65535)], ["type 0-255"]),
        ([(770, 2303)], ["type 3 code 2-255", "type 4-8"]),
        ([], []),
    ],
)
def test_format(ranges: list[RangeT], expected: list[str]) -> None:
    """Ranges split into partial types and runs of whole types."""
    assert IcmpCodec.format(ranges) == expected


@given(port_ranges)
def test_format_round_trip(port_range: RangeT) -> None:
    """Parsing the formatted strings gives back exactly the original range."""
    assert merge_ranges(parse_icmp(text) for text in IcmpCodec.format([port_range])) == [port_range]
