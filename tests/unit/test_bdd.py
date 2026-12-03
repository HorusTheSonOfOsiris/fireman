"""Test the BDD manager: construction, range encoding and decoding."""

from ipaddress import IPv4Address, IPv4Network

import pytest
from hypothesis import given
from hypothesis import strategies as st
from oxidd.bdd import BDDFunction
from pydantic import ValidationError

from fireman.bdd import BDD, RangeT
from fireman.bdd.ranges import merge_ranges
from tests.strategies import ip_values, port_ranges

SIZES = {"nodes": 1 << 10, "cache": 1 << 10, "threads": 1}

# Construction


@pytest.mark.parametrize("field", SIZES)
@pytest.mark.parametrize(
    ("value", "error_type"),
    [(0, "greater_than"), (-1, "greater_than"), ("1", "int_type"), (True, "int_type"), (1.0, "int_type")],
)
def test_size_invalid(field: str, value: object, error_type: str) -> None:
    """Sizes must be strict positive ints."""
    with pytest.raises(ValidationError) as err:
        BDD(**{**SIZES, field: value})  # ty: ignore[invalid-argument-type]
    (error,) = err.value.errors()
    assert (error["type"], error["loc"]) == (error_type, (field,))


def test_axis_bits(bdd: BDD) -> None:
    """Each axis has its documented width."""
    assert bdd.axis_bits == {"src": 32, "dst": 32, "sport": 16, "port": 16, "protocol": 8}
    assert {axis: len(fns) for axis, fns in bdd.access_functions.items()} == bdd.axis_bits


@pytest.mark.parametrize(("axis", "bits"), [("src", 32), ("dst", 32), ("sport", 16), ("port", 16), ("protocol", 8)])
def test_full_range(bdd: BDD, axis: str, bits: int) -> None:
    """The full range runs from 0 to the largest value of the axis."""
    assert bdd.full_range(axis) == (0, (1 << bits) - 1)


# range_to_prefixes


@given(st.data(), st.sampled_from([4, 16]))
def test_range_to_prefixes_covers_exactly(bdd: BDD, data: st.DataObject, bits: int) -> None:
    """Blocks are aligned, contiguous and cover exactly [lo, hi]."""
    lo = data.draw(st.integers(0, (1 << bits) - 1))
    hi = data.draw(st.integers(lo, (1 << bits) - 1))
    blocks = bdd.range_to_prefixes(lo, hi, bits)
    expected_start = lo
    for start, plen in blocks:
        size = 1 << (bits - plen)
        assert start % size == 0
        assert start == expected_start
        expected_start += size
    assert expected_start == hi + 1


@pytest.mark.parametrize(("lo", "hi"), [(5, 4), (0, 16), (-1, 3)])
def test_range_to_prefixes_invalid(bdd: BDD, lo: int, hi: int) -> None:
    """Empty, negative or oversized ranges are rejected."""
    with pytest.raises(ValueError, match="invalid range"):
        bdd.range_to_prefixes(lo, hi, 4)


# range, paths and ranges


def decode(bdd: BDD, axis: str, node: BDDFunction) -> list[RangeT]:
    """Return the merged ranges of ``axis`` over every path of ``node``."""
    return merge_ranges(r for path in bdd.paths(node) for r in bdd.ranges(axis, path))


@given(port_ranges)
def test_range_round_trip(bdd: BDD, port_range: RangeT) -> None:
    """Decoding a range BDD gives back the range."""
    assert decode(bdd, "port", bdd.range("port", *port_range)) == [port_range]


@pytest.mark.parametrize("axis", ["src", "dst", "port", "protocol"])
def test_full_range_is_true(bdd: BDD, axis: str) -> None:
    """The full range of an axis is the true node."""
    assert bdd.range(axis, *bdd.full_range(axis)) == bdd.dd.true()


def test_paths_end_nodes(bdd: BDD) -> None:
    """False has no paths; true has one empty path."""
    assert list(bdd.paths(bdd.dd.false())) == []
    assert list(bdd.paths(bdd.dd.true())) == [{}]


def test_ranges_untouched_axis(bdd: BDD) -> None:
    """An axis a path does not constrain is fully free."""
    (path,) = bdd.paths(bdd.range("port", 80, 80))
    assert bdd.ranges("src", path) == [bdd.full_range("src")]
    assert bdd.ranges("port", path) == [(80, 80)]


# addresses


def test_addresses_empty(bdd: BDD) -> None:
    """No values give the empty set."""
    assert bdd.addresses("src", []) == bdd.dd.false()


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ([IPv4Address("10.0.0.1")], [(167772161, 167772161)]),
        ([IPv4Network("10.0.0.0/24")], [(167772160, 167772415)]),
        ([IPv4Network("10.0.0.0/24"), IPv4Network("10.0.2.0/24")], [(167772160, 167772415), (167772672, 167772927)]),
    ],
    ids=["address", "network", "two networks"],
)
def test_addresses(bdd: BDD, values: list[IPv4Address | IPv4Network], expected: list[RangeT]) -> None:
    """Addresses and networks decode to their integer ranges."""
    assert decode(bdd, "src", bdd.addresses("src", values)) == expected


@given(st.lists(ip_values, min_size=1, max_size=5))
def test_addresses_round_trip(bdd: BDD, values: list[IPv4Address | IPv4Network]) -> None:
    """Decoding gives the merged integer ranges of the input values."""
    expected = merge_ranges(
        (int(v), int(v)) if isinstance(v, IPv4Address) else (int(v.network_address), int(v.broadcast_address))
        for v in values
    )
    assert decode(bdd, "dst", bdd.addresses("dst", values)) == expected


def test_gc_keeps_manager_working() -> None:
    bdd = BDD(nodes=1 << 12, cache=1 << 10, threads=1)
    bdd.range("port", 80, 443)
    assert bdd.gc() >= 0
    assert bdd.range("port", 80, 443) == bdd.range("port", 80, 443)


def test_defaults_match_cli() -> None:
    """A bare manager uses the shared defaults, the ones the CLI shows."""
    bdd = BDD()
    assert (bdd.nodes, bdd.cache, bdd.threads) == (1 << 26, 1 << 20, 1)


def test_identity_is_equality() -> None:
    """A manager is hashable and equal only to itself, as combining sets assumes."""
    one, two = BDD(nodes=1 << 12, cache=1 << 10), BDD(nodes=1 << 12, cache=1 << 10)
    assert one == one
    assert one != two
    assert len({one, two, one}) == 2
