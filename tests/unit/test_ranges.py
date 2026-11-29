"""Test the integer range helpers."""

import pytest

from fireman.bdd.ranges import merge_ranges, span

# span


@pytest.mark.parametrize(("lo", "hi", "expected"), [(5, 5, "5"), (0, 0, "0"), (1, 2, "1-2"), (0, 65535, "0-65535")])
def test_span(lo: int, hi: int, expected: str) -> None:
    """A single value prints alone, a range as lo-hi."""
    assert span(lo, hi) == expected


# merge_ranges


@pytest.mark.parametrize(
    ("ranges", "expected"),
    [
        ([], []),
        ([(5, 6), (1, 2)], [(1, 2), (5, 6)]),
        ([(1, 5), (3, 8)], [(1, 8)]),
        ([(1, 2), (3, 4)], [(1, 4)]),
        ([(1, 2), (4, 5)], [(1, 2), (4, 5)]),
        ([(1, 10), (3, 4)], [(1, 10)]),
        ([(3, 4), (1, 10), (20, 20), (11, 12)], [(1, 12), (20, 20)]),
    ],
    ids=["empty", "unsorted", "overlap", "touching", "gap", "contained", "mixed"],
)
def test_merge_ranges(ranges: list[tuple[int, int]], expected: list[tuple[int, int]]) -> None:
    """Ranges are sorted, and overlapping or touching ones are joined."""
    assert merge_ranges(ranges) == expected
