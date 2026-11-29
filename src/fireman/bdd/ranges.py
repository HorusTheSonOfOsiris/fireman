"""Integer range helpers shared by the BDD modules."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable

type RangeT = tuple[int, int]
"""Inclusive ``(start, end)`` integer range."""


def span(lo: int, hi: int) -> str:
    """Format a range as ``"lo-hi"``, or just ``"lo"`` for a single value.

    Args:
        lo: First value of the range.
        hi: Last value of the range.

    Returns:
        The formatted range.
    """
    return str(lo) if lo == hi else f"{lo}-{hi}"


def merge_ranges(ranges: Iterable[RangeT]) -> list[RangeT]:
    """Sort ranges and join those that overlap or touch.

    Args:
        ranges: Inclusive ranges in any order.

    Returns:
        Sorted, non-overlapping, non-adjacent ranges covering the same values.
    """
    merged: list[RangeT] = []
    for lo, hi in sorted(ranges):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged
