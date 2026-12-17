"""Sources: groups of resources."""

from __future__ import annotations

import functools
from collections.abc import Callable, Iterable
from pathlib import Path

from pydantic import ConfigDict
from pydantic.dataclasses import dataclass

from fireman.load.resource import Resource


@dataclass(frozen=True, config=ConfigDict(arbitrary_types_allowed=True, extra="forbid"))
class Source:
    """Resources that belong together. Several may share a name; all are kept, in order.

    Attributes:
        resources: The resources of this source.
    """

    resources: tuple[Resource, ...]

    @property
    def paths(self) -> tuple[Path, ...]:
        """Every file its resources read, each once."""
        return tuple(dict.fromkeys(p for r in self.resources for p in r.paths))


def source[**P](f: Callable[P, Iterable[Resource]]) -> Callable[P, Source]:
    """Turn a function returning resources into one that returns a ``Source``.

    Args:
        f: Returns or yields the resources.

    Returns:
        A function with the same parameters that gives a ``Source``.

    Example:
        >>> from fireman import resource, source
        >>> @resource("addresses")
        ... def servers():
        ...     yield {"name": "web", "values": ["192.0.2.10"]}
        >>> @source
        ... def estate():
        ...     yield servers()
        >>> [r.name for r in estate().resources]
        ['addresses']
    """

    @functools.wraps(f)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> Source:
        return Source(tuple(f(*args, **kwargs)))

    return wrapper
