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
    """Turn a function returning resources into one that returns a ``Source``."""

    @functools.wraps(f)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> Source:
        return Source(tuple(f(*args, **kwargs)))

    return wrapper
