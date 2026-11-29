"""One thing wrong with the input."""

from __future__ import annotations

from typing import override

from pydantic import BaseModel, ConfigDict


class Problem(BaseModel):
    """One thing wrong with the input.

    Attributes:
        resource: A resource name, a file path, or ``"inventory"``.
        index: Item position within its resource, or ``None`` if not tied to one item.
        loc: Field path, as in pydantic's ``errors()``.
        message: What went wrong.
        scope: Where the resource lives (``edge/inbound``), or ``None`` for file-level problems.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    resource: str
    index: int | None
    loc: tuple[str | int, ...] = ()
    message: str
    scope: str | None = None

    @override
    def __str__(self) -> str:
        """Format an item problem as ``edge/inbound/rules[3].sources.0: message``.

        File-level and inventory problems (no index) read ``bad.yaml: firewalls.0.name: message``.
        """
        loc = ".".join(str(part) for part in self.loc)
        if self.index is None:
            where = f"{self.resource}: {loc}" if loc else self.resource
        else:
            where = f"{self.resource}[{self.index}]" + (f".{loc}" if loc else "")
        if self.scope is not None:
            where = f"{self.scope}/{where}"
        return f"{where}: {self.message}"
