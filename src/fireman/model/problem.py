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
        order_id: The rule's ``order_id``, if the problem is in a rule with a valid one.
        name: Name of the rule or object, if it has a valid one.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    resource: str
    index: int | None
    loc: tuple[str | int, ...] = ()
    message: str
    scope: str | None = None
    order_id: int | None = None
    name: str | None = None

    @override
    def __str__(self) -> str:
        """Format an item problem as ``edge/inbound/addresses[3].values.0: message``.

        A rule with a known ``name`` or ``order_id`` is named by them instead, and its position
        goes last when it is known: ``edge/inbound rule 'web' (order_id 10) sources.0: message [rules[3]]``.
        A cross-check problem has no position: ``edge/inbound rule 'web' (order_id 10) sources: message``.
        File-level and inventory problems (no index) read ``bad.yaml: firewalls.0.name: message``.
        """
        loc = ".".join(str(part) for part in self.loc)
        if self.resource == "rules" and (self.name, self.order_id) != (None, None):
            words = [
                self.scope,
                "rule",
                None if self.name is None else repr(self.name),
                None if self.order_id is None else f"(order_id {self.order_id})",
                loc,
            ]
            text = f"{' '.join(filter(None, words))}: {self.message}"
            return text if self.index is None else f"{text} [rules[{self.index}]]"
        if self.index is None:
            where = f"{self.resource}: {loc}" if loc else self.resource
        else:
            where = f"{self.resource}[{self.index}]" + (f".{loc}" if loc else "")
        if self.scope is not None:
            where = f"{self.scope}/{where}"
        return f"{where}: {self.message}"
