"""How reports name a rule."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class RuleId(BaseModel):
    """A rule as the firewall knows it, never as a position.

    Both ``None`` is the policy's default action.

    Attributes:
        order_id: The rule's ``order_id``; ``None`` for the default action.
        name: The rule's name; ``None`` if it has none.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    order_id: int | None = None
    name: str | None = None
