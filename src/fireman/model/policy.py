"""Policy model."""

from typing import Self

from pydantic import BaseModel, ConfigDict, model_validator

from fireman.model.rule import Rule
from fireman.model.types import DefaultActionT, NameT
from fireman.util.validators import duplicates


class Policy(BaseModel):
    """A named, ordered collection of rules.

    Rule ``order_id`` must be unique within the policy, and so must rule names (a rule may have none); every
    problem is collected and reported together, one per line. Names used by
    rules are checked in the inventory, where all objects are known.
    Instances are immutable and hashable, and unknown fields are rejected.

    Attributes:
        name: Name of the policy.
        rules: Rules, matched in ``order_id`` order. Defaults to none.
        default_action: What happens to traffic no rule matches: ``deny`` (the default), ``accept``,
            or ``unknown`` to leave it undecided.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: NameT
    rules: tuple[Rule, ...] = ()
    default_action: DefaultActionT = "deny"

    @model_validator(mode="after")
    def _check_rules(self) -> Self:
        """Reject duplicate rule ``order_id`` and names."""
        problems = [
            *(f"duplicate rule order_id {order_id}" for order_id in duplicates(r.order_id for r in self.rules)),
            *(f"duplicate rule name {name!r}" for name in duplicates(r.name for r in self.rules if r.name is not None)),
        ]
        if problems:
            raise ValueError("\n".join(problems))
        return self
