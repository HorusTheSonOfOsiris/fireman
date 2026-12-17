"""Rule model."""

from typing import Annotated, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictBool, StrictStr, model_validator

from fireman.model.service_object import ServiceRefT
from fireman.model.types import ActionT, NameT, OrderIdT, RuleRefsT
from fireman.util.validators import MAX_MEMBERS, not_negated_any, unique_validator


class Rule(BaseModel):
    """A firewall rule, matched in ``order_id`` order.

    ``sources`` and ``destinations`` hold names of address objects or groups, or
    address literals such as ``10.0.0.0/24``. ``services`` holds service names
    or entries such as ``{"protocol": 6, "ports": [443, 443]}``. Each list
    matches the union of its items; a name wins over a literal that looks the
    same. The reserved name
    :data:`~fireman.util.validators.ANY` matches everything, so a list
    containing it matches everything even if it also names other objects.
    Such lists are stored as written; the redundant names are reported by
    analysis, not rejected here. Whether names exist and have the right kind
    (and whether other strings are valid literals) is checked where all objects
    are known. Instances are immutable and
    hashable, and unknown fields are rejected.

    Attributes:
        order_id: Position of the rule in its policy, 0 or more; lower is
            matched first.
        name: Name of the rule, if the firewall has one. Defaults to none.
        action: ``"accept"`` or ``"deny"``.
        description: Free text, up to 1024 characters. Defaults to empty.
        sources: Address names or literals, may include ``ANY``.
        destinations: Address names or literals, may include ``ANY``.
        services: Service names or entries, may include ``ANY``.
        source_negate: Match every source except ``sources``.
        destination_negate: Match every destination except ``destinations``.
        service_negate: Match every service except ``services``.

    Negating a list that contains ``ANY`` would match nothing, so it is rejected.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    order_id: OrderIdT
    name: NameT | None = None
    action: ActionT
    description: Annotated[StrictStr, Field(max_length=1024)] = ""
    sources: RuleRefsT
    destinations: RuleRefsT
    services: Annotated[
        tuple[ServiceRefT, ...], Field(min_length=1, max_length=MAX_MEMBERS), AfterValidator(unique_validator)
    ]
    source_negate: StrictBool = False
    destination_negate: StrictBool = False
    service_negate: StrictBool = False

    @property
    def label(self) -> str:
        """The rule's name in messages, ``'name' (order_id 10)``, or ``(order_id 10)`` without a name."""
        order = f"(order_id {self.order_id})"
        return f"{self.name!r} {order}" if self.name is not None else order

    @model_validator(mode="after")
    def _no_negated_any(self) -> Self:
        """Reject negating a reference list that contains ``ANY``."""
        not_negated_any(self.sources, self.source_negate, "sources")
        not_negated_any(self.destinations, self.destination_negate, "destinations")
        not_negated_any(self.services, self.service_negate, "services")
        return self
