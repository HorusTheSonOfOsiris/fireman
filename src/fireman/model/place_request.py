"""Place request model."""

from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from fireman.model.service_object import ServiceRefT
from fireman.model.types import ActionT, NameT, RuleRefsT
from fireman.util.validators import MAX_MEMBERS, unique_validator


class PlaceRequest(BaseModel):
    """A request to give some traffic an action in a policy.

    Sources and destinations are names, ``ANY`` or address literals such as
    ``10.0.0.0/24``. Services are names, ``ANY`` or entries such as
    ``{"protocol": 6, "ports": [443, 443]}``. Nothing is resolved here: that needs
    the inventory. Instances are immutable and hashable, and unknown fields are rejected.

    Attributes:
        name: Optional label for the request.
        action: ``"accept"`` or ``"deny"``; ``None`` leaves it to the caller's default.
        sources: 1 to 512 unique source values.
        destinations: 1 to 512 unique destination values.
        services: 1 to 512 unique service names or entries.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: NameT | None = None
    action: ActionT | None = None
    sources: RuleRefsT
    destinations: RuleRefsT
    services: Annotated[
        tuple[ServiceRefT, ...], Field(min_length=1, max_length=MAX_MEMBERS), AfterValidator(unique_validator)
    ]
