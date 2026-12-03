"""Group model."""

from typing import Annotated, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Discriminator, Field, model_validator

from fireman.model.types import NameT
from fireman.util.validators import MAX_MEMBERS, disjoint_validator, not_self_member, unique_validator


class _BaseGroup(BaseModel):
    """Fields shared by address and service groups.

    A group matches everything its ``include`` names match, minus everything
    its ``exclude`` names match. Instances are immutable and hashable, and
    unknown fields are rejected.

    Neither list may contain the group's own name, and no name may be in
    both lists. Whether names exist, have the right kind and form no longer
    cycles is checked where all objects are known, not here.

    Attributes:
        name: Name of the group.
        include: 1 to 512 unique names of objects or groups of the same kind.
        exclude: 0 to 512 unique names of objects or groups of the same kind,
            removed from what ``include`` matches. Defaults to none.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: NameT
    include: Annotated[tuple[NameT, ...], Field(min_length=1, max_length=MAX_MEMBERS), AfterValidator(unique_validator)]
    exclude: Annotated[
        tuple[NameT, ...], Field(default_factory=tuple, max_length=MAX_MEMBERS), AfterValidator(unique_validator)
    ]

    @model_validator(mode="after")
    def _check_references(self) -> Self:
        """Reject self-references and names that are both included and excluded."""
        not_self_member(self.name, self.include, "include")
        not_self_member(self.name, self.exclude, "exclude")
        disjoint_validator(self.include, self.exclude)
        return self


class AddressGroup(_BaseGroup):
    """A named group of address objects or address groups.

    Attributes:
        name: Name of the group.
        include: 1 to 512 unique address names it matches.
        exclude: 0 to 512 unique address names taken back out. Defaults to none.
        kind: Always ``"address"``.
    """

    kind: Literal["address"] = "address"


class ServiceGroup(_BaseGroup):
    """A named group of service objects or service groups.

    Attributes:
        name: Name of the group.
        include: 1 to 512 unique service names it matches.
        exclude: 0 to 512 unique service names taken back out. Defaults to none.
        kind: Always ``"service"``.
    """

    kind: Literal["service"] = "service"


type GroupT = Annotated[AddressGroup | ServiceGroup, Discriminator("kind")]
"""An address or service group; the type is chosen from ``kind``."""
