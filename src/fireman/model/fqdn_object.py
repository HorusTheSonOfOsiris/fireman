"""FQDN object model."""

from typing import Annotated

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from fireman.model.types import FqdnT, IPValueT, NameT
from fireman.util.validators import MAX_MEMBERS


class FqdnObject(BaseModel):
    """A named domain name with the addresses it resolved to.

    The addresses are a snapshot the firewall or user resolved: fireman never
    looks names up. Instances are immutable and hashable, and unknown fields
    are rejected.

    Attributes:
        name: Name of the object, used in rules and groups like an address object.
        fqdn: The domain name, kept as written.
        addresses: 1-512 IPv4 addresses or networks from the snapshot. Without
            one the name can't be analysed, so it is rejected.
        resolved_at: When the snapshot was taken, timezone-aware.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: NameT
    fqdn: FqdnT
    addresses: Annotated[tuple[IPValueT, ...], Field(min_length=1, max_length=MAX_MEMBERS)]
    resolved_at: AwareDatetime | None = None
