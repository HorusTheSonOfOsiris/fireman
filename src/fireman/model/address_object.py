"""Address object models."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from fireman.model.types import IPValueT, NameT
from fireman.util.validators import MAX_MEMBERS


class AddressObject(BaseModel):
    """A named group of IPv4 addresses and networks.

    Instances are immutable and hashable, and unknown fields are rejected.

    Attributes:
        name: Name of the object, 1 to 1024 characters with no leading or
            trailing whitespace.
        values: 1 to 512 IPv4 addresses or networks, as ``ipaddress``
            objects or strings. Networks must not have host bits set:
            ``10.0.0.0/24`` is valid, ``10.0.0.1/24`` is rejected. IPv6 is
            rejected.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: NameT
    values: Annotated[tuple[IPValueT, ...], Field(min_length=1, max_length=MAX_MEMBERS)]
