"""Service object model."""

from typing import Annotated, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Discriminator, Field, StrictInt, Tag, model_validator

from fireman.model.types import IcmpValueT, NameT, PortRangeT
from fireman.util.validators import (
    MAX_MEMBERS,
    icmp_code_needs_type,
    icmp_protocol_validator,
    other_protocol_validator,
    port_protocol_validator,
    service_kind,
)


class PortEntry(BaseModel):
    """A port-based protocol (TCP, UDP, DCCP or SCTP) with a port range.

    Attributes:
        protocol: 6 (TCP), 17 (UDP), 33 (DCCP) or 132 (SCTP).
        ports: Inclusive ``(low, high)`` destination port range, each 0 to
            65535. A single port is ``(80, 80)``.
        source_ports: Source port range, written like ``ports``. ``None``
            matches every source port.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    protocol: Annotated[StrictInt, AfterValidator(port_protocol_validator)]
    ports: PortRangeT
    source_ports: PortRangeT | None = None


class IcmpEntry(BaseModel):
    """ICMP traffic, optionally of one type and code.

    A code needs a type: a code on its own is rejected.

    Attributes:
        protocol: Always 1 (ICMP).
        icmp_type: ICMP type, 0 to 255 (e.g. 8 is echo request). ``None``
            matches every type.
        icmp_code: ICMP code, 0 to 255. ``None`` matches every code of
            ``icmp_type``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    protocol: Annotated[StrictInt, AfterValidator(icmp_protocol_validator)]
    icmp_type: IcmpValueT | None = None
    icmp_code: IcmpValueT | None = None

    @model_validator(mode="after")
    def _check_code_has_type(self) -> Self:
        """Reject a code given without a type."""
        icmp_code_needs_type(self.icmp_type, self.icmp_code)
        return self


class ProtocolEntry(BaseModel):
    """Any other IP protocol, matched by number alone (e.g. 47 for GRE).

    Attributes:
        protocol: IANA protocol number, 0 to 255, excluding the port
            protocols and ICMP, which have their own entry types, and
            IPv6-only protocols (43, 44, 58, 59, 60, 135, 140).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    protocol: Annotated[StrictInt, AfterValidator(other_protocol_validator)]


type ServiceEntryT = Annotated[
    Annotated[PortEntry, Tag("port")] | Annotated[IcmpEntry, Tag("icmp")] | Annotated[ProtocolEntry, Tag("protocol")],
    Discriminator(service_kind),
]
"""A service entry; the entry type is chosen from its ``protocol``."""


def _service_ref_kind(value: object) -> str:
    """Tell a service name from an entry: strings are names, anything else is an entry."""
    return "name" if isinstance(value, str) else "entry"


type ServiceRefT = Annotated[
    Annotated[NameT, Tag("name")] | Annotated[ServiceEntryT, Tag("entry")],
    Discriminator(_service_ref_kind),
]
"""A service name (or ``ANY``), or a service entry written like ``ServiceObject.entries`` items."""


class ServiceObject(BaseModel):
    """A named group of service entries.

    Instances are immutable and hashable, and unknown fields are rejected.

    Attributes:
        name: Name of the object, 1 to 1024 characters with no leading or
            trailing whitespace.
        entries: 1 to 512 entries. Each is a :class:`PortEntry`,
            :class:`IcmpEntry` or :class:`ProtocolEntry`, chosen by its
            ``protocol``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: NameT
    entries: Annotated[tuple[ServiceEntryT, ...], Field(min_length=1, max_length=MAX_MEMBERS)]
