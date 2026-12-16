"""Field types shared across models."""

from ipaddress import IPv4Address, IPv4Network
from typing import Annotated, Literal, cast

from pydantic import (
    AfterValidator,
    Discriminator,
    Field,
    StrictInt,
    StrictStr,
    StringConstraints,
    Tag,
    TypeAdapter,
    ValidatorFunctionWrapHandler,
    WrapValidator,
)

from fireman.util.validators import (
    MAX_MEMBERS,
    fqdn_validator,
    icmp_value_validator,
    ip_kind,
    name_validator,
    port_validator,
    unique_validator,
)

type NameT = Annotated[StrictStr, StringConstraints(min_length=1, max_length=1024), AfterValidator(name_validator)]
"""Object name: 1 to 1024 characters, no leading/trailing whitespace or line breaks."""

type ActionT = Literal["accept", "deny"]
"""Rule action."""

type DefaultActionT = Literal["accept", "deny", "unknown"]
"""What a policy does with traffic no rule matches; ``unknown`` leaves it undecided."""

type OrderIdT = Annotated[StrictInt, Field(ge=0)]
"""A rule's ``order_id``: an integer, 0 or more."""

type RuleRefsT = Annotated[
    tuple[NameT, ...], Field(min_length=1, max_length=MAX_MEMBERS), AfterValidator(unique_validator)
]
"""1 to 512 unique names or address literals, which may include :data:`~fireman.util.validators.ANY`."""

type PortRangeT = Annotated[tuple[StrictInt, StrictInt], AfterValidator(port_validator)]
"""Inclusive ``(low, high)`` port range, each 0 to 65535."""

type IcmpValueT = Annotated[StrictInt, AfterValidator(icmp_value_validator)]
"""ICMP type or code, 0 to 255."""


def _cidr_as_written(value: object, handler: ValidatorFunctionWrapHandler) -> IPv4Network:
    """Accept a network string only in CIDR form, as ``ipaddress`` would print it.

    ``IPv4Network`` also takes netmasks, hostmasks and zero-padded prefixes and
    rewrites them, so ``10.0.0.0/255.0.0.0`` would quietly become ``10.0.0.0/8``.
    ``IPv4Network`` instances pass untouched.

    Args:
        value: Raw input value.
        handler: Pydantic's own network validation.

    Returns:
        The parsed network.

    Raises:
        ValueError: If a string parses but is not written in CIDR form.
    """
    network = cast("IPv4Network", handler(value))
    if isinstance(value, str) and str(network) != value:
        msg = f"{value!r} is not in CIDR form; write {str(network)!r}"
        raise ValueError(msg)
    return network


type IPValueT = Annotated[
    Annotated[IPv4Address, Tag("address")] | Annotated[IPv4Network, WrapValidator(_cidr_as_written), Tag("network")],
    Discriminator(ip_kind),
]
"""An IPv4 address or network. IPv6 is not supported."""

type FqdnT = Annotated[StrictStr, AfterValidator(fqdn_validator)]
"""A fully qualified domain name, kept as written."""

ADDRESS_LITERAL = TypeAdapter(IPValueT)
"""Validates address literals exactly like ``AddressObject.values`` items."""
