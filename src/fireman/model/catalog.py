"""Catalog model."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import fields
from types import MappingProxyType
from typing import NamedTuple

from oxidd.bdd import BDDFunction
from pydantic import ConfigDict
from pydantic.dataclasses import dataclass

from fireman.model.address_object import AddressObject
from fireman.model.fqdn_object import FqdnObject
from fireman.model.group import GroupT
from fireman.model.service_object import ServiceObject
from fireman.model.traffic_set import TrafficSet


class GroupRef(NamedTuple):
    """A group that references an object.

    Attributes:
        scope: Firewall name that defines the group, ``None`` for a global group.
        name: Name of the group.
    """

    scope: str | None
    name: str


class RuleRef(NamedTuple):
    """A rule that references an object.

    Attributes:
        firewall: Firewall the rule belongs to.
        policy: Policy the rule belongs to.
        order_id: ``order_id`` of the rule in that policy.
    """

    firewall: str
    policy: str
    order_id: int


@dataclass(frozen=True, eq=False, config=ConfigDict(arbitrary_types_allowed=True, extra="forbid"))
class Catalog:
    """The objects of one scope (global or one firewall), with their traffic sets and uses.

    A use counts for the definition the name resolves to, so a global object
    lists every firewall that uses it, and an override takes over its
    firewall's uses.

    The catalog is read-only: fields cannot be reassigned, and each mapping
    is stored as a read-only view of a copy of the input. Mappings are not
    hashable, so catalogs compare and hash by identity.

    Attributes:
        objects: Address, FQDN and service objects and groups defined in this scope, by name.
        sets: Traffic set of each object or group, by name.
        by_set: Names in this scope that share each traffic set, in definition order.
        used_by_group: Groups that reference each name; only used names appear.
        used_by_rule: Rules that reference each name; only used names appear.
    """

    objects: Mapping[str, AddressObject | FqdnObject | ServiceObject | GroupT]
    sets: Mapping[str, TrafficSet]
    by_set: Mapping[BDDFunction, tuple[str, ...]]
    used_by_group: Mapping[str, frozenset[GroupRef]]
    used_by_rule: Mapping[str, frozenset[RuleRef]]

    def __post_init__(self) -> None:
        """Replace each mapping with a read-only view of a copy, so the caller's dict cannot change it."""
        for field in fields(self):
            object.__setattr__(self, field.name, MappingProxyType(dict(getattr(self, field.name))))
