"""Where names are used: a BDD-free index over a validated inventory."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Mapping
from functools import cached_property
from typing import Literal

import structlog
from pydantic import BaseModel, ConfigDict
from pydantic.dataclasses import dataclass

from fireman.model.address_object import AddressObject
from fireman.model.catalog import GroupRef, RuleRef
from fireman.model.fqdn_object import FqdnObject
from fireman.model.group import AddressGroup, GroupT
from fireman.model.inventory import Inventory, Objects
from fireman.model.rule import Rule
from fireman.model.service_object import ServiceObject
from fireman.util.validators import ANY

logger = structlog.get_logger()

type ScopeT = str | None
"""A firewall's name, or ``None`` for the global scope."""

type ObjectT = AddressObject | FqdnObject | ServiceObject | GroupT
"""Any named object a rule or group can use."""

type NodeT = tuple[ScopeT, str]
"""An object's ``(scope, name)``."""


class GroupUse(BaseModel):
    """A group that uses a name.

    Attributes:
        scope: Firewall defining the group, ``None`` for global.
        name: Group name.
        via: Group it reached the name through, ``None`` if it uses it directly.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    scope: ScopeT
    name: str
    via: str | None = None


class RuleUse(BaseModel):
    """A rule that uses a name.

    Attributes:
        firewall: Firewall the rule belongs to.
        policy: Policy the rule belongs to.
        order_id: ``order_id`` of the rule.
        name: Rule name, ``None`` if it has none.
        via: Group it reached the name through, ``None`` if it uses it directly.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    firewall: str
    policy: str
    order_id: int
    name: str | None = None
    via: str | None = None


class NameUsage(BaseModel):
    """Everything that uses one name, directly or through groups.

    Attributes:
        scope: Scope that defines the name, ``None`` for global.
        name: The name.
        kind: ``address`` or ``service``.
        groups: Groups using it, sorted by scope and name.
        rules: Rules using it, sorted by firewall, policy and ``order_id``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    scope: ScopeT
    name: str
    kind: Literal["address", "service"]
    groups: tuple[GroupUse, ...]
    rules: tuple[RuleUse, ...]


@dataclass(frozen=True, config=ConfigDict(extra="forbid"))
class Usage:
    """Name resolution and usage of a validated inventory. Trusts the inventory, runs no BDD.

    A firewall sees its own objects first, then global ones; a global group
    only sees global objects. ``ANY`` is never a name.

    Attributes:
        inventory: The inventory names are looked up in.
    """

    inventory: Inventory

    @cached_property
    def defined(self) -> dict[ScopeT, dict[str, ObjectT]]:
        """Objects and groups by name, global under ``None``, then each firewall."""
        scopes: dict[ScopeT, dict[str, ObjectT]] = {None: self._index(self.inventory.objects)}
        for firewall in self.inventory.firewalls:
            scopes[firewall.name] = self._index(firewall.objects)
        return scopes

    def _index(self, objects: Objects) -> dict[str, ObjectT]:
        """Objects and groups of one scope by name."""
        return {o.name: o for o in (*objects.addresses, *objects.fqdns, *objects.services, *objects.groups)}

    def owner(self, scope: ScopeT, name: str) -> ScopeT:
        """Find the scope that defines a name.

        Args:
            scope: Firewall to look from, ``None`` for global.
            name: Object or group name. It is not checked to exist.

        Returns:
            ``scope`` itself if it defines ``name``, else ``None`` for global.

        Raises:
            KeyError: If ``scope`` is not a known firewall.
        """
        return scope if name in self.defined[scope] else None

    @cached_property
    def by_group(self) -> Mapping[NodeT, frozenset[GroupRef]]:
        """Groups that name each ``(defining scope, name)`` in an include or exclude."""
        found: dict[NodeT, set[GroupRef]] = defaultdict(set)
        for scope, objects in self.defined.items():
            for obj in objects.values():
                if isinstance(obj, AddressObject | FqdnObject | ServiceObject):
                    continue
                for name in (*obj.include, *obj.exclude):
                    if name != ANY:
                        found[self.owner(scope, name), name].add(GroupRef(scope, obj.name))
        return {node: frozenset(refs) for node, refs in found.items()}

    @cached_property
    def by_rule(self) -> Mapping[NodeT, frozenset[RuleRef]]:
        """Rules that name each ``(defining scope, name)`` in sources, destinations or services."""
        found: dict[NodeT, set[RuleRef]] = defaultdict(set)
        for firewall in self.inventory.firewalls:
            for policy in firewall.policies:
                for rule in policy.rules:
                    ref = RuleRef(firewall.name, policy.name, rule.order_id)
                    for name in (*rule.sources, *rule.destinations, *rule.services):
                        # Literals and entries are not names; only defined names count.
                        if isinstance(name, str) and (
                            name in self.defined[firewall.name] or name in self.defined[None]
                        ):
                            found[self.owner(firewall.name, name), name].add(ref)
        return {node: frozenset(refs) for node, refs in found.items()}

    @cached_property
    def _rules(self) -> dict[RuleRef, Rule]:
        """Every rule by its reference."""
        return {
            RuleRef(fw.name, policy.name, rule.order_id): rule
            for fw in self.inventory.firewalls
            for policy in fw.policies
            for rule in policy.rules
        }

    def of(self, scope: ScopeT, name: str) -> NameUsage:
        """Groups and rules that use ``name`` as seen from ``scope``, directly or through groups.

        Each hit keeps the nearest group it reached the name through.

        Args:
            scope: Firewall to look from, ``None`` for global.
            name: Object or group name.

        Returns:
            The uses, sorted, with the scope that defines the name.

        Raises:
            KeyError: If ``scope`` is not a known firewall or no object has that name.
        """
        if scope not in self.defined:
            raise KeyError(f"unknown firewall {scope!r}")
        owner = self.owner(scope, name)
        obj = self.defined[owner].get(name)
        if obj is None:
            raise KeyError(f"unknown name {name!r}")

        groups: dict[GroupRef, str | None] = {}
        rules: dict[RuleRef, str | None] = {}
        seen = {(owner, name)}
        queue: deque[tuple[NodeT, str | None]] = deque([((owner, name), None)])
        while queue:
            node, via = queue.popleft()
            for rule_ref in self.by_rule.get(node, ()):
                rules.setdefault(rule_ref, via)
            for group_ref in self.by_group.get(node, ()):
                groups.setdefault(group_ref, via)
                child = (group_ref.scope, group_ref.name)
                if child not in seen:
                    seen.add(child)
                    queue.append((child, group_ref.name))
        usage = NameUsage(
            scope=owner,
            name=name,
            kind="address" if isinstance(obj, AddressObject | FqdnObject | AddressGroup) else "service",
            groups=tuple(
                GroupUse(scope=ref.scope, name=ref.name, via=via)
                for ref, via in sorted(groups.items(), key=lambda kv: (kv[0].scope or "", kv[0].name))
            ),
            rules=tuple(
                RuleUse(
                    firewall=ref.firewall,
                    policy=ref.policy,
                    order_id=ref.order_id,
                    name=self._rules[ref].name,
                    via=via,
                )
                for ref, via in sorted(rules.items())
            ),
        )
        logger.debug(
            "resolved name usage", scope=scope, owner=owner, name=name, groups=len(usage.groups), rules=len(usage.rules)
        )
        return usage
