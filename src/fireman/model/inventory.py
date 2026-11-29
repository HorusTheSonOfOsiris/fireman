"""Inventory model: global objects, firewalls, their overrides and policies."""

from collections.abc import Iterable, Mapping
from functools import cached_property
from types import MappingProxyType
from typing import Self

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator, model_validator

from fireman.model.address_object import AddressObject
from fireman.model.errors import InventoryError, Issue
from fireman.model.fqdn_object import FqdnObject
from fireman.model.group import GroupT
from fireman.model.policy import Policy
from fireman.model.service_object import ServiceObject
from fireman.model.types import ADDRESS_LITERAL, NameT
from fireman.util.validators import ANY, GLOBAL, acyclic_validator, duplicates


def _check_refs(
    kinds: Mapping[str, str], owner: str, field: str, names: Iterable[str], kind: str, *, literals: bool = False
) -> list[str]:
    """Check each name exists in ``kinds`` with ``kind``; ``ANY`` is skipped.

    With ``literals``, an unknown string is fine if it is a valid address literal.
    """
    problems: list[str] = []
    for name in names:
        if name == ANY:
            continue
        if name not in kinds:
            if not literals:
                problems.append(f"{owner} {field}: unknown {kind} name {name!r}")
                continue
            try:
                ADDRESS_LITERAL.validate_python(name)
            except ValidationError:
                problems.append(f"{owner} {field}: unknown {kind} name or invalid {kind} {name!r}")
        elif kinds[name] != kind:
            problems.append(f"{owner} {field}: {name!r} is {kinds[name]}, expected {kind}")
    return problems


class Objects(BaseModel):
    """A set of address objects, FQDN objects, service objects and groups.

    Names are unique across all four lists, and none is ``ANY``.
    Instances are immutable and hashable, and unknown fields are rejected.

    Attributes:
        addresses: Address objects.
        fqdns: FQDN objects; they act as address objects.
        services: Service objects.
        groups: Address and service groups.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    addresses: tuple[AddressObject, ...] = ()
    fqdns: tuple[FqdnObject, ...] = ()
    services: tuple[ServiceObject, ...] = ()
    groups: tuple[GroupT, ...] = ()

    @model_validator(mode="after")
    def _check_names(self) -> Self:
        """Reject duplicate names and the reserved name ``ANY``."""
        names = [
            *(a.name for a in self.addresses),
            *(f.name for f in self.fqdns),
            *(s.name for s in self.services),
            *(g.name for g in self.groups),
        ]
        problems = [f"duplicate name {name!r}" for name in duplicates(names)]
        if ANY in names:
            problems.append(f"name {ANY!r} is reserved")
        if problems:
            raise ValueError("\n".join(problems))
        return self

    @cached_property
    def kinds(self) -> Mapping[str, str]:
        """Read-only map of each object and group name to ``"address"`` or ``"service"``."""
        return MappingProxyType(
            {
                **{a.name: "address" for a in self.addresses},
                **{f.name: "address" for f in self.fqdns},
                **{s.name: "service" for s in self.services},
                **{g.name: g.kind for g in self.groups},
            }
        )

    def group_problems(self, kinds: Mapping[str, str]) -> list[str]:
        """Check groups reference only existing names of their own kind, resolved in ``kinds``.

        Args:
            kinds: Kind of every name visible in this scope.

        Returns:
            One message per problem.
        """
        problems: list[str] = []
        for group in self.groups:
            owner = f"{group.kind} group {group.name!r}"
            problems += _check_refs(kinds, owner, "include", group.include, group.kind)
            problems += _check_refs(kinds, owner, "exclude", group.exclude, group.kind)
        return problems

    def cycle_problems(self) -> list[str]:
        """Check the groups form no cycles and nest at most ``MAX_GROUP_DEPTH`` deep.

        Both ``include`` and ``exclude`` count. Only names defined here are
        edges: a name that points at the global scope can never point back.

        Returns:
            One message if a cycle or a too deep chain exists, else none.
        """
        # The depth limit is per scope, so a firewall chain ending in a global
        # chain can reach twice the limit; the compiler still copes with that.
        defined = {g.name for g in self.groups}
        graph = {g.name: {n for n in (*g.include, *g.exclude) if n in defined} for g in self.groups}
        try:
            acyclic_validator(graph)
        except ValueError as error:
            return [str(error)]
        return []


class Firewall(BaseModel):
    """A firewall: its own objects, which override global ones by name, and its policies.

    Policy names must be unique, and ``global`` is reserved for the global
    scope. Instances are immutable and hashable, and unknown fields are rejected.

    Attributes:
        name: Name of the firewall.
        objects: Objects that override global ones of the same name.
        policies: Policies of this firewall.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: NameT
    objects: Objects = Objects()
    policies: tuple[Policy, ...] = ()

    @field_validator("name")
    @classmethod
    def _not_global(cls, name: str) -> str:
        """Reject ``global``, which would read like the global scope in problems."""
        if name == GLOBAL:
            raise ValueError(f"firewall name {GLOBAL!r} is reserved")
        return name

    @model_validator(mode="after")
    def _check_policies(self) -> Self:
        """Reject duplicate policy names."""
        problems = [f"duplicate policy name {name!r}" for name in duplicates(p.name for p in self.policies)]
        if problems:
            raise ValueError("\n".join(problems))
        return self

    def rule_problems(self, kinds: Mapping[str, str]) -> list[tuple[str, str]]:
        """Check rules use address names or literals in sources and destinations, service names or entries in services.

        Args:
            kinds: Kind of every name visible to this firewall.

        Returns:
            A ``(policy name, message)`` pair per problem.
        """
        problems: list[tuple[str, str]] = []
        for policy in self.policies:
            for rule in policy.rules:
                owner = f"rule {rule.label}"
                found = _check_refs(kinds, owner, "sources", rule.sources, "address", literals=True)
                found += _check_refs(kinds, owner, "destinations", rule.destinations, "address", literals=True)
                found += _check_refs(
                    kinds,
                    owner,
                    "services",
                    (s for s in rule.services if isinstance(s, str)),
                    "service",
                )
                problems += [(policy.name, message) for message in found]
        return problems


class Inventory(BaseModel):
    """Everything in one place: global objects and the firewalls that use them.

    A name used in a firewall resolves to that firewall's own object first,
    else the global one. A global group only sees global objects, so a
    firewall override never changes it. Checks what a single model cannot
    and reports every problem together, one per line: unique firewall names,
    unknown names and wrong kinds in rules and groups, overrides that change
    a name's kind, and group cycles and nesting depth per scope.

    Attributes:
        objects: Global objects.
        firewalls: Firewalls, each with its own overrides and policies.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    objects: Objects = Objects()
    firewalls: tuple[Firewall, ...] = ()

    @model_validator(mode="after")
    def _check_inventory(self) -> Self:
        """Collect every cross-object problem and raise them as one error."""
        global_kinds = self.objects.kinds
        issues = [
            Issue(None, "", f"duplicate firewall name {name!r}") for name in duplicates(f.name for f in self.firewalls)
        ]
        issues += [Issue(GLOBAL, GLOBAL, msg) for msg in self.objects.group_problems(global_kinds)]
        issues += [Issue(GLOBAL, GLOBAL, msg) for msg in self.objects.cycle_problems()]
        for firewall in self.firewalls:
            own = firewall.objects.kinds
            kinds = {**global_kinds, **own}
            where = f"firewall {firewall.name!r}"
            issues += [
                Issue(firewall.name, where, f"overrides {name!r} ({global_kinds[name]}) with {kind}")
                for name, kind in own.items()
                if global_kinds.get(name, kind) != kind
            ]
            issues += [Issue(firewall.name, where, msg) for msg in firewall.objects.group_problems(kinds)]
            issues += [
                Issue(f"{firewall.name}/{policy}", f"{where} policy {policy!r}", msg)
                for policy, msg in firewall.rule_problems(kinds)
            ]
            issues += [Issue(firewall.name, where, msg) for msg in firewall.objects.cycle_problems()]
        if issues:
            raise InventoryError(issues)
        return self
