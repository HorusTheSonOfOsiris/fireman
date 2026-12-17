"""Compile an inventory into catalogs and one compiled policy per firewall policy."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import field
from functools import reduce
from types import MappingProxyType
from typing import Literal

import structlog
from oxidd.bdd import BDDFunction
from pydantic import ConfigDict, ValidationError
from pydantic.dataclasses import dataclass

from fireman import model as m
from fireman.bdd import BDD
from fireman.core.compiled import CompiledPolicy, TrafficRule
from fireman.model.catalog import Catalog
from fireman.model.types import ADDRESS_LITERAL
from fireman.model.usage import ObjectT, ScopeT
from fireman.util.validators import ANY, AnyT

type AxisT = Literal["src", "dst"]
"""Which side of a rule an address is on."""

logger = structlog.get_logger()


@dataclass(frozen=True, config=ConfigDict(arbitrary_types_allowed=True, extra="forbid"))
class _Resolver:
    """Turns names into traffic sets, remembering each answer. Trusts a validated inventory."""

    inventory: m.Inventory
    bdd: BDD
    usage: m.Usage = field(init=False)
    address_memo: dict[tuple[ScopeT, str, AxisT], m.TrafficSet] = field(default_factory=dict, init=False, repr=False)
    service_memo: dict[tuple[ScopeT, str], m.TrafficSet] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        """Index the inventory once."""
        object.__setattr__(self, "usage", m.Usage(self.inventory))

    @property
    def defined(self) -> dict[ScopeT, dict[str, ObjectT]]:
        """Objects and groups by name: global under ``None``, then each firewall."""
        return self.usage.defined

    def owner(self, scope: ScopeT, name: str) -> ScopeT:
        """Scope that defines ``name`` as seen from ``scope``: itself if it has it, else global."""
        return self.usage.owner(scope, name)

    def address(self, scope: ScopeT, name: str, axis: AxisT) -> m.TrafficSet:
        """Traffic of an address name seen from ``scope`` on ``axis``; the other axes stay free."""
        if name == ANY:
            return m.TrafficSet.everything(self.bdd)
        owner = self.owner(scope, name)
        key = (owner, name, axis)
        if key not in self.address_memo:
            obj = self.defined[owner][name]
            if isinstance(obj, m.AddressObject | m.FqdnObject):
                values = obj.values if isinstance(obj, m.AddressObject) else obj.addresses
                free: tuple[AnyT, ...] = (ANY,)
                src, dst = (values, free) if axis == "src" else (free, values)
                result = m.TrafficSet.from_blocks(self.bdd, src, dst, [ANY])
            elif isinstance(obj, m.AddressGroup):
                result = self._group(obj, lambda n: self.address(owner, n, axis))
            else:
                raise TypeError(f"{name!r} is not an address")
            self.address_memo[key] = result
        return self.address_memo[key]

    def service(self, scope: ScopeT, name: str) -> m.TrafficSet:
        """Traffic of a service name seen from ``scope``."""
        if name == ANY:
            return m.TrafficSet.everything(self.bdd)
        owner = self.owner(scope, name)
        key = (owner, name)
        if key not in self.service_memo:
            obj = self.defined[owner][name]
            if isinstance(obj, m.ServiceObject):
                result = m.TrafficSet.from_blocks(self.bdd, [ANY], [ANY], obj.entries)
            elif isinstance(obj, m.ServiceGroup):
                result = self._group(obj, lambda n: self.service(owner, n))
            else:
                raise TypeError(f"{name!r} is not a service")
            self.service_memo[key] = result
        return self.service_memo[key]

    def of_object(self, scope: ScopeT, name: str) -> m.TrafficSet:
        """Traffic set of an object or group defined in ``scope``: services as is, addresses on ``src``."""
        if isinstance(self.defined[scope][name], m.ServiceObject | m.ServiceGroup):
            return self.service(scope, name)
        return self.address(scope, name, "src")

    def traffic(self, firewall: str, rule: m.Rule) -> m.TrafficSet:
        """Traffic a rule of ``firewall`` matches: sources, destinations and services intersected.

        Values resolve like a request's: a visible name wins, else an address
        literal or a service entry. The inventory already checked them.
        """
        return (
            self._rule_list(rule.sources, rule.source_negate, lambda v: self._address_value(firewall, "src", v))
            & self._rule_list(
                rule.destinations, rule.destination_negate, lambda v: self._address_value(firewall, "dst", v)
            )
            & self._rule_list(rule.services, rule.service_negate, lambda v: self._service_value(firewall, v))
        )

    def _rule_list[T](self, values: Iterable[T], negate: bool, resolve: Callable[[T], m.TrafficSet]) -> m.TrafficSet:
        """Union of ``values`` (everything if ``ANY`` is among them), complemented when ``negate``."""
        values = tuple(values)
        everything = m.TrafficSet.everything(self.bdd)
        found = everything if ANY in values else self._union(map(resolve, values))
        return everything - found if negate else found

    def _union(self, sets: Iterable[m.TrafficSet]) -> m.TrafficSet:
        """Union of ``sets``, empty for none."""
        return reduce(m.TrafficSet.union, sets, m.TrafficSet.nothing(self.bdd))

    def _group(self, group: m.GroupT, resolve: Callable[[str], m.TrafficSet]) -> m.TrafficSet:
        """What ``include`` matches minus what ``exclude`` matches."""
        return self._union(map(resolve, group.include)) - self._union(map(resolve, group.exclude))

    def request_axis(
        self, firewall: str, label: str, axis: AxisT, values: Iterable[str], problems: list[str]
    ) -> m.TrafficSet:
        """Union of one address list; bad values are added to ``problems`` as ``label: message``, not raised."""
        found: list[m.TrafficSet] = []
        for value in values:
            try:
                found.append(self._address_value(firewall, axis, value))
            except ValueError as e:
                problems.append(f"{label}: {e}")
        return self._union(found)

    def request_services(self, firewall: str, values: Iterable[m.ServiceRefT], problems: list[str]) -> m.TrafficSet:
        """Union of the service list; bad values are added to ``problems`` as ``services: message``, not raised."""
        found: list[m.TrafficSet] = []
        for value in values:
            try:
                found.append(self._service_value(firewall, value))
            except ValueError as e:
                problems.append(f"services: {e}")
        return self._union(found)

    def _address_value(self, firewall: str, axis: AxisT, value: str) -> m.TrafficSet:
        """``ANY``, a visible address name, or an address literal."""
        if value == ANY:
            return m.TrafficSet.everything(self.bdd)
        obj = self.defined[self.owner(firewall, value)].get(value)
        if obj is not None:
            if isinstance(obj, m.ServiceObject | m.ServiceGroup):
                raise ValueError(f"{value!r} is service, expected address")
            return self.address(firewall, value, axis)
        try:
            net = ADDRESS_LITERAL.validate_python(value)
        except ValidationError as e:
            raise ValueError(f"unknown address name or invalid address {value!r}") from e
        free: tuple[AnyT, ...] = (ANY,)
        return m.TrafficSet.from_blocks(self.bdd, *(([net], free) if axis == "src" else (free, [net])), [ANY])

    def _service_value(self, firewall: str, value: m.ServiceRefT) -> m.TrafficSet:
        """``ANY``, a visible service name, or an entry."""
        if not isinstance(value, str):
            return m.TrafficSet.from_blocks(self.bdd, [ANY], [ANY], [value])
        if value == ANY:
            return m.TrafficSet.everything(self.bdd)
        obj = self.defined[self.owner(firewall, value)].get(value)
        if not isinstance(obj, m.ServiceObject | m.ServiceGroup):
            raise ValueError(f"{value!r} is address, expected service" if obj else f"unknown service name {value!r}")
        return self.service(firewall, value)


@dataclass(frozen=True, config=ConfigDict(arbitrary_types_allowed=True, extra="forbid"))
class CompiledInventory:
    """An inventory turned into catalogs and compiled policies.

    Mappings are stored as read-only views of copies. :meth:`request` resolves
    names through a private resolver, kept in the ``resolver`` field.

    Attributes:
        bdd: Manager every traffic set was built in.
        catalogs: Catalog per scope: ``None`` for global, else the firewall name.
        policies: Compiled policy by ``(firewall, policy)``.
        rules: Rules by ``(firewall, policy)``, sorted by ``order_id``, so
            ``rules[key][i]`` is the rule behind ``policies[key].states[i]``.
    """

    bdd: BDD
    catalogs: Mapping[ScopeT, Catalog]
    policies: Mapping[tuple[str, str], CompiledPolicy]
    rules: Mapping[tuple[str, str], tuple[m.Rule, ...]]
    resolver: _Resolver = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        """Replace each mapping with a read-only view of a copy."""
        object.__setattr__(self, "catalogs", MappingProxyType(dict(self.catalogs)))
        object.__setattr__(self, "policies", MappingProxyType(dict(self.policies)))
        object.__setattr__(self, "rules", MappingProxyType(dict(self.rules)))

    def request(
        self,
        firewall: str,
        sources: Iterable[str],
        destinations: Iterable[str],
        services: Iterable[m.ServiceRefT],
    ) -> m.TrafficSet:
        """Turn a request's values into one traffic set, ready for ``place``.

        Address values are ``ANY``, a name visible from ``firewall`` (its own
        objects first, then global ones) or an address or network literal,
        validated like ``AddressObject.values``; a name wins over a literal that
        looks the same. Service values are ``ANY``, a visible service name or a
        service entry. Each list is unioned, then the three are intersected.

        Args:
            firewall: Firewall whose names apply.
            sources: Source names or address literals.
            destinations: Destination names or address literals.
            services: Service names or entries.

        Returns:
            The requested traffic.

        Raises:
            KeyError: If ``firewall`` is unknown.
            ValueError: If any value is unknown or has the wrong kind. One line per
                problem, led by its field (``sources: ...``).
        """
        if firewall not in self.resolver.defined:
            raise KeyError(firewall)
        problems: list[str] = []
        src = self.resolver.request_axis(firewall, "sources", "src", sources, problems)
        dst = self.resolver.request_axis(firewall, "destinations", "dst", destinations, problems)
        svc = self.resolver.request_services(firewall, services, problems)
        if problems:
            raise ValueError("\n".join(problems))
        return src & dst & svc

    def path_request(
        self,
        firewalls: Iterable[str],
        sources: Iterable[str],
        destinations: Iterable[str],
        services: Iterable[m.ServiceRefT],
    ) -> m.TrafficSet:
        """Like :meth:`request`, for a request that crosses several firewalls.

        Each value must mean the same traffic on every firewall, since a firewall's own
        objects can give a name another meaning.

        Args:
            firewalls: Firewalls on the path; repeats are fine.
            sources: Source names or address literals.
            destinations: Destination names or address literals.
            services: Service names or entries.

        Returns:
            The requested traffic.

        Raises:
            KeyError: If a firewall is unknown.
            ValueError: If there are no firewalls, or any value is unknown, has the wrong kind or
                differs between firewalls. One line per problem, led by its field.
        """
        names = tuple(dict.fromkeys(firewalls))
        if not names:
            raise ValueError("a path needs at least one firewall")
        if unknown := [name for name in names if name not in self.resolver.defined]:
            raise KeyError(unknown[0])
        sources, destinations, services = tuple(sources), tuple(destinations), tuple(services)
        free = (ANY,)
        # Each value on its own, so a problem can name it.
        alone: list[tuple[str, m.ServiceRefT, tuple[Iterable[str], Iterable[str], Iterable[m.ServiceRefT]]]] = [
            *(("sources", value, ((value,), free, free)) for value in sources),
            *(("destinations", value, (free, (value,), free)) for value in destinations),
            *(("services", value, (free, free, (value,))) for value in services),
        ]
        problems: list[str] = []
        for label, value, lists in alone:
            found: dict[str, m.TrafficSet] = {}
            failed: dict[str, list[str]] = defaultdict(list)
            for name in names:
                try:
                    found[name] = self.request(name, *lists)
                except ValueError as exc:
                    failed[str(exc)].append(name)
            for message, where in failed.items():
                on = "" if len(where) == len(names) else f" on {', '.join(map(repr, where))}"
                problems.append(f"{message}{on}")
            first = next(iter(found), None)
            if first is not None and (differ := [name for name in found if found[name] != found[first]]):
                problems.append(f"{label}: {value!r} on {first!r} is not the same as on {', '.join(map(repr, differ))}")
        if problems:
            raise ValueError("\n".join(problems))
        return self.request(names[0], sources, destinations, services)

    def path_coverage(self, hops: Iterable[tuple[str, str]], rule: TrafficRule) -> m.PathCoverage:
        """Check whether a path of policies gives ``rule``'s traffic its action end to end.

        Every hop is checked against the whole request, even when an earlier one blocks it, so one
        answer shows everything in the way. Addresses are taken to stay the same along the path (no NAT).

        Args:
            hops: ``(firewall, policy)`` pairs in path order.
            rule: The request, built in :attr:`bdd`; see :meth:`path_request`.

        Returns:
            The answer for the path and for each hop.

        Raises:
            KeyError: If a hop is unknown.
            ValueError: If there are no hops.
        """
        path = [(key, self.policies[key]) for key in hops]
        if not path:
            raise ValueError("a path needs at least one hop")
        combine = m.TrafficSet.intersection if rule.action == "accept" else m.TrafficSet.union
        left = rule.traffic - reduce(combine, (policy.decided(rule.action) for _, policy in path))
        return m.PathCoverage(
            action=rule.action,
            covered=left.is_empty,
            hops=tuple(
                m.Hop(firewall=firewall, policy=name, coverage=policy.coverage(rule))
                for (firewall, name), policy in path
            ),
            left=left.rows,
        )


def compile_inventory(inventory: m.Inventory, bdd: BDD) -> CompiledInventory:
    """Resolve an inventory into catalogs and one compiled policy per firewall policy.

    The inventory is trusted: names, kinds and cycles were checked by
    :class:`~fireman.model.Inventory`. A firewall sees its own objects
    first, then global ones; a global group only sees global objects.

    Args:
        inventory: Validated inventory.
        bdd: Manager to build every traffic set in.

    Returns:
        Catalogs, compiled policies and the rules sorted by ``order_id``.
    """
    logger.info("compile start", firewalls=len(inventory.firewalls))
    resolver = _Resolver(inventory=inventory, bdd=bdd)
    policies: dict[tuple[str, str], CompiledPolicy] = {}
    rules: dict[tuple[str, str], tuple[m.Rule, ...]] = {}
    for firewall in inventory.firewalls:
        for policy in firewall.policies:
            key = (firewall.name, policy.name)
            rules[key] = tuple(sorted(policy.rules, key=lambda rule: rule.order_id))
            policies[key] = CompiledPolicy(
                bdd=bdd,
                rules=tuple(
                    TrafficRule(
                        r.action,
                        resolver.traffic(firewall.name, r),
                        m.RuleId(order_id=r.order_id, name=r.name),
                        negated=r.source_negate or r.destination_negate or r.service_negate,
                    )
                    for r in rules[key]
                ),
                default_action=policy.default_action,
            )
            logger.debug("compiled policy", firewall=firewall.name, policy=policy.name, rules=len(rules[key]))
    compiled = CompiledInventory(bdd, _catalogs(resolver), policies, rules, resolver)
    logger.info(
        "compile end",
        firewalls=len(inventory.firewalls),
        policies=len(policies),
        rules=sum(len(r) for r in rules.values()),
        objects=sum(len(objects) for objects in resolver.defined.values()),
    )
    return compiled


def _catalogs(resolver: _Resolver) -> dict[ScopeT, Catalog]:
    """One catalog per scope, with usage attributed to the definition each name resolves to."""
    catalogs: dict[ScopeT, Catalog] = {}
    for scope, objects in resolver.defined.items():
        sets = {name: resolver.of_object(scope, name) for name in objects}
        by_set: dict[BDDFunction, list[str]] = defaultdict(list)
        for name, traffic in sets.items():
            by_set[traffic.node].append(name)
        catalogs[scope] = Catalog(
            objects=objects,
            sets=sets,
            by_set={node: tuple(names) for node, names in by_set.items()},
            used_by_group={name: refs for (owner, name), refs in resolver.usage.by_group.items() if owner == scope},
            used_by_rule={name: refs for (owner, name), refs in resolver.usage.by_rule.items() if owner == scope},
        )
    return catalogs
