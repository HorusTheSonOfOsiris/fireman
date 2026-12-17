"""Run sources through validation and compilation."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from typing import TYPE_CHECKING, Any

import structlog
from pydantic import ConfigDict, TypeAdapter, ValidationError
from pydantic.dataclasses import dataclass
from pydantic_core import ErrorDetails

from fireman import model as m
from fireman.bdd import BDD
from fireman.core.compiler import CompiledInventory, compile_inventory
from fireman.load import LoadError, Resource, ResourceNameT, Source
from fireman.model.types import DefaultActionT, NameT, OrderIdT
from fireman.util.errors import error_message
from fireman.util.validators import GLOBAL

if TYPE_CHECKING:
    from fireman.store import Store

logger = structlog.get_logger()


def _real_errors(exc: ValidationError) -> list[ErrorDetails]:
    """Errors of ``exc`` without the empty-tuple echo.

    Pydantic also reports ``too_short`` for a tuple whose items all failed, which
    only repeats the real error.
    """
    errors = exc.errors()
    return [
        e
        for e in errors
        if not (
            e["type"] == "too_short"
            and e.get("ctx", {}).get("actual_length") == 0
            and e["input"]
            and any(o["loc"][: len(e["loc"])] == e["loc"] and len(o["loc"]) > len(e["loc"]) for o in errors)
        )
    ]


type _CheckedT = tuple[Resource, list[object], list[m.Problem]]
type _NamesT = list[tuple[str, list[str]]]
type _DefaultsT = dict[tuple[str, str], DefaultActionT]

_ADAPTERS: dict[ResourceNameT, TypeAdapter[Any]] = {
    "addresses": TypeAdapter(m.AddressObject),
    "fqdns": TypeAdapter(m.FqdnObject),
    "services": TypeAdapter(m.ServiceObject),
    "groups": TypeAdapter(m.GroupT),
    "rules": TypeAdapter(m.Rule),
}
_NAME: dict[str, TypeAdapter[Any]] = {"name": TypeAdapter(NameT)}
_RULE_IDENTITY: dict[str, TypeAdapter[Any]] = {"order_id": TypeAdapter(OrderIdT), **_NAME}


def _identity(resource: ResourceNameT, item: object) -> dict[str, Any]:
    """The ``name`` of a rejected item, and a rule's ``order_id``, keeping only values its model would accept."""
    found: dict[str, Any] = {}
    if isinstance(item, Mapping):
        for key, adapter in (_RULE_IDENTITY if resource == "rules" else _NAME).items():
            try:
                found[key] = adapter.validate_python(item[key])
            except (KeyError, ValidationError):
                continue
    return found


@dataclass(frozen=True, config=ConfigDict(arbitrary_types_allowed=True, extra="forbid"))
class Pipeline:
    """Loads sources, checks them, and compiles the result.

    Attributes:
        name: Names the workspace the commands load into and read from.
    """

    name: NameT = "default"

    def load(self, *sources: Source) -> m.Inventory:
        """Load every source and validate the whole estate.

        Args:
            *sources: Where the data comes from, merged by scope in this order.

        Returns:
            The validated inventory.

        Raises:
            LoadError: With every problem found. Bad items are reported first; the
                cross-checks only run once every item is valid.
        """
        resources = [res for src in sources for res in src.resources]
        logger.info("loading", sources=len(sources), resources=len(resources))
        checked = [(res, *self._validate(res)) for res in resources]
        defaults, conflicts = self._default_actions(resources)
        problems = [*(p for _, _, found in checked for p in found), *conflicts]
        if problems:
            logger.debug("load rejected", problems=len(problems))
            raise LoadError(tuple(problems))

        data, names = self._assemble(checked, defaults)
        try:
            inventory = m.Inventory.model_validate(data)
        except ValidationError as exc:
            logger.debug("inventory cross-checks failed")
            raise LoadError(tuple(self._inventory_problems(exc, names))) from exc
        logger.info("loaded", firewalls=len(inventory.firewalls))
        return inventory

    def run(self, *sources: Source, bdd: BDD) -> CompiledInventory:
        """Load every source, validate the whole estate and compile it.

        Args:
            *sources: Where the data comes from, merged by scope in this order.
            bdd: Manager to build every traffic set in.

        Returns:
            The compiled policies and catalogs.

        Raises:
            LoadError: With every problem found, as in :meth:`load`.

        Example:
            .. code-block:: python

                compiled = Pipeline().run(yaml_file(Path("estate.yaml")), bdd=BDDManager())
                for finding in compiled.policies["edge", "inbound"].classify():
                    print(finding.anomaly, finding.rule)
        """
        return compile_inventory(self.load(*sources), bdd)

    def classify(
        self,
        inventory: m.Inventory,
        *,
        make_bdd: Callable[[], BDD],
        store: Store | None = None,
        reuse: bool = True,
    ) -> m.Classification:
        """Classify every policy, reusing stored findings of unchanged firewalls.

        Args:
            inventory: Validated inventory, as :meth:`load` returns it.
            make_bdd: Gives a fresh manager for each firewall to compute. It is collected after
                compiling, so peak memory is one firewall's.
            store: Cache to read from, and to save computed firewalls to; no caching if left out.
            reuse: ``False`` recomputes every firewall and refreshes the cache.

        Returns:
            The findings of every policy, and which firewalls came from the cache.

        Example:
            .. code-block:: python

                pipeline = Pipeline()
                inventory = pipeline.load(yaml_file(Path("estate.yaml")))
                result = pipeline.classify(inventory, make_bdd=BDDManager, store=Store())
        """
        logger.info("classifying", firewalls=len(inventory.firewalls), reuse=reuse, cache=store is not None)
        digests = store.digests(inventory) if store is not None else {}
        found: dict[str, tuple[m.PolicyFindings, ...]] = {}
        missed = []
        for firewall in inventory.firewalls:
            cached = None
            if store is not None:
                cached = store.findings(digests[firewall.name]) if reuse else None
                logger.debug(
                    "cache hit" if cached is not None else "cache miss",
                    firewall=firewall.name,
                    digest=digests[firewall.name],
                )
            if cached is None:
                missed.append(firewall)
            else:
                found[firewall.name] = cached
        hits = tuple(fw.name for fw in inventory.firewalls if fw.name in found)
        for firewall in missed:
            found[firewall.name] = self._classify_firewall(inventory, firewall, make_bdd())
        report = tuple(p for firewall in inventory.firewalls for p in found[firewall.name])
        logger.info("classified", firewalls=len(inventory.firewalls), cached=len(hits), computed=len(missed))
        if store is not None and missed:
            store.save({digests[fw.name]: found[fw.name] for fw in missed})
        return m.Classification(policies=report, cached=hits)

    def _classify_firewall(
        self, inventory: m.Inventory, firewall: m.Firewall, bdd: BDD
    ) -> tuple[m.PolicyFindings, ...]:
        """Compile and classify one firewall in its own manager; everything is freed on return."""
        compiled = compile_inventory(m.Inventory(objects=inventory.objects, firewalls=(firewall,)), bdd)
        bdd.gc()
        logger.debug("compiled firewall", firewall=firewall.name, policies=len(compiled.policies))
        return tuple(
            m.PolicyFindings(firewall=fw, policy=policy, findings=comp.classify())
            for (fw, policy), comp in compiled.policies.items()
        )

    def _default_actions(self, resources: Iterable[Resource]) -> tuple[_DefaultsT, list[m.Problem]]:
        """Default action of each policy that states one, and a problem for each whose parts disagree."""
        stated: dict[tuple[str, str], list[DefaultActionT]] = defaultdict(list)
        for res in resources:
            if res.default_action is None or res.scope_problem() is not None:
                continue
            if res.firewall is not None and res.policy is not None:
                stated[res.firewall, res.policy].append(res.default_action)
        problems = [
            m.Problem(
                resource="inventory",
                index=None,
                loc=("default_action",),
                message=f"parts of this policy disagree: {', '.join(map(repr, dict.fromkeys(actions)))}",
                scope=f"{firewall}/{policy}",
            )
            for (firewall, policy), actions in stated.items()
            if len(set(actions)) > 1
        ]
        return {key: actions[0] for key, actions in stated.items()}, problems

    def _assemble(self, checked: Iterable[_CheckedT], defaults: _DefaultsT) -> tuple[dict[str, Any], _NamesT]:
        """Group validated models by scope, in order of first appearance.

        Returns the inventory data and, per firewall, its name and policy names (to locate errors).
        """
        global_objects: dict[str, list[object]] = defaultdict(list)
        firewalls: dict[str, dict[str, Any]] = {}
        for res, models, _ in checked:
            if res.firewall is None:
                global_objects[res.name].extend(models)
                continue
            fw = firewalls.setdefault(res.firewall, {"objects": defaultdict(list), "policies": {}})
            if res.policy is None:
                fw["objects"][res.name].extend(models)
            else:
                fw["policies"].setdefault(res.policy, []).extend(models)
        data = {
            "objects": dict(global_objects),
            "firewalls": [
                {
                    "name": name,
                    "objects": dict(fw["objects"]),
                    "policies": [
                        {"name": pol, "rules": tuple(rules), "default_action": defaults.get((name, pol), "deny")}
                        for pol, rules in fw["policies"].items()
                    ],
                }
                for name, fw in firewalls.items()
            ],
        }
        names = [(name, list(fw["policies"])) for name, fw in firewalls.items()]
        return data, names

    def _validate(self, res: Resource) -> tuple[list[object], list[m.Problem]]:
        """Extract a resource and check each surviving item against its model.

        A resource with a bad scope is reported and not read.
        """
        if (bad := res.scope_problem()) is not None:
            return [], [m.Problem(resource=res.name, index=None, message=bad)]
        extracted = res.extract()
        problems = list(extracted.problems)
        models: list[object] = []
        for index, item in extracted.items:
            try:
                models.append(_ADAPTERS[res.name].validate_python(item))
            except ValidationError as exc:
                identity = _identity(res.name, item)
                problems.extend(
                    m.Problem(
                        resource=res.name,
                        index=index,
                        loc=tuple(e["loc"]),
                        message=error_message(e),
                        scope=res.scope,
                        **identity,
                    )
                    for e in _real_errors(exc)
                )
        return models, problems

    def _scope(self, loc: tuple[str | int, ...], names: _NamesT) -> str | None:
        """Name the scope an inventory error points at, from its location."""
        if loc[:1] == ("objects",):
            return GLOBAL
        if loc[:1] == ("firewalls",) and len(loc) > 1 and isinstance(loc[1], int):
            firewall, policies = names[loc[1]]
            if len(loc) > 3 and loc[2] == "policies" and isinstance(loc[3], int):
                return f"{firewall}/{policies[loc[3]]}"
            return firewall
        return None

    def _inventory_problems(self, exc: ValidationError, names: _NamesT) -> list[m.Problem]:
        """Turn an inventory error into problems; cross-checks bring their own, the rest get one per line."""
        problems: list[m.Problem] = []
        for e in exc.errors():
            cause = e.get("ctx", {}).get("error")
            if isinstance(cause, m.InventoryError):
                problems.extend(cause.problems)
                continue
            message = error_message(e)
            scope = self._scope(tuple(e["loc"]), names)
            problems.extend(
                m.Problem(resource="inventory", index=None, message=line, scope=scope)
                for line in message.splitlines()
                if line.strip()
            )
        return problems
