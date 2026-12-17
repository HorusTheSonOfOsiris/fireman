"""Resources: streams of raw items of one kind."""

from __future__ import annotations

import csv
import dataclasses
import functools
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, Literal, NamedTuple

import structlog
from pydantic import BaseModel, ConfigDict, ValidationError
from pydantic.dataclasses import dataclass

from fireman import model as m
from fireman.model.types import DefaultActionT, NameT
from fireman.util.errors import error_message
from fireman.util.validators import GLOBAL

logger = structlog.get_logger()

type ResourceNameT = Literal["addresses", "fqdns", "services", "groups", "rules"]
"""What a resource yields: one kind of object, or rules."""


class Extracted(NamedTuple):
    """Result of ``Resource.extract``.

    Attributes:
        items: Surviving ``(index, item)`` pairs, with their original positions.
        problems: One entry per rejected item or error.
    """

    items: tuple[tuple[int, object], ...]
    problems: tuple[m.Problem, ...]


def _message(exc: Exception) -> str:
    """An exception as text; a ``KeyError`` says which key is missing."""
    return f"missing key {exc.args[0]!r}" if isinstance(exc, KeyError) and exc.args else str(exc)


@dataclass(frozen=True, config=ConfigDict(arbitrary_types_allowed=True, extra="forbid"))
class Resource:
    """Items of one kind, checked against an optional schema and reshaped by converters.

    A missing or wrong scope is allowed here, so ``scoped`` can fix it later; ``Pipeline.load``
    reports what is left through ``scope_problem``.

    Attributes:
        name: What the items are.
        fn: Yields the raw items.
        schema: Describes the raw data, if given. It is the user's, not fireman's.
        maps: Converters applied in order after the schema.
        firewall: Firewall the items belong to, or ``None`` for global objects.
        policy: Policy the rules belong to. Rules need one; objects never have one.
        paths: Files the items come from. ``fireman load`` watches them for changes.
        default_action: What the policy does with traffic no rule matches, for rules only; ``None``
            leaves it to the policy's other resources, and to ``deny`` if none of them say.
    """

    name: ResourceNameT
    fn: Callable[[], Iterable[object]]
    schema: type[BaseModel] | None = None
    maps: tuple[Callable[[Any], Any], ...] = ()
    firewall: NameT | None = None
    policy: NameT | None = None
    paths: tuple[Path, ...] = ()
    default_action: DefaultActionT | None = None

    def scope_problem(self) -> str | None:
        """Check the scope: rules need a firewall and a policy.

        Objects have neither a policy nor a default action.

        Returns:
            What is wrong, or ``None`` if the scope is fine.
        """
        if self.name == "rules":
            if self.firewall is None or self.policy is None:
                return "need both a firewall and a policy"
        elif self.policy is not None:
            return "cannot have a policy"
        elif self.default_action is not None:
            return "cannot have a default action"
        return None

    @property
    def scope(self) -> str:
        """Short label, such as ``global``, ``edge`` or ``edge/inbound``."""
        if self.firewall is None:
            return GLOBAL
        return self.firewall if self.policy is None else f"{self.firewall}/{self.policy}"

    def add_map(self, fn: Callable[[Any], Any]) -> Resource:
        """Add a converter after the existing ones.

        Args:
            fn: Takes an item, or the ``schema`` model made from it, and returns what to use in its place.
                A ``ValueError``, ``TypeError`` or ``KeyError`` it raises becomes that item's problem.

        Returns:
            A new resource; this one stays as it is.
        """
        return dataclasses.replace(self, maps=(*self.maps, fn))

    def scoped(
        self,
        *,
        firewall: NameT | None = None,
        policy: NameT | None = None,
        default_action: DefaultActionT | None = None,
    ) -> Resource:
        """Move the items to this firewall and policy, for scopes found in the data.

        Args:
            firewall: Firewall the items belong to, or ``None`` for global objects.
            policy: Policy the rules belong to; rules only.
            default_action: What the policy does with traffic no rule matches. The resource keeps the one
                it has if left out.

        Returns:
            A new resource, not checked until ``Pipeline.load``.
        """
        return dataclasses.replace(
            self, firewall=firewall, policy=policy, default_action=default_action or self.default_action
        )

    def reads(self, *paths: Path) -> Resource:
        """Note files the resource reads, so a later change to them is noticed.

        Args:
            *paths: Files to add; repeats are dropped.

        Returns:
            A new resource that also lists ``paths``.
        """
        return dataclasses.replace(self, paths=tuple(dict.fromkeys((*self.paths, *paths))))

    def extract(self) -> Extracted:
        """Run every raw item through the schema and converters.

        Bad items are skipped and reported. If the generator itself fails (a missing
        file, say), what it yielded so far is kept and one problem without an index is
        recorded. Other exceptions propagate, since they are bugs.

        Returns:
            The items that passed and the problems of the rest.
        """
        items: list[tuple[int, object]] = []
        problems: list[m.Problem] = []
        try:
            self._run(items, problems)
        except (OSError, csv.Error, ValueError, TypeError, KeyError) as exc:
            logger.debug("resource read failed", resource=self.name, scope=self.scope, kept=len(items), exc_info=True)
            problems.append(m.Problem(resource=self.name, index=None, message=_message(exc), scope=self.scope))
        logger.debug(
            "extracted resource", resource=self.name, scope=self.scope, items=len(items), problems=len(problems)
        )
        if problems:
            logger.debug(
                "resource has rejected items",
                resource=self.name,
                scope=self.scope,
                problems=[p.message for p in problems],
            )
        return Extracted(tuple(items), tuple(problems))

    def _run(self, items: list[tuple[int, object]], problems: list[m.Problem]) -> None:
        """Fill ``items`` and ``problems``; an error from the generator escapes.

        A ``ValueError`` yielded as an item is that item's problem, so a reader can reject one and go on.
        """
        for index, raw in enumerate(self.fn()):
            item: Any = raw
            try:
                if isinstance(raw, ValueError):
                    raise raw
                if self.schema is not None:
                    item = self.schema.model_validate(item)
                for fn in self.maps:
                    item: Any = fn(item)
            except ValidationError as exc:
                problems.extend(
                    m.Problem(
                        resource=self.name, index=index, loc=tuple(e["loc"]), message=error_message(e), scope=self.scope
                    )
                    for e in exc.errors()
                )
            except (ValueError, TypeError, KeyError) as exc:
                problems.append(m.Problem(resource=self.name, index=index, message=_message(exc), scope=self.scope))
            else:
                items.append((index, item))


def resource[**P](
    name: ResourceNameT,
    *,
    schema: type[BaseModel] | None = None,
    firewall: NameT | None = None,
    policy: NameT | None = None,
    default_action: DefaultActionT | None = None,
) -> Callable[[Callable[P, Iterable[object]]], Callable[P, Resource]]:
    """Turn a function yielding items into one that returns a ``Resource``.

    The function runs when the resource is extracted, not when it is called.

    Args:
        name: What the items are.
        schema: Model each item is checked against, if given.
        firewall: Firewall the items belong to, or ``None`` for global objects.
        policy: Policy the rules belong to; rules only.
        default_action: What the policy does with traffic no rule matches; rules only.

    Returns:
        The decorator.

    Example:
        >>> from fireman import resource
        >>> @resource("addresses")
        ... def servers():
        ...     yield {"name": "web", "values": ["192.0.2.10"]}
        >>> servers().name
        'addresses'
    """

    def decorator(f: Callable[P, Iterable[object]]) -> Callable[P, Resource]:
        @functools.wraps(f)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> Resource:
            return Resource(
                name,
                functools.partial(f, *args, **kwargs),
                schema,
                firewall=firewall,
                policy=policy,
                default_action=default_action,
            )

        return wrapper

    return decorator
