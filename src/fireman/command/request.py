"""Options and request handling shared by `place` and `covered`."""

from __future__ import annotations

import functools
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, cast

import click
import structlog
import yaml
from pydantic import TypeAdapter, ValidationError
from rich.console import Console

from fireman import model as m
from fireman.build import icmp, tcp, udp
from fireman.command.workspace import open_workspace, workspace_option
from fireman.core.compiled import TrafficRule
from fireman.core.compiler import compile_inventory
from fireman.load import DuplicateKeyError, NestingError, load_yaml
from fireman.report import ReportT, to_json, to_yaml
from fireman.store import Store
from fireman.util.errors import error_message
from fireman.util.validators import ANY

if TYPE_CHECKING:
    from rich.table import Table

    from fireman.bdd import BDD
    from fireman.core.compiled import CompiledPolicy
    from fireman.model.types import ActionT

logger = structlog.get_logger()

_REQUESTS = TypeAdapter(tuple[m.PlaceRequest, ...])

# Typed service flag -> how its ints become an entry. Range flags reuse the single-port builders.
_ENTRIES: dict[str, Callable[..., m.ServiceEntryT]] = {
    "tcp": tcp,
    "udp": udp,
    "tcp-range": tcp,
    "udp-range": udp,
    "icmp": icmp,
    "icmp-code": icmp,
    "protocol": lambda number: m.ProtocolEntry(protocol=number),
}

# Typed flags that make a port entry, so --src-ports applies to them.
_PORT_FLAGS = ("tcp", "udp", "tcp-range", "udp-range")

# Request field -> the flag that sets it, so problems with flag input name the flag.
_FLAGS = {"sources": "--src", "destinations": "--dst", "services": "--service", "action": "--action"}


@dataclass(frozen=True)
class Query:
    """What the user asked for, as typed on the command line."""

    workspace: str
    firewall: str
    policy: str
    action: ActionT | None
    src: tuple[str, ...]
    dst: tuple[str, ...]
    service: tuple[str, ...]
    typed: tuple[tuple[str, tuple[int, ...]], ...]
    src_ports: tuple[tuple[int, int], ...]
    requests: Path | None
    implicit_deny: bool


class Item(NamedTuple):
    """One request, ready to evaluate.

    Attributes:
        name: The request's name, or ``None``.
        rule: Its action and traffic.
    """

    name: str | None
    rule: TrafficRule


def request_options(command: Callable[..., None]) -> Callable[..., None]:
    """Add the shared options and pass them to ``command`` as ``make_bdd`` and ``query``."""

    def wrapper(
        make_bdd: Callable[[], BDD],
        *,
        firewall: str,
        policy: str,
        action: ActionT | None,
        src: tuple[str, ...],
        dst: tuple[str, ...],
        service: tuple[str, ...],
        src_ports: tuple[tuple[int, int], ...],
        requests: Path | None,
        no_implicit_deny: bool,
        workspace: str,
        **rest: object,
    ) -> None:
        typed = tuple(
            (flag, args if isinstance(args, tuple) else (args,))
            for flag in _ENTRIES
            for args in cast("tuple[tuple[int, ...] | int, ...]", rest.pop(flag.replace("-", "_")))
        )
        query = Query(
            workspace, firewall, policy, action, src, dst, service, typed, src_ports, requests, not no_implicit_deny
        )
        command(make_bdd, query=query, **rest)

    functools.update_wrapper(wrapper, command)
    options = (
        click.option(
            "--format", "fmt", type=click.Choice(["table", "json", "yaml"]), default="table", show_default=True
        ),
        click.option("--no-implicit-deny", is_flag=True, help="Do not add a final deny-all rule."),
        click.option(
            "--requests",
            type=click.Path(exists=True, dir_okay=False, path_type=Path),
            help="YAML file with a list of requests.",
        ),
        click.option("--protocol", multiple=True, type=int, metavar="N", help="Other IP protocol number; repeatable."),
        click.option(
            "--icmp-code", multiple=True, type=int, nargs=2, metavar="TYPE CODE", help="ICMP type and code; repeatable."
        ),
        click.option("--icmp", multiple=True, type=int, metavar="TYPE", help="ICMP type, any code; repeatable."),
        click.option(
            "--udp-range", multiple=True, type=int, nargs=2, metavar="LO HI", help="UDP port range; repeatable."
        ),
        click.option(
            "--tcp-range", multiple=True, type=int, nargs=2, metavar="LO HI", help="TCP port range; repeatable."
        ),
        click.option("--udp", multiple=True, type=int, metavar="PORT", help="UDP port; repeatable."),
        click.option("--tcp", multiple=True, type=int, metavar="PORT", help="TCP port; repeatable."),
        click.option(
            "--src-ports",
            multiple=True,
            type=int,
            nargs=2,
            metavar="LO HI",
            help="Source ports of every TCP and UDP flag; any if left out.",
        ),
        click.option("--service", multiple=True, metavar="V", help="Service name or any; repeatable."),
        click.option("--dst", multiple=True, metavar="V", help="Destination name, any or address literal; repeatable."),
        click.option("--src", multiple=True, metavar="V", help="Source name, any or address literal; repeatable."),
        click.option(
            "--action", type=click.Choice(["accept", "deny"]), help="Action wanted; a request's own action wins."
        ),
        click.option("--policy", required=True, metavar="P", help="Policy to check against."),
        click.option("--firewall", required=True, metavar="FW", help="Firewall that owns the policy."),
    )
    for option in options:
        wrapper = option(wrapper)
    return workspace_option(click.pass_obj(wrapper))


def emit(report: ReportT, fmt: str, table: Callable[[], Table]) -> None:
    """Print a report in the chosen format; ``table`` is only called for the table."""
    match fmt:
        case "json":
            click.echo(to_json(report))
        case "yaml":
            click.echo(to_yaml(report), nl=False)
        case _:
            Console().print(table())


def _where(query: Query, index: int, field: str) -> str:
    """Where a problem is: ``requests[i].field`` in a requests file, else the flag that sets the field."""
    return f"requests[{index}].{field}" if query.requests is not None else _FLAGS[field]


def _file_lines(exc: ValidationError) -> list[str]:
    """One ``requests[i].loc: message`` line per error in a requests file."""
    lines: list[str] = []
    for error in exc.errors():
        loc = list(error["loc"])
        head = f"requests[{loc.pop(0)}]" if loc and isinstance(loc[0], int) else "requests"
        lines.append(f"{'.'.join([head, *map(str, loc)])}: {error_message(error)}")
    return lines


def _source_ports(query: Query, problems: list[str]) -> tuple[int, int] | None:
    """The --src-ports range as typed, or ``None`` for any source port; misuse is added to ``problems``."""
    if not query.src_ports:
        return None
    if len(query.src_ports) > 1:
        problems.append("--src-ports: give it once")
    elif not any(flag in _PORT_FLAGS for flag, _ in query.typed):
        problems.append("--src-ports: needs --tcp, --udp, --tcp-range or --udp-range")
    else:
        return query.src_ports[0]
    return None


def _flag(name: str, args: tuple[int, ...]) -> str:
    """A flag as typed, e.g. ``--tcp-range 80 90``."""
    return f"--{name} {' '.join(map(str, args))}"


def _typed_entries(query: Query, problems: list[str]) -> list[tuple[str, m.ServiceEntryT]]:
    """``(flag text, entry)`` per typed service flag; a bad one is added to ``problems`` as ``--flag args: message``.

    The entry validates --src-ports too, so a bad range is blamed on that flag, once.
    """
    entries: list[tuple[str, m.ServiceEntryT]] = []
    source_ports = _source_ports(query, problems)
    for flag, args in query.typed:
        label = _flag(flag, args)
        options = {"source_ports": source_ports} if flag in _PORT_FLAGS else {}
        try:
            entries.append((label, _ENTRIES[flag](*args, **options)))
        except ValidationError as exc:
            for error in exc.errors():
                bad_source = source_ports is not None and error["loc"][0] == "source_ports"
                where = _flag("src-ports", source_ports) if bad_source else label
                line = f"{where}: {error_message(error)}"
                if line not in problems:
                    problems.append(line)
    return entries


def _services(query: Query, problems: list[str]) -> tuple[str | m.ServiceEntryT, ...]:
    """Services from ``--service`` and the typed flags; a repeat is a problem naming the flag as typed."""
    typed = _typed_entries(query, problems)
    found: dict[str | m.ServiceEntryT, str] = {}
    for label, value in [*((f"--service {v}", v) for v in query.service), *typed]:
        if value in found:
            problems.append(
                f"{label}: duplicate value" if label == found[value] else f"{label}: same as {found[value]}"
            )
        else:
            found[value] = label
    return tuple(found) or (ANY,)  # all bad: ANY still lets --src and --dst be checked


def _read_requests(query: Query, problems: list[str]) -> tuple[m.PlaceRequest, ...]:
    """Requests from the flags or the YAML file; problems are added to ``problems``."""
    flags = (query.src, query.dst, query.service, query.typed, query.src_ports)
    if query.requests is not None:
        if any(flags):
            raise click.UsageError(
                "--requests cannot be combined with --src, --dst, --src-ports, --service or a typed service flag"
            )
        try:
            data = load_yaml(query.requests.read_text(encoding="utf-8"))
            requests = () if data is None else _REQUESTS.validate_python(data)
        except DuplicateKeyError as exc:
            problems.extend(f"{query.requests}: {line}" for line in exc.messages)
        except (OSError, UnicodeDecodeError, NestingError, yaml.YAMLError) as exc:
            problems.append(f"{query.requests}: {exc}")
        except ValidationError as exc:
            problems.extend(_file_lines(exc))
        else:
            if not requests:  # an empty file or [] would pass with nothing checked
                problems.append("requests: no requests")
            return requests
        return ()
    if not (query.src and query.dst and (query.service or query.typed)):
        raise click.UsageError("give --src, --dst and a service (--service or --tcp, --udp, ...), or --requests FILE")
    try:
        return (m.PlaceRequest(sources=query.src, destinations=query.dst, services=_services(query, problems)),)
    except ValidationError as exc:
        problems.extend(f"{_FLAGS[str(e['loc'][0])]}: {error_message(e)}" for e in exc.errors())
    return ()


def load_requests(make_bdd: Callable[[], BDD], query: Query) -> tuple[CompiledPolicy, tuple[Item, ...]]:
    """Compile the one policy and turn every request into a rule against it.

    Raises:
        click.UsageError: If anything about the input is wrong; all problems are listed together.
    """
    inventory = open_workspace(Store(), query.workspace)
    problems: list[str] = []
    requests = _read_requests(query, problems)
    firewall = next((f for f in inventory.firewalls if f.name == query.firewall), None)
    policy = next((p for p in firewall.policies if p.name == query.policy), None) if firewall else None
    if firewall is None:
        problems.append(f"unknown firewall {query.firewall!r}")
    elif policy is None:
        problems.append(f"firewall {query.firewall!r} has no policy {query.policy!r}")
    actions = [r.action or query.action for r in requests]
    hint = "set it in the request or pass --action" if query.requests is not None else "give accept or deny"
    problems.extend(f"{_where(query, i, 'action')}: missing; {hint}" for i, a in enumerate(actions) if a is None)
    if firewall is None or policy is None or (problems and not requests):
        raise click.UsageError("\n".join(problems))
    logger.debug("requests read", workspace=query.workspace, requests=len(requests), problems=len(problems))
    only = m.Inventory(objects=inventory.objects, firewalls=(firewall.model_copy(update={"policies": (policy,)}),))
    compiled = compile_inventory(only, make_bdd(), implicit_deny=query.implicit_deny)
    logger.info("request policy compiled", firewall=firewall.name, policy=policy.name, rules=len(policy.rules))
    items: list[Item] = []
    for index, (request, action) in enumerate(zip(requests, actions, strict=True)):
        try:
            traffic = compiled.request(firewall.name, request.sources, request.destinations, request.services)
        except ValueError as exc:
            # Each line reads ``field: message``.
            for line in str(exc).splitlines():
                field, _, message = line.partition(": ")
                problems.append(f"{_where(query, index, field)}: {message}")
            continue
        if traffic.is_empty:
            problems.append(
                f"requests[{index}]: matches no traffic"
                if query.requests is not None
                else "request: matches no traffic"
            )
            continue
        if action is not None:
            items.append(Item(request.name, TrafficRule(action, traffic)))
    if problems:
        raise click.UsageError("\n".join(problems))
    return compiled.policies[(firewall.name, policy.name)], tuple(items)
