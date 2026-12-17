"""Place command."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

import click
import structlog

from fireman import model as m
from fireman.command.request import emit, load_requests, request_options
from fireman.report import to_place_table

if TYPE_CHECKING:
    from fireman.bdd import BDD
    from fireman.command.request import Query

logger = structlog.get_logger()


@click.command()
@request_options()
def place(make_bdd: Callable[[], BDD], query: Query, fmt: str) -> None:
    """Show how to give requests their action in a policy.

    Reads a workspace made by `fireman load` and compiles only the chosen
    policy. Each request is checked on its own against the policy as it is:
    what is already granted, what is missing, and ranked ways to fix it.

    --src and --dst take names or raw addresses such as 10.0.0.0/24; services
    can be names or typed flags like --tcp 443 or --udp-range 1000 2000. Typed
    TCP and UDP flags mean any source port unless --src-ports gives a range.
    """
    compiled, (hop,), items = load_requests(make_bdd, query)
    policy = compiled.policies[hop]
    report = tuple(m.PlacedRequest(name=item.name, placement=policy.place(item.rule)) for item in items)
    logger.info("place done", requests=len(report))
    emit(report, fmt, lambda: to_place_table(report))
