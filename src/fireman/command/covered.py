"""Covered command."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

import click
import structlog

from fireman import model as m
from fireman.command.request import emit, load_requests, request_options
from fireman.report import to_covered_table

if TYPE_CHECKING:
    from fireman.bdd import BDD
    from fireman.command.request import Query

logger = structlog.get_logger()


@click.command()
@request_options
def covered(make_bdd: Callable[[], BDD], query: Query, fmt: str) -> None:
    """Check whether a policy already gives requests their action.

    Takes the same inputs as `place`, including raw IPs and typed service flags. Traffic no rule matches is not
    covered when the policy's default action is unknown. Exits 0 if every request is covered, 1 if any is not, 2 for
    bad input.
    """
    policy, items = load_requests(make_bdd, query)
    report = tuple(m.CoveredRequest(name=item.name, coverage=policy.coverage(item.rule)) for item in items)
    logger.info("covered checked", requests=len(report), covered=sum(e.coverage.covered for e in report))
    emit(report, fmt, lambda: to_covered_table(report))
    if not all(entry.coverage.covered for entry in report):
        raise click.exceptions.Exit(1)
