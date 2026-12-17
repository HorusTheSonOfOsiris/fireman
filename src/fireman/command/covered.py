"""Covered command."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

import click
import structlog

from fireman import model as m
from fireman.command.request import emit, load_requests, request_options
from fireman.report import to_covered_table, to_path_table

if TYPE_CHECKING:
    from fireman.bdd import BDD
    from fireman.command.request import Query

logger = structlog.get_logger()


@click.command()
@request_options(path=True)
def covered(make_bdd: Callable[[], BDD], query: Query, fmt: str) -> None:
    """Check whether a policy, or a path of them, already gives requests their action.

    With --path, a request is accepted end to end when every hop accepts it, and denied when at least one hop
    denies each part of it. Hops are checked as if addresses stay the same on the way (no NAT).

    Takes the same inputs as `place`, including raw IPs and typed service flags. Traffic no rule matches is not
    covered when the policy's default action is unknown. Exits 0 if every request is covered, 1 if any is not, 2 for
    bad input.
    """
    compiled, hops, items = load_requests(make_bdd, query)
    if query.path:
        paths = tuple(m.CoveredPath(name=i.name, coverage=compiled.path_coverage(hops, i.rule)) for i in items)
        emit(paths, fmt, lambda: to_path_table(paths))
        answers = [entry.coverage.covered for entry in paths]
    else:
        policy = compiled.policies[hops[0]]
        report = tuple(m.CoveredRequest(name=i.name, coverage=policy.coverage(i.rule)) for i in items)
        emit(report, fmt, lambda: to_covered_table(report))
        answers = [entry.coverage.covered for entry in report]
    logger.info("covered checked", requests=len(answers), hops=len(hops), covered=sum(answers))
    if not all(answers):
        raise click.exceptions.Exit(1)
