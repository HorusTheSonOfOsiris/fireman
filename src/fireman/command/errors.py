"""CLI error translation: the group's, and the load command's own."""

from collections.abc import Generator
from contextlib import contextmanager

import click
import structlog
from oxidd.util import DDMemoryError
from rich.console import Console

from fireman.load import LoadError
from fireman.report import to_json, to_problems_table, to_yaml

logger = structlog.get_logger()


@contextmanager
def cli_errors(ctx: click.Context) -> Generator[None]:
    """Turn BDD memory errors into a message and exit 1.

    Args:
        ctx: Click context, for the ``--bdd-nodes`` in use.

    Yields:
        Nothing; run the command inside the ``with`` block.

    Raises:
        click.ClickException: If the BDD ran out of nodes.
    """
    try:
        yield
    except DDMemoryError as exc:
        nodes = ctx.find_root().params.get("bdd_nodes")
        logger.debug("bdd out of nodes", bdd_nodes=nodes, exc_info=True)
        if nodes is None:
            msg = "BDD ran out of nodes; raise --bdd-nodes"
        else:
            more = nodes * 4
            msg = f"BDD ran out of nodes ({nodes}); raise --bdd-nodes, e.g. fireman --bdd-nodes {more} ..."
        raise click.ClickException(msg) from exc


@contextmanager
def load_errors(fmt: str) -> Generator[None]:
    """Report the problems of a failed load and exit 1.

    Args:
        fmt: ``table`` prints a table and a summary on stderr; ``json`` and ``yaml`` print the problems on stdout.

    Yields:
        Nothing; load inside the ``with`` block.

    Raises:
        SystemExit: With code 1, after a ``LoadError`` is reported.
    """
    try:
        yield
    except LoadError as exc:
        problems = exc.problems
        logger.debug("load error", problems=len(problems), exc_info=True)
        match fmt:
            case "json":
                click.echo(to_json(problems))
            case "yaml":
                click.echo(to_yaml(problems), nl=False)
            case _:
                Console(stderr=True).print(to_problems_table(problems))
                click.secho(
                    f"{len(problems)} problem{'s' * (len(problems) != 1)}; nothing was loaded.", err=True, fg="red"
                )
        raise SystemExit(1) from exc
