"""CLI error translation, applied once by the group."""

from collections.abc import Generator
from contextlib import contextmanager

import click
import structlog
from oxidd.util import DDMemoryError

from fireman.load import LoadError

logger = structlog.get_logger()


@contextmanager
def cli_errors(ctx: click.Context) -> Generator[None]:
    """Turn load errors and BDD memory errors into messages and exit 1."""
    try:
        yield
    except LoadError as exc:
        logger.debug("load error", problems=len(exc.problems), exc_info=True)
        for problem in exc.problems:
            click.echo(str(problem), err=True)
        raise SystemExit(1) from exc
    except DDMemoryError as exc:
        nodes = ctx.find_root().params.get("bdd_nodes")
        logger.debug("bdd out of nodes", bdd_nodes=nodes, exc_info=True)
        if nodes is None:
            msg = "BDD ran out of nodes; raise --bdd-nodes"
        else:
            more = nodes * 4
            msg = f"BDD ran out of nodes ({nodes}); raise --bdd-nodes, e.g. fireman --bdd-nodes {more} ..."
        raise click.ClickException(msg) from exc
