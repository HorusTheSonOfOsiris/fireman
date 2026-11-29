"""CLI error translation, applied once by the group."""

from collections.abc import Generator
from contextlib import contextmanager

import click
from oxidd.util import DDMemoryError

from fireman.load import LoadError


@contextmanager
def cli_errors(ctx: click.Context) -> Generator[None]:
    """Turn load errors and BDD memory errors into messages and exit 1."""
    try:
        yield
    except LoadError as exc:
        for problem in exc.problems:
            click.echo(str(problem), err=True)
        raise SystemExit(1) from exc
    except DDMemoryError as exc:
        nodes = ctx.find_root().params.get("bdd_nodes")
        if nodes is None:
            msg = "BDD ran out of nodes; raise --bdd-nodes"
        else:
            more = nodes * 4
            msg = f"BDD ran out of nodes ({nodes}); raise --bdd-nodes, e.g. fireman --bdd-nodes {more} ..."
        raise click.ClickException(msg) from exc
