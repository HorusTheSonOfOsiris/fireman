"""Usage command."""

from __future__ import annotations

import click
import structlog
from rich.console import Console

from fireman import model as m
from fireman.command.workspace import open_workspace, workspace_option
from fireman.report import to_json, to_usage_table, to_yaml
from fireman.store import Store

logger = structlog.get_logger()


@click.command()
@click.argument("name")
@workspace_option
@click.option("--firewall", metavar="FW", help="Resolve NAME from this firewall; default is global.")
@click.option("--format", "fmt", type=click.Choice(["table", "json", "yaml"]), default="table", show_default=True)
def usage(name: str, workspace: str, firewall: str | None, fmt: str) -> None:
    """Show where NAME is used, by groups and rules, directly or through groups.

    Reads a workspace made by `fireman load`; nothing is compiled.
    """
    index = m.Usage(open_workspace(Store(), workspace))
    logger.info("usage lookup", workspace=workspace, name=name, firewall=firewall)
    if firewall not in index.defined:
        raise click.BadParameter(f"unknown firewall {firewall!r}", param_hint=["--firewall"])
    try:
        found = index.of(firewall, name)
    except KeyError as exc:
        raise click.BadParameter(exc.args[0], param_hint=["NAME"]) from exc
    match fmt:
        case "json":
            click.echo(to_json(found))
        case "yaml":
            click.echo(to_yaml(found), nl=False)
        case _:
            Console().print(to_usage_table(found))
