"""Workspace handling shared by the commands that read a loaded workspace."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

import click
import structlog
from pydantic import TypeAdapter, ValidationError

from fireman import model as m
from fireman.model.types import NameT
from fireman.util.errors import error_message

if TYPE_CHECKING:
    from fireman.store import Store

_NAME = TypeAdapter(NameT)
logger = structlog.get_logger()


def check_name(_ctx: click.Context, _param: click.Parameter, value: str | None) -> str | None:
    """Click callback: reject a workspace name that is not a valid name.

    Args:
        value: The name, or ``None`` if the option was left out.

    Returns:
        ``value`` unchanged.

    Raises:
        click.BadParameter: If the name is not valid.
    """
    if value is not None:
        try:
            _NAME.validate_python(value)
        except ValidationError as exc:
            raise click.BadParameter(error_message(exc.errors()[0])) from exc
    return value


def workspace_option[**P, R](command: Callable[P, R]) -> Callable[P, R]:
    """Add the ``--name`` option (``default`` if left out).

    Args:
        command: Command function, which gets it as ``workspace``.

    Returns:
        The decorated command.
    """
    return click.option(
        "--name",
        "workspace",
        metavar="WORKSPACE",
        default="default",
        show_default=True,
        callback=check_name,
        help="Workspace to use.",
    )(command)


def open_workspace(store: Store, name: str) -> m.Inventory:
    """Read a loaded workspace, warning on stderr when its files changed since the load.

    Args:
        store: Store to read from.
        name: Workspace to read.

    Returns:
        The stored inventory.

    Raises:
        click.UsageError: If there is no such workspace or it no longer validates.
    """
    logger.debug("opening workspace", workspace=name)
    try:
        found = store.workspace(name)
    except ValidationError as exc:
        raise click.UsageError(
            f"workspace {name!r} no longer validates (fireman changed?); run `fireman load` again"
        ) from exc
    if found is None:
        raise click.UsageError(f"no workspace {name!r}; run `fireman load` first")
    inventory, stale = found
    if stale:
        logger.debug("sources changed since load", workspace=name, files=len(stale))
        click.echo("warning: sources changed since load; run `fireman load`", err=True)
        for path in stale:
            click.echo(f"  {path}", err=True)
    return inventory
