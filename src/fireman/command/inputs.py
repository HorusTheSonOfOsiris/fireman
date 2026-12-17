"""Input handling shared by the commands: FILES and ``--source``."""

from __future__ import annotations

import importlib
import sys
from collections.abc import Callable
from pathlib import Path

import click
import structlog

from fireman.load import LoadError, Source, file_source

logger = structlog.get_logger()


def input_options[**P, R](command: Callable[P, R]) -> Callable[P, R]:
    """Add the ``FILES`` argument and the ``--source`` option.

    Args:
        command: Command function, which gets them as ``files`` and ``specs``.

    Returns:
        The decorated command.
    """
    command = click.option(
        "--source",
        "specs",
        multiple=True,
        metavar="MODULE.FUNC",
        help="Dotted path to a function giving a Source. Read before FILES.",
    )(command)
    return click.argument("files", nargs=-1, type=click.Path(exists=True, dir_okay=False, path_type=Path))(command)


def _missing(exc: ModuleNotFoundError, module_name: str) -> bool:
    """Whether ``exc`` is about ``module_name`` or a parent package, not something it imports."""
    return exc.name is not None and (module_name == exc.name or module_name.startswith(f"{exc.name}."))


def _load_source(spec: str) -> tuple[Source, Path | None]:
    """Import ``MODULE.FUNC``, call ``FUNC()`` and return the ``Source`` it gives and the module's file.

    The current folder is on ``sys.path`` while the module imports and ``FUNC`` runs, so ``sources.py``
    next to you is ``sources.FUNC``. A crash in either is a ``ClickException`` (exit 1), like a load
    failure, not a bad flag value.
    """
    module_name, _, func = spec.rpartition(".")
    if not module_name or not all(part.isidentifier() for part in spec.split(".")):
        raise click.BadParameter(f"{spec!r} must look like MODULE.FUNC", param_hint=["--source"])
    logger.info("importing source", spec=spec)
    cwd = str(Path.cwd())
    sys.path.insert(0, cwd)
    try:
        try:
            module = importlib.import_module(module_name)
        except ModuleNotFoundError as exc:
            if not _missing(exc, module_name):
                raise
            raise click.BadParameter(f"no module named {module_name!r}", param_hint=["--source"]) from exc
        factory = getattr(module, func, None)
        if not callable(factory):
            raise click.BadParameter(f"module {module_name!r} has no function {func!r}", param_hint=["--source"])
        result = factory()
    except (LoadError, click.ClickException):
        raise
    except Exception as exc:
        logger.debug("source failed", spec=spec, exc_info=True)
        raise click.ClickException(f"--source {spec}: {type(exc).__name__}: {exc}") from exc
    finally:
        sys.path.remove(cwd)
    if not isinstance(result, Source):
        raise click.BadParameter(f"{func}() must return a Source, got {type(result).__name__}", param_hint=["--source"])
    file = getattr(module, "__file__", None)
    return result, Path(file) if file else None


def build_sources(files: tuple[Path, ...], specs: tuple[str, ...]) -> tuple[list[Source], list[Path]]:
    """Build the sources a command was given and list every file they read.

    Args:
        files: FILES from the command line.
        specs: Each ``--source``, as ``MODULE.FUNC``.

    Returns:
        The sources, ``--source`` ones first, and the files: FILES, each ``--source`` module's file and
        the data files its resources declare. They are resolved and listed once each, so the stale
        warning covers them.

    Raises:
        click.UsageError: If there is no input, or a ``--source`` is not a function giving a ``Source``.
        click.ClickException: If a ``--source`` module or function crashes.
        LoadError: If a file or a ``--source`` cannot be loaded.
    """
    if not files and not specs:
        raise click.UsageError("Give at least one file or --source")
    loaded = [_load_source(spec) for spec in specs]
    sources = [*(source for source, _ in loaded), *(file_source(f) for f in files)]
    found = [*files, *(file for _, file in loaded if file), *(p for s in sources for p in s.paths)]
    paths = list(dict.fromkeys(p.resolve() for p in found))
    logger.debug("inputs resolved", sources=len(sources), specs=len(specs), files=len(files), paths=len(paths))
    return sources, paths
