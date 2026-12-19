"""Logging module."""

from __future__ import annotations

import sys
from enum import IntEnum

import structlog
from pydantic_core import to_jsonable_python


class LogLevelEnum(IntEnum):
    """Log level enum."""

    DEBUG = 10
    INFO = 20
    WARNING = 30
    ERROR = 40
    CRITICAL = 50


def _stderr_logger(*args: object) -> structlog.PrintLogger:
    """Make a logger on the current `sys.stderr`, so redirected or closed streams don't go stale."""
    return structlog.PrintLogger(sys.stderr)


def configure_logging(level: LogLevelEnum = LogLevelEnum.WARNING) -> None:
    """Configure structlog with the specified logging level.

    This replaces structlog's global configuration, so skip it if your application configures structlog itself.

    Args:
        level: Minimum severity to emit. Valid values are `DEBUG`,
            `INFO`, `WARNING`, `ERROR`, or `CRITICAL`.
    """
    shared_processors = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.StackInfoRenderer(),
        structlog.dev.set_exc_info,
        structlog.processors.TimeStamper(fmt="%Y-%m-%d %H:%M:%S", utc=False),
    ]
    if sys.stderr is not None and sys.stderr.isatty():
        processors = shared_processors + [
            structlog.dev.ConsoleRenderer(exception_formatter=structlog.dev.RichTracebackFormatter(show_locals=False))
        ]
    else:
        processors = shared_processors + [
            structlog.processors.ExceptionRenderer(structlog.tracebacks.ExceptionDictTransformer(show_locals=False)),
            structlog.processors.JSONRenderer(default=lambda obj: to_jsonable_python(obj, fallback=repr)),
        ]
    structlog.configure(
        processors=processors,
        wrapper_class=structlog.make_filtering_bound_logger(level),
        context_class=dict,
        logger_factory=_stderr_logger,
        cache_logger_on_first_use=False,
    )
