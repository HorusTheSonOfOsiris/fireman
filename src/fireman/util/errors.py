"""Pydantic errors as messages for people."""

from pydantic_core import ErrorDetails


def error_message(error: ErrorDetails) -> str:
    """One error's message, without the ``Value error,`` prefix pydantic puts before our own validators' text.

    Args:
        error: One entry of a ``ValidationError``'s ``errors()``.

    Returns:
        The message.
    """
    cause = error.get("ctx", {}).get("error")
    return str(cause) if error["type"] == "value_error" and cause is not None else error["msg"]
