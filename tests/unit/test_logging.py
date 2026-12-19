import contextlib
import importlib
import io
from collections.abc import Iterator
from pathlib import Path

import pytest
import structlog

import fireman
from fireman import BDDManager, Pipeline, yaml_file

ESTATE = Path(__file__).parents[2] / "docs" / "examples" / "estate.yaml"


@pytest.fixture(autouse=True)
def _restore_structlog() -> Iterator[None]:
    saved = structlog.get_config()
    structlog.reset_defaults()
    yield
    structlog.configure(**saved)


def test_import_keeps_library_quiet(capfd: pytest.CaptureFixture[str]):
    importlib.reload(fireman)
    Pipeline().run(yaml_file(ESTATE), bdd=BDDManager())
    assert capfd.readouterr() == ("", "")


def test_default_warns_to_stderr(capfd: pytest.CaptureFixture[str]):
    importlib.reload(fireman)
    structlog.get_logger().warning("careful")
    out, err = capfd.readouterr()
    assert out == ""
    assert "careful" in err


def test_stderr_looked_up_per_logger():
    fireman.configure_logging()
    with contextlib.redirect_stderr(io.StringIO()) as buf:
        structlog.get_logger().warning("redirected")
    assert "redirected" in buf.getvalue()


def test_import_keeps_app_config():
    structlog.configure(processors=[structlog.processors.JSONRenderer()])
    config = structlog.get_config()
    importlib.reload(fireman)
    assert structlog.get_config() == config
