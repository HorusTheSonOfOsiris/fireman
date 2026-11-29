"""Test the banner."""

import click
import pytest

from fireman.main import _BANNER_LINES, _FIRE_COLOURS, _TAGLINE, banner

ART = slice(1, 1 + len(_BANNER_LINES))
TAGLINE = ART.stop


@pytest.fixture
def styled_lines() -> list[str]:
    """Banner lines with ANSI styling intact."""
    return banner().splitlines()


@pytest.fixture
def plain_lines() -> list[str]:
    """Banner lines with ANSI styling removed."""
    return click.unstyle(banner()).splitlines()


def test_banner_padded_by_blank_lines():
    """Banner is separated from surrounding output by blank lines."""
    output = banner()
    assert output.startswith("\n")
    assert output.endswith("\n\n")


def test_banner_art_in_order(plain_lines: list[str]):
    """All art lines appear, unaltered and in order."""
    assert plain_lines[ART] == list(_BANNER_LINES)


@pytest.mark.parametrize(
    ("index", "colour"),
    list(enumerate(_FIRE_COLOURS)),
    ids=[f"line{i}-colour{c}" for i, c in enumerate(_FIRE_COLOURS)],
)
def test_banner_art_line_coloured(styled_lines: list[str], index: int, colour: int):
    """Each art line is bold and uses its fire-gradient colour."""
    line = styled_lines[ART][index]
    assert f"\x1b[38;5;{colour}m" in line
    assert "\x1b[1m" in line
    assert line.endswith("\x1b[0m")


def test_banner_tagline_dim(styled_lines: list[str]):
    """Tagline is dimmed so it reads as secondary to the art."""
    assert "\x1b[2m" in styled_lines[TAGLINE]


def test_banner_tagline_centred(plain_lines: list[str]):
    """Tagline is centred under the art."""
    tagline = plain_lines[TAGLINE]
    assert tagline.strip() == _TAGLINE

    width = len(_BANNER_LINES[0])
    left = len(tagline) - len(tagline.lstrip())
    right = width - left - len(_TAGLINE)
    assert abs(left - right) <= 1


def test_banner_fits_80_columns(plain_lines: list[str]):
    """Banner fits a standard 80-column terminal."""
    assert max(map(len, plain_lines)) <= 80
