"""Sphinx configuration for the fireman docs."""

from enum import Enum
from importlib.metadata import version as _version
from typing import TypeAliasType

from docutils.nodes import Element, inline
from sphinx.addnodes import pending_xref
from sphinx.application import Sphinx
from sphinx.environment import BuildEnvironment

import fireman.model

project = "fireman"
author = "Jay"
copyright = "2026, Jay"
release = _version("fireman")
version = ".".join(release.split(".")[:2])

extensions = [
    "myst_parser",
    "sphinxcontrib.mermaid",
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",
    "sphinx.ext.intersphinx",
    "sphinx_design",
    "sphinx_copybutton",
]

source_suffix = {".md": "markdown", ".rst": "restructuredtext"}
templates_path = ["_templates"]
exclude_patterns = ["_build", "Thumbs.db", ".DS_Store"]

myst_enable_extensions = ["colon_fence", "deflist"]
myst_fence_as_directive = ["mermaid"]
myst_heading_anchors = 3

# Commands on the pages carry no prompt; skip line numbers and console prompt/output tokens if any appear.
copybutton_exclude = ".linenos, .gp, .go"

# Short type names that still link, and string hints such as ``m.Coverage`` (src's module alias) resolved.
python_use_unqualified_type_names = True
autodoc_preserve_defaults = True


def _model_target(name: str) -> str:
    """Where ``fireman.model.<name>`` is documented: the package, or for a type alias its own module."""
    obj = getattr(fireman.model, name)
    module = obj.__module__ if isinstance(obj, TypeAliasType) else "fireman.model"
    return f"{module}.{name}"


autodoc_type_aliases = {
    **{f"m.{name}": _model_target(name) for name in fireman.model.__all__},
    "TrafficRule": "fireman.core.compiled.TrafficRule",
}
autodoc_typehints = "description"
autodoc_typehints_description_target = "documented"
autodoc_member_order = "bysource"
autodoc_default_options = {
    "members": True,
    "no-value": True,
    "exclude-members": "model_config, model_fields, model_computed_fields, model_post_init",
}
napoleon_google_docstring = True
napoleon_numpy_docstring = False

intersphinx_mapping = {
    "python": ("https://docs.python.org/3", None),
    "pydantic": ("https://docs.pydantic.dev/latest", None),
    "sqlalchemy": ("https://docs.sqlalchemy.org/en/20", None),
}

html_theme = "shibuya"
html_title = f"fireman {release}"
html_static_path = ["_static"]
html_favicon = "_static/fireman-mark.svg"
html_theme_options = {
    "light_logo": "_static/fireman-lockup-light.svg",
    "dark_logo": "_static/fireman-lockup-dark.svg",
}


def _skip_namedtuple_fields(app: Sphinx, what: str, name: str, obj: object, skip: bool, options: object) -> bool | None:
    """Hide the "Alias for field number N" entries; the class docstring lists the fields."""
    if what == "class" and (getattr(obj, "__doc__", None) or "").startswith("Alias for field number"):
        return True
    return None


def _clean_signature(
    app: Sphinx,
    what: str,
    name: str,
    obj: object,
    options: object,
    signature: str | None,
    return_annotation: str | None,
) -> tuple[str | None, str | None] | None:
    """Drop the enum's ``(*values)`` and show the empty tuple a pydantic ``default_factory=tuple`` stands for."""
    if what == "class" and isinstance(obj, type) and issubclass(obj, Enum):
        return "", None
    if signature and "<factory>" in signature:
        return signature.replace("<factory>", "()"), return_annotation
    return None


def _resolve_model_target(app: Sphinx, env: BuildEnvironment, node: pending_xref, contnode: Element) -> Element | None:
    """Link ``fireman.model.<module>.X`` to ``fireman.model.X``, where the package documents what it exports.

    A hint Sphinx could not evaluate (napoleon attributes, a ``TYPE_CHECKING`` import) stays a raw ``m.X``;
    it goes through ``autodoc_type_aliases`` and shows as ``X``.
    """
    target = node.get("reftarget", "")
    if target in autodoc_type_aliases:
        target = autodoc_type_aliases[target]
        contnode = inline("", target.rsplit(".", 1)[1])
    elif target.startswith("fireman.model.") and target.count(".") >= 3:
        target = f"fireman.model.{target.rsplit('.', 1)[1]}"
    else:
        return None
    return env.get_domain("py").resolve_xref(
        env, node.get("refdoc", ""), app.builder, node["reftype"], target, node, contnode
    )


def setup(app: Sphinx) -> None:
    """Hook up the rules above."""
    app.connect("autodoc-skip-member", _skip_namedtuple_fields)
    app.connect("autodoc-process-signature", _clean_signature)
    app.connect("missing-reference", _resolve_model_target)
