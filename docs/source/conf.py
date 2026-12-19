"""Sphinx configuration for the fireman docs."""

import os
import re
from enum import Enum
from importlib.metadata import version as _version
from pathlib import Path
from types import FunctionType
from typing import TypeAliasType
from xml.sax.saxutils import escape

from docutils.nodes import Element, inline
from sphinx.addnodes import pending_xref
from sphinx.application import Sphinx
from sphinx.environment import BuildEnvironment
from sphinx.pycode import ModuleAnalyzer
from sphinx.util.inspect import TypeAliasForwardRef

import fireman.model
from fireman.core.compiled import CompiledPolicy

project = "fireman"
author = "Jay"
copyright = "2026, Jay"
release = _version("fireman")
version = ".".join(release.split(".")[:2])

extensions = [
    "myst_parser",
    "sphinxcontrib.mermaid",
    "sphinx.ext.apidoc",
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",
    "sphinx.ext.intersphinx",
    "sphinx.ext.viewcode",
    "sphinx_design",
    "sphinx_copybutton",
]

source_suffix = {".md": "markdown", ".rst": "restructuredtext"}
templates_path = ["_templates"]
exclude_patterns = ["_build", "Thumbs.db", ".DS_Store", "api/reference/modules.rst"]

myst_enable_extensions = ["colon_fence", "deflist"]
myst_fence_as_directive = ["mermaid"]
myst_heading_anchors = 3

# Commands on the pages carry no prompt; skip line numbers and console prompt/output tokens if any appear.
copybutton_exclude = ".linenos, .gp, .go"

# Short type names that still link, and string hints such as ``m.Coverage`` (src's module alias) resolved.
python_use_unqualified_type_names = True
autodoc_preserve_defaults = True


# Fills api/reference/ at build time, one page per module; nothing there is written by hand.
# The commands have their own pages under cli/, and CompiledPolicy's page shows what its mixins add.
apidoc_modules = [
    {
        "path": "../../src/fireman",
        "destination": "api/reference",
        "exclude_patterns": [
            "**/migrations/**",
            "**/command/**",
            "**/main.py",
            "**/core/base.py",
            "**/core/classify.py",
            "**/core/placement.py",
        ],
        "separate_modules": True,
        "module_first": True,
        "automodule_options": {"members", "show-inheritance"},
    }
]


def _defined_at(target: str) -> str:
    """Where a dotted name is defined: ``fireman.model.Rule.name`` is ``fireman.model.rule.Rule.name``.

    Walks to the first class, function or type alias, which knows its module; anything else comes back unchanged.
    """
    obj: object = fireman
    _, *parts = target.split(".")
    for position, part in enumerate(parts, 1):
        obj = getattr(obj, part, None)
        if isinstance(obj, type | FunctionType | TypeAliasType):
            name = obj.__name__ if isinstance(obj, TypeAliasType) else obj.__qualname__
            return ".".join([str(obj.__module__), name, *parts[position:]])
    return target


autodoc_type_aliases = {
    **{f"m.{name}": _defined_at(f"fireman.model.{name}") for name in fireman.model.__all__},
    "TrafficRule": "fireman.core.compiled.TrafficRule",
}
# Inside ``tuple[...]`` or a union Sphinx prints an alias by its repr: make that the name, so it reads well and links.
TypeAliasForwardRef.__repr__ = lambda self: self.name
autodoc_typehints = "description"
autodoc_typehints_description_target = "documented"
autodoc_member_order = "bysource"
autodoc_default_options = {
    "members": True,
    "no-value": True,
    "ignore-module-all": True,
    # Show inherited members, up to these bases: library and builtin classes would flood the pages.
    "inherited-members": "Base, BaseModel, BaseException, DeclarativeBase, Enum, int, str, tuple",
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
html_title = "Fireman"
html_static_path = ["_static"]
html_favicon = "_static/fireman-mark.svg"
html_theme_options = {
    "light_logo": "_static/fireman-lockup-light.svg",
    "dark_logo": "_static/fireman-lockup-dark.svg",
}

# PR previews live under pr-N/ on the same site: keep them out of search, with no canonical URL or sitemap.
docs_preview = os.environ.get("DOCS_PREVIEW") == "true"
site_url = "https://horusthesonofosiris.github.io/fireman/"
html_baseurl = "" if docs_preview else site_url
html_context = {"docs_preview": docs_preview, "release": release, "site_url": site_url}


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


def _resolve_reexport(app: Sphinx, env: BuildEnvironment, node: pending_xref, contnode: Element) -> Element | None:
    """Link a re-exported name, such as ``fireman.model.Rule``, to the module that defines it.

    A hint Sphinx could not evaluate (napoleon attributes, a ``TYPE_CHECKING`` import) stays a raw ``m.X``;
    it goes through ``autodoc_type_aliases`` and shows as ``X``.
    """
    domain = env.domains.python_domain
    target = node.get("reftarget", "")
    if target in autodoc_type_aliases:
        target = autodoc_type_aliases[target]
        contnode = inline("", target.rsplit(".", 1)[1])
    elif target.startswith("fireman."):
        target = _defined_at(target)
        if target not in domain.objects:
            # A constant doesn't know its module, so look its name up among the documented ones.
            name = target.rpartition(".")[2]
            found = [
                key for key, entry in domain.objects.items() if entry.objtype == "data" and key.endswith(f".{name}")
            ]
            target = found[0] if len(found) == 1 else target
    else:
        return None
    return domain.resolve_xref(env, node.get("refdoc", ""), app.builder, node["reftype"], target, node, contnode)


def _mixin_source(app: Sphinx, modname: str) -> tuple[str, dict[str, tuple[str, int, int]]] | None:
    """Tag CompiledPolicy's mixin methods under CompiledPolicy as well, so they get a ``[source]`` link."""
    if not modname.startswith("fireman."):
        return None
    mixins = {cls.__name__ for cls in CompiledPolicy.__mro__[1:] if cls.__module__ == modname}
    if not mixins:
        return None
    analyzer = ModuleAnalyzer.for_module(modname)
    analyzer.find_tags()
    tags = dict(analyzer.tags)
    for name, tag in analyzer.tags.items():
        owner, _, member = name.partition(".")
        if owner in mixins and member:
            tags.setdefault(f"CompiledPolicy.{member}", tag)
    return analyzer.code, tags


def _write_sitemap(app: Sphinx, exception: Exception | None) -> None:
    """List every page in ``sitemap.xml``, under the same URLs as the canonical links."""
    base = app.config.html_baseurl
    if exception or not base or app.builder.format != "html":
        return
    # The theme's canonical link names an index page by its directory.
    uris = (re.sub(r"(^|/)index[.]html$", r"\1", app.builder.get_target_uri(page)) for page in app.env.found_docs)
    urls = "".join(f"  <url><loc>{escape(base + uri)}</loc></url>\n" for uri in sorted(uris))
    Path(app.outdir, "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{urls}</urlset>\n',
        encoding="utf-8",
    )


def setup(app: Sphinx) -> None:
    """Hook up the rules above."""
    app.connect("autodoc-skip-member", _skip_namedtuple_fields)
    app.connect("autodoc-process-signature", _clean_signature)
    app.connect("missing-reference", _resolve_reexport)
    app.connect("viewcode-find-source", _mixin_source)
    app.connect("build-finished", _write_sitemap)
