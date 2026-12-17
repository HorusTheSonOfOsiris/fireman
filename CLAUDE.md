# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`fireman` finds shadowed, redundant, correlated, generalization and empty rules in firewall policies, based on the
FIREMAN paper. Python 3.12+ (docs build needs 3.13), managed with `uv`. Traffic is modelled as BDDs (`oxidd`).

Read before changing behaviour:

- `docs/source/concepts.md`: the residual walk, the anomalies, the default action, BDDs, scopes and name lookup,
  workspaces and the findings cache.
- `docs/source/input-format.md`: the file format, strict input and load errors.
- `docs/source/cli/`: one page per command, with real output.

## Layout

Imports flow one way: `util`, `bdd` -> `model` -> `core` -> `pipeline`, `report`, `store`, `command`.

| Path | What lives there |
| --- | --- |
| `util/` | `validators.py` (reusable validators, `ANY`, `GLOBAL`, protocol constants, `MAX_GROUP_DEPTH`), `errors.py` (`error_message`) |
| `bdd/` | `BDD` manager (`manager.py`), ranges, ICMP codec, `TrafficFormatter` |
| `model/` | Plain-data pydantic models (inputs, results), `TrafficSet`, `Inventory` cross-checks, `Usage` (name resolution) |
| `core/` | `compile_inventory` (`compiler.py`), `CompiledPolicy` and its mixins: `classify.py`, `placement.py` |
| `load/` | dlt-style input: `Resource`, `Source`, YAML/JSON/CSV readers, `LoadError`. Never imports `core` |
| `pipeline.py` | `Pipeline(name).load / run / classify`: extract, validate, merge by scope, cache lookups |
| `store/` | SQLite at `.fireman/fireman.db` (SQLAlchemy 2.0 + Alembic): workspaces and findings cache |
| `report.py` | json / yaml / rich table rendering. Rendering stays out of `core` |
| `command/` | One click command per module, added to the group in `main.py`; `errors.py` maps exceptions to exit codes |

## Commands

```sh
uv sync --all-groups                         # install runtime + dev + testing deps
uv run pytest                                # all tests
uv run pytest tests/unit/test_address_object.py::test_name_too_long   # single test
uv run pytest --cov=fireman                  # coverage
uv run ruff check --fix && uv run ruff format
uv run ty check                              # type check (strict for src/)
uv run fireman --help
prek run --all-files                         # all git hooks (prek, not pre-commit)
uv run sphinx-build -W -b html docs/source docs/build   # docs, warnings fail
uv run sphinx-autobuild docs/source docs/build --watch src   # docs, live reload
```

## Conventions enforced by tooling

- Ruff: line length 120, Google-style docstrings and type annotations required in `src/` (not in `tests/`), no imports
  inside functions (`PLC0415`), absolute imports only (`TID252`), `__all__` entries must be strings (`PLE0604`).
- `ty` runs with every rule as an error for `src/**`, and warnings fail the check.
- Commit messages must be Conventional Commits (`conventional-pre-commit` on commit-msg, `commitizen-branch` on
  pre-push), e.g. `feat(model): ...`, `test: ...`. `no-commit-to-branch` blocks commits on `main`.
- codespell runs on commit.

## Code conventions

- **Model imports.** Models live in and are exported from `fireman.model`. In `src/` outside `model`, import them as
  `from fireman import model as m` and write `m.RuleId`. Type aliases not exported from `fireman.model` (`NameT`,
  `ActionT`, `ADDRESS_LITERAL`, `ObjectT`, `ScopeT`, `Catalog`) keep submodule imports. SQLAlchemy tables likewise:
  `from fireman.store import db as dbm`, then `dbm.Workspace`. `m.` never appears in docs or examples.
- **Input models** are pydantic `BaseModel` with `ConfigDict(frozen=True, extra="forbid")`. Types holding BDDs (`BDD`,
  `TrafficSet`, `Catalog`, `CompiledPolicy`, `State`) are frozen pydantic dataclasses with `arbitrary_types_allowed`.
- **Strict input.** Validators reject bad values and never normalise them: `StrictInt`/`StrictStr`, no string-to-int
  coercion, networks with host bits set rejected, CIDR only (no netmasks, hostmasks or zero-padded prefixes).
  Validate literals with pydantic models or `TypeAdapter`s, never hand-written regex or mini-languages.
- **IPv4 only.** IPv6 addresses and IPv6-only protocols are rejected on purpose.
- **Unions** use a pydantic `Discriminator` callable (`ip_kind`, `service_kind`, `kind` for groups) so each bad value
  gives one clear error.
- **Model checks.** Each model validates what it can see on its own. Anything that needs every object (unknown names,
  kinds, cycles, depth) lives in `Inventory`, which collects all problems into one `InventoryError`.
- **Errors.** Custom exceptions live in their package's `errors.py`, never beside the code that raises them. Any
  pydantic error shown to people goes through `error_message` (drops the `Value error,` prefix).
- **Rule identity.** Findings, placements and states refer to rules by `RuleId(order_id, name)`, never by position.
  `RuleId()` is the default action.
- **BDDs** combine only when built from the same `BDD` instance (else `ValueError`). Test emptiness with
  `TrafficSet.is_empty`, not `== nothing(bdd)`.
- **Group depth.** `MAX_GROUP_DEPTH` (64) is per scope, so a chain can reach 128, within what the compiler's recursive
  `_Resolver` handles (~300). Raising the limit needs the resolver made iterative.
- **Rendering.** Every rich cell goes in as `Text`, so names with `[` or `:emoji:` print verbatim.
- **CLI errors.** Problems are collected and reported together, never fail-fast. `LoadError` (bad input files) and BDD
  out-of-memory exit 1 (`command/errors.py`); bad options, a missing workspace and bad `place`/`covered` requests exit 2.
- **Style.** Type aliases are PEP 695 `type` statements ending in `T`. Prefer regular methods; use a class method when
  there is no instance; avoid `@staticmethod`. No `assert` in `src/` (stripped by `-O`): make types non-optional or
  raise. New models are re-exported from `model/__init__.py`.
- Docstrings are succinct, with a human touch. Don't over-document.

## Store and migrations

- The store is a pure cache: a firewall's digest (fireman version, global objects, the firewall with its policies)
  decides hits, so clearing is never needed for correctness.
- During development the version doesn't change when analysis code does: after editing `core`, use
  `fireman classify --no-cache` or `fireman cache clear`.
- The schema is owned by Alembic migrations in `store/migrations/` (no `create_all`). To change a table: edit
  `store/db.py`, make sure `.fireman/fireman.db` is at the previous head (`uv run fireman load FILE`), then
  `uv run alembic revision --autogenerate -m "what changed" --rev-id 000N` from the repo root. Review the revision.

## Tests

- `tests/unit/`: model tests, using Hypothesis strategies shared in `tests/strategies.py`. Reuse or extend those
  strategies rather than defining new ones per test file. Round-trip tests parse formatted text back with the shared
  helpers in `tests/parsing.py`.
- `tests/e2e/`: CLI tests run in-process with click's `CliRunner` (`cli_runner` fixture in `tests/conftest.py`). This
  is intentional.
- `test_cli_version` reads the version from `pyproject.toml`, so keep that and the package version in sync.
- Do NOT go overboard with tests. Keep them solid and to the point covering edge cases.

## Docs

- Sphinx + MyST under `docs/source/`: `concepts.md`, `input-format.md`, `cli/` (one page per command), `api/`
  (walkthroughs, plus the generated `api/reference/`) and `extending/`.
- `api/reference/` is written by `sphinx.ext.apidoc` on every build, one `.rst` page per module, and gitignored. Never
  edit or commit it: change the docstring, or `apidoc_modules` in `conf.py`. `command/`, `main.py`, migrations
  and the `CompiledPolicy` mixins are left out. Add a new mixin's module to `exclude_patterns`: its methods show on
  `CompiledPolicy` (`inherited-members`).
- Each object is documented once, at its defining module (`ignore-module-all`). Links to a re-exported name, such as
  `fireman.model.Rule.name`, resolve there. Exception: for `source` and `resource`, which share their module's name,
  link to `fireman.load.source.source`. A link that doesn't resolve gives no warning; `sphinx-build -n` lists them.
- Examples live in `docs/examples/`, are runnable as is, and are tested by `tests/e2e/test_docs_*.py`. Change an
  example and its test together. Examples write output with `click.echo`, not `print` (rich tables still go through
  `Console().print`).
- Output blocks are real runs at `COLUMNS=120`; re-capture them when output changes.
- Commands are written as plain `fireman` (PyPI install), not `uv run fireman`.
- "Fireman" in prose, `fireman` as code. Definition-list terms are bold and capitalised (`**Policies**`).
- Docs and examples name models plainly: "the `Inventory` model" in prose, `from fireman.model import Rule` in code,
  the rest from `fireman`.
- Mermaid diagrams aren't checked by the build; check them by eye.
- The Sphinx config resolves `m.X` hints (`autodoc_type_aliases`) and shows type aliases unqualified. A new alias
  needs a docstring under it, or it is silently left out of the reference. Names an alias uses must be real imports, not
  `TYPE_CHECKING` ones: autodoc evaluates them and the build crashes.
