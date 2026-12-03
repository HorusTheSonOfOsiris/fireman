---
description: >-
  Fireman finds shadowed, redundant and correlated firewall rules in policies written in its YAML or JSON format. A Python CLI and library.
---

# Find shadowed and redundant firewall rules

Fireman reads your firewall policies and points at the rules that don't do what
they seem to. It follows the FIREMAN (FIREwall Modelling and ANalysis) paper:
each policy is walked in order with every rule turned into an exact set of
packets, so overlaps between address ranges, groups, port ranges and negated
fields are worked out, never guessed.

For each rule it can report:

**Shadowed**
: The rule never fires, and earlier rules give some of its traffic the other
action. Usually a mistake.

**Redundant**
: Removing the rule changes nothing: earlier rules already give its traffic
the same action, or later rules would once it is gone.

**Correlated**
: The rule overlaps an earlier rule with the other action, so their order
decides what the overlap gets.

**Generalization**
: The rule also contains the whole of that earlier rule: a narrow exception
before a broad rule. Often intended, worth a look.

**Empty**
: The rule matches no traffic, for example through a group that excludes
everything it includes.

It also answers the everyday questions: is this traffic already allowed
(`fireman covered`), where would a new rule go (`fireman place`), and what uses
this object (`fireman usage`).

## Install

Fireman needs Python 3.12 or newer and is published on PyPI. To get the
`fireman` command on its own, install it as a tool with
[uv](https://docs.astral.sh/uv/) or pipx:

```sh
uv tool install fireman
fireman --help
```

To use it from your own Python code, add it to your project instead:

```sh
uv add fireman        # or: pip install fireman
```

Working on Fireman itself? Clone the repository and run `uv sync --all-groups`.

## Quickstart

The docs use one small sample estate with one firewall and two policies,
`estate.yaml`:

:::{dropdown} `estate.yaml`

```{literalinclude} ../examples/estate.yaml
:language: yaml
```

:::

Fetch it, load it, then classify it:

```sh
curl -fO https://raw.githubusercontent.com/HorusTheSonOfOsiris/fireman/main/docs/examples/estate.yaml
fireman load estate.yaml
fireman classify
```

```text
Loaded workspace 'default': 1 firewalls, 2 policies, 10 rules, 10 objects.
                                                Findings
┏━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Firewall ┃ Policy  ┃ Rule                              ┃ Anomaly        ┃ Related                     ┃
┡━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ edge     │ inbound │ allow-web (order_id 20)           │ generalization │ block-abusers (order_id 10) │
├──────────┼─────────┼───────────────────────────────────┼────────────────┼─────────────────────────────┤
│ edge     │ inbound │ allow-web (order_id 20)           │ correlated     │ block-abusers (order_id 10) │
├──────────┼─────────┼───────────────────────────────────┼────────────────┼─────────────────────────────┤
│ edge     │ inbound │ allow-partner-https (order_id 30) │ redundant      │ allow-web (order_id 20)     │
├──────────┼─────────┼───────────────────────────────────┼────────────────┼─────────────────────────────┤
│ edge     │ inbound │ block-scanners (order_id 40)      │ shadowed       │ allow-web (order_id 20)     │
├──────────┼─────────┼───────────────────────────────────┼────────────────┼─────────────────────────────┤
│ edge     │ inbound │ allow-partner-api (order_id 50)   │ redundant      │ allow-web (order_id 20)     │
└──────────┴─────────┴───────────────────────────────────┴────────────────┴─────────────────────────────┘
0 of 1 firewall from cache
```

`load` validates the file and keeps it as a workspace in `.fireman/` in the
current directory; every other command reads from there, so you load once and
ask many questions. The `outbound` policy is clean, so it has no rows. The
last line goes to stderr: how many firewalls `classify` took from its cache.

## Where to go next

{doc}`Concepts <concepts>`
: How Fireman walks a policy, what each anomaly means exactly, and how names
and workspaces work. Read this first.

{doc}`input-format`
: Every field of the YAML and JSON input, and the errors you get when
something is off.

{doc}`cli/index`
: Running the commands and reading their output.

{doc}`api/index`
: Using Fireman from Python scripts.

{doc}`extending/index`
: Reading your own formats (CSV, XML, a vendor export) by writing a source.

```{toctree}
:hidden:
:maxdepth: 2

Concepts <concepts>
input-format
cli/index
api/index
extending/index
```
