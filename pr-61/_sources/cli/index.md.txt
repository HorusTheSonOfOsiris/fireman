---
description: >-
  Command line reference for Fireman: load firewall policies, find shadowed and redundant rules, check coverage and place new rules.
---

# Command line

The `fireman` command works in two steps: `fireman load` reads your files once,
and every other command asks questions of what it stored. The pages in this part
use the sample estate, `estate.yaml`, and assume it is in the current directory:

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

```sh
fireman load estate.yaml                               # validate and store
fireman classify                                       # find anomalies
fireman usage web-servers --firewall edge              # what uses a name
fireman place --firewall edge --policy inbound \
  --action accept --src lan --dst dmz --tcp 8080       # where would a rule go
fireman covered --firewall edge --policy inbound \
  --action accept --src lan --dst dmz-hosts --service ssh   # is it allowed already
```

{doc}`load`
: Validate YAML, JSON or your own sources and store them as a workspace.

{doc}`list`
: List the firewalls, policies and rules a workspace holds.

{doc}`fireman classify <classify>`
: Report shadowed, redundant, correlated, generalization and empty rules.

{doc}`fireman place <place>`
: Show where a new rule would go, or which rule to widen.

{doc}`fireman covered <covered>`
: Check whether a policy, or a path of them, already gives some traffic the
action you want.

{doc}`usage`
: List the groups and rules that use a name, directly or through groups.

{doc}`cache`
: Delete stored workspaces and cached findings.

## Workspaces

`fireman load` stores the validated estate as a named workspace in
`.fireman/fireman.db`, under the directory you run it from. Run every command
from that same directory. The name is `default` unless you pass `--name`, and
every command takes `--name` to pick one:

```sh
fireman load estate.yaml --name lab
fireman classify --name lab
```

Loading a name again replaces it. A failed load stores nothing and leaves the
old workspace as it was. Names follow the same rule as object names: no leading
or trailing whitespace.

The other commands never read your files again. If a file you loaded changes, disappears or
can't be read, they print a warning on stderr, then carry on with the stored copy:

```text
warning: sources changed since load; run `fireman load`
  /home/me/fw/estate.yaml
```

Run `fireman load` again to pick up the change.

## How `load` and `classify` fit together

`classify` keeps a findings cache next to the workspaces, keyed by a digest of
each firewall (see {doc}`Concepts <../concepts>`). Only firewalls whose digest is not
cached are compiled, one at a time, each in a fresh BDD manager.

```mermaid
sequenceDiagram
    actor You
    participant CLI as fireman
    participant Pipeline
    participant Store as Store (.fireman/fireman.db)

    You->>CLI: fireman load estate.yaml
    CLI->>CLI: file_source(estate.yaml)
    CLI->>Pipeline: load(source)
    Pipeline-->>CLI: Inventory (or LoadError, exit 1)
    CLI->>Store: save_workspace("default", inventory, files)
    CLI-->>You: Loaded workspace 'default': ...

    You->>CLI: fireman classify
    CLI->>Store: open_workspace("default")
    Store-->>CLI: Inventory (+ stale-file warning)
    CLI->>Pipeline: classify(inventory, make_bdd, store)
    loop each firewall
        Pipeline->>Store: digest(firewall), findings(digest)
        alt cached
            Store-->>Pipeline: findings
        else not cached
            Pipeline->>Pipeline: compile in a fresh BDD, classify
        end
    end
    Pipeline->>Store: save(new findings)
    Pipeline-->>CLI: findings per policy
    CLI-->>You: table, JSON or YAML
```

## Global options

These go before the command name, e.g. `fireman --bdd-nodes 268435456 classify`.

| Option        | Meaning                               | Default    |
| ------------- | ------------------------------------- | ---------- |
| `--bdd-nodes` | Most BDD nodes one manager may hold   | `67108864` |
| `--bdd-cache` | Size of the BDD operation cache       | `1048576`  |
| `--log-level` | Log verbosity, written to stderr      | `WARNING`  |
| `--version`   | Print the version and exit            |            |
| `--help`      | Show help; works on every command too |            |

The node ceiling is not allocated up front, so the default is cheap. You only
need to raise it for very large estates. When a firewall needs more, the
command stops with a hint and exits 1:

```text
Error: BDD ran out of nodes (100); raise --bdd-nodes, e.g. fireman --bdd-nodes 400 ...
```

A bigger `--bdd-cache` can speed up large runs at the cost of memory.

`--log-level` takes `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL`, in any
case. Logs go to stderr, so command output on stdout stays clean for scripts.
On a terminal they are human-readable; when stderr is redirected they are one
JSON object per line. Problems Fireman already reports, such as bad input
files, add nothing at the default level; use `--log-level debug` to see the
full traceback behind them.

(output-formats)=

## Output formats

`classify`, `place`, `covered` and `usage` take `--format table|json|yaml`. The
default `table` is for reading. JSON and YAML carry the same data for scripts,
plus the traffic of each decision in full. Tables follow the terminal width
and wrap long cells onto more lines when it is narrow; nothing is cut off.

A `classify` or `list rules` table that won't fit on the terminal opens in your
pager (`PAGER`, or `less`); a shorter one, or piped output, prints directly. If
your pager shows colour codes or box lines as junk, pass `--no-style` for plain
text and plain box characters. On Windows, where the pager is `more`, a paged
table is always plain.

### Rule labels

Tables show a rule by its name when it has one, and always keep its `order_id`:

**Named rule**
: `allow-web (order_id 20)`

**Unnamed rule**
: `order_id 20`

**Default action**
: `default action`, what the policy does with traffic no rule matches (see [the default action](../concepts.md#the-default-action)).

**Undecided**
: `undecided (default action unknown)`, traffic no rule decides because the policy's `default_action` is `unknown`.

The `order_id` stays next to the name because names are optional and only
unique within a policy, while every rule has an `order_id`. It is also the number
you look up on the firewall. JSON and YAML carry both as separate fields, with
`name: null` for an unnamed rule:

```yaml
rule:
  order_id: 20
  name: allow-web
```

## Exit codes

| Code | Meaning                                                                                                                                                                                                                                                                                                                                                                                           |
| ---- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | Success. For `covered`: every request is covered.                                                                                                                                                                                                                                                                                                                                                 |
| 1    | `load` found problems in the input (nothing stored); a `load --source` module or function raised (`Error: --source SPEC: Type: message`); a file `load` watches can't be read when it stores the workspace (`Error: cannot read recorded file 'PATH': reason`, nothing stored); the BDD ran out of nodes; `covered`: at least one request is not covered; a `cache clear` prompt was answered no. |
| 2    | Usage error: a bad option or value, no workspace (run `fireman load`), an unknown firewall, policy or name, or a bad request for `place` or `covered`.                                                                                                                                                                                                                                            |

Errors go to stderr, results to stdout. The one exception is `load --format json` or `yaml`, which
prints the problems of a failed load on stdout, so a script can read them.

```{toctree}
:hidden:

load
list
fireman classify <classify>
fireman place <place>
fireman covered <covered>
usage
cache
```
