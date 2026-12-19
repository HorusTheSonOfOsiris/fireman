---
description: >-
  Load firewall rules from CSV exports into Fireman with a Python source, from the command line or Python, and see how bad rows are reported.
---

# Example: CSV exports

A data-centre firewall, `dc`, is managed with a tool that exports everything as
CSV: one file each for hosts, services, groups and the rule base. This page
reads all four into Fireman with one source, loads it from the command line
and from Python, and shows what a broken row reports.

Save these files into one folder: the source `csv_source.py`, the export
(`hosts.csv`, `services.csv`, `groups.csv` and `rules.csv`), `bad-rules.csv`, a
copy of the rule base with broken rows, and `classify_csv.py`, the Python
version.

:::{dropdown} `csv_source.py`

```{literalinclude} ../../examples/extending/csv/csv_source.py
:language: python
```

:::

:::{dropdown} `hosts.csv`

```{literalinclude} ../../examples/extending/csv/hosts.csv
:language: text
```

:::

:::{dropdown} `services.csv`

```{literalinclude} ../../examples/extending/csv/services.csv
:language: text
```

:::

:::{dropdown} `groups.csv`

```{literalinclude} ../../examples/extending/csv/groups.csv
:language: text
```

:::

:::{dropdown} `rules.csv`

```{literalinclude} ../../examples/extending/csv/rules.csv
:language: text
```

:::

:::{dropdown} `bad-rules.csv`

```{literalinclude} ../../examples/extending/csv/bad-rules.csv
:language: text
```

:::

:::{dropdown} `classify_csv.py`

```{literalinclude} ../../examples/extending/csv/classify_csv.py
:language: python
```

:::

## The export

The tool has its own conventions, and none of them is Fireman's:

- Columns have their own names, some with spaces (`Rule Name`).
- A cell holding several values separates them with semicolons.
- Ports are written `proto/port`: `tcp/443`, `tcp/8000-8080`, `udp/53`,
  `icmp/8` (an ICMP type) or a bare protocol name such as `gre`.
- Actions are `permit` and `deny`.
- In the rule base, a service with a slash is an inline port; anything else is
  a service name. `any` means anything, as in Fireman.

Hosts become address objects. A host may have several addresses:

```{literalinclude} ../../examples/extending/csv/hosts.csv
:language: text
```

Services:

```{literalinclude} ../../examples/extending/csv/services.csv
:language: text
```

Groups have a type, members and exceptions. `backend` is every server except
the web servers:

```{literalinclude} ../../examples/extending/csv/groups.csv
:language: text
```

The rule base, matched top to bottom by `Seq`:

```{literalinclude} ../../examples/extending/csv/rules.csv
:language: text
```

Three of these rules are mistakes, as `classify` will show.

## The source

Here is the whole module. It has three parts: schemas that describe the
export's rows, converters that turn a row into Fireman's
{doc}`input format <../input-format>`, and the source that ties each file to a
section and a scope.

```{literalinclude} ../../examples/extending/csv/csv_source.py
:language: python
```

### Row schemas

Each schema is a pydantic model of one row, with `Field(alias=...)` mapping the
export's column names to Python names. Pydantic does the routine checks, so
the converters don't have to:

- `CellListT` splits a semicolon-separated cell into a list before validation,
  and `min_length=1` rejects an empty one.
- `Literal["permit", "deny"]` rejects any other action, naming the column.
- `seq: int` accepts the text `"10"`, since your schema can be lenient even
  though Fireman's models are not.
- Columns the schema doesn't name, such as `Comment` in `hosts.csv`, are
  ignored.

### Converters

Each `to_*` function takes a validated row and returns a dictionary laid out
exactly like an item in a YAML file. `entry` does the real parsing: it turns
`tcp/8000-8080` into `{"protocol": 6, "ports": [8000, 8080]}`, `icmp/8` into
`{"protocol": 1, "icmp_type": 8}` and `gre` into `{"protocol": 47}`. A bare
`tcp` or `udp` means every port.

Anything it can't read raises a `ValueError` with a message for a person, which
becomes a problem for that row. It leaves range checks, such as whether a port
is at most 65535, to Fireman.

### The structure: `dc()`

`dc()` yields one `csv_file` resource per file. The three object files have no
firewall, so they become global objects. The rule base is scoped to
`firewall="dc", policy="inbound"`. Each file is found next to the module with
`Path(__file__).with_name(...)`, so the source works from any directory.
`csv_file` records each file it reads, so editing a CSV after `fireman load`
gives the stale-workspace warning.

`dc` takes the rule file as an argument with a default, so `dc()` reads the
real export and `dc_bad()` the broken copy. `fireman load --source` needs a
function it can call without arguments, and both qualify.

## Load it from the command line

From the folder holding the files:

```sh
fireman load --source csv_source.dc
fireman classify
```

```text
Loaded workspace 'default': 1 firewalls, 1 policies, 8 rules, 16 objects.
                                                  Findings
┏━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Firewall ┃ Policy  ┃ Rule                              ┃ Anomaly    ┃ Related                             ┃
┡━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ dc       │ inbound │ allow-partner-https (order_id 20) │ redundant  │ allow-web (order_id 10)             │
├──────────┼─────────┼───────────────────────────────────┼────────────┼─────────────────────────────────────┤
│ dc       │ inbound │ block-ssh (order_id 60)           │ correlated │ allow-mgmt (order_id 50)            │
├──────────┼─────────┼───────────────────────────────────┼────────────┼─────────────────────────────────────┤
│ dc       │ inbound │ allow-partner-db (order_id 80)    │ shadowed   │ block-partner-backend (order_id 30) │
└──────────┴─────────┴───────────────────────────────────┴────────────┴─────────────────────────────────────┘
0 of 1 firewall from cache
```

The 16 objects are the 5 hosts, 8 services and 3 groups. What the findings
mean:

**Redundant**
: `allow-partner-https` lets partners reach the web servers on HTTPS, but
`allow-web` already lets anyone do that. Deleting it changes nothing.

**Correlated**
: `block-ssh` denies SSH to every server, but `allow-mgmt` comes first and
accepts SSH from the jump hosts. If the intent was "SSH only from `mgmt`",
the order is right; if it was "no SSH at all", it isn't.

**Shadowed**
: `allow-partner-db` is meant to let partners reach the database, but
`block-partner-backend` already denies partners everything on the backend,
which includes `dc-db`. The rule never fires.

`block-telnet` uses an inline `tcp/23`, and the converter turned it into an
entry, so it needs no service object.

## Load it from Python

`classify_csv.py` imports the source module, loads it, classifies it, then
tries the broken variant:

```{literalinclude} ../../examples/extending/csv/classify_csv.py
:language: python
```

Run it from the same folder with `python classify_csv.py`:

```text
global objects: 16
dc/inbound: 8 rules
dc/inbound allow-partner-https: redundant (allow-web)
dc/inbound block-ssh: correlated (allow-mgmt)
dc/inbound allow-partner-db: shadowed (block-partner-backend)
bad-rules.csv: 3 problems
  dc/inbound/rules[1].Action: Input should be 'permit' or 'deny'
  dc/inbound/rules[2]: port 'postgres' is not a number
  dc/inbound rule 'allow-admin' (order_id 40) services.0.entry.port.ports: port 70000 is outside 0-65535 [rules[3]]
```

## A broken export

`bad-rules.csv` has a mistake in each of its last three rows, one for each
layer that checks it:

```{literalinclude} ../../examples/extending/csv/bad-rules.csv
:language: text
```

```sh
fireman load --source csv_source.dc_bad
```

```text
                                                      Problems
┏━━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Scope      ┃ Kind ┃ Name                      ┃ Field                       ┃ Problem                            ┃
┡━━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ dc/inbound │ rule │ allow-admin (order_id 40) │ services.0.entry.port.ports │ port 70000 is outside 0-65535      │
├────────────┼──────┼───────────────────────────┼─────────────────────────────┼────────────────────────────────────┤
│ dc/inbound │ rule │ index 1                   │ Action                      │ Input should be 'permit' or 'deny' │
├────────────┼──────┼───────────────────────────┼─────────────────────────────┼────────────────────────────────────┤
│ dc/inbound │ rule │ index 2                   │                             │ port 'postgres' is not a number    │
└────────────┴──────┴───────────────────────────┴─────────────────────────────┴────────────────────────────────────┘
3 problems; nothing was loaded.
```

The command exits 1 and stores nothing. Each row is one problem, with its scope,
its kind, its name, the field and the message. A rule that gets as far as
Fireman's models is shown by its name and `order_id`, as `allow-admin (order_id 40)`.
A row without a name is shown by its position, counted from 0, so `index 1` is
the second data row, line 3 of the file. Rows with a name come first in their
scope:

**The schema**
: `index 1` says `allow`. The field is `Action`, the export's own column
name, because the schema found it.

**The converter**
: `index 2` has `tcp/postgres`. `entry` raised a `ValueError`, so the
message is the converter's own, with no field path.

**Fireman's models**
: The `allow-admin` row has `tcp/70000`. The converter passed it on, and Fireman's
`Rule` rejected it. The field is in Fireman's format: the first service,
read as a port entry.

The first row is fine, and the names in the rows are not checked yet: that
happens only once every row is valid.
