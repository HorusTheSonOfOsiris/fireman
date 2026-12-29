---
description: >-
  Build Fireman resources in Python: turn CSV rows into hosts, networks and rules, one stream of items per section and scope.
---

# Resources

A resource is one stream of raw items for one section in one scope. This page
builds resources step by step. Every snippet comes from one script,
`resources.py`, which reads `hosts.csv`, `excel-hosts.csv` and `networks.csv`.
Put the four files in one folder and run `python resources.py` to see the same output:

:::{dropdown} `resources.py`

```{literalinclude} ../../examples/extending/resources.py
:language: python
```

:::

:::{dropdown} `hosts.csv`

```{literalinclude} ../../examples/extending/hosts.csv
:language: text
```

:::

:::{dropdown} `excel-hosts.csv`

```{literalinclude} ../../examples/extending/excel-hosts.csv
:language: text
```

:::

:::{dropdown} `networks.csv`

```{literalinclude} ../../examples/extending/networks.csv
:language: text
```

:::

The script starts with these imports:

```{literalinclude} ../../examples/extending/resources.py
:language: python
:start-at: import functools
:end-before: "# 1. A resource"
```

## A resource from a generator

Decorate a generator function with `@resource(name)`. The name is the section
the items belong to: `addresses`, `fqdns`, `services`, `groups` or `rules`.
The function can take any arguments:

```{literalinclude} ../../examples/extending/resources.py
:language: python
:start-after: "# 1. A resource from a generator"
:end-before: "# 2. Scopes"
```

```text
addresses global
0 {'name': 'site-0', 'values': ['10.0.0.0/16']}
1 {'name': 'site-1', 'values': ['10.1.0.0/16']}
```

Calling `subnets("site", 2)` runs nothing. It returns a `Resource` that
remembers the call, and the generator runs each time the resource is
extracted. `Pipeline.load` extracts each resource once.

`extract()` returns an `Extracted` tuple: `items`, the items that came through
with their index, and `problems`, one `Problem` per thing that went wrong.
You rarely call it yourself, but it's the quickest way to check a resource
while you write it.

These items are already in Fireman's shape (see {doc}`../input-format`), so
this resource needs no converter. Converters may also return model instances
such as `AddressObject(...)`, or use the builders `tcp()`, `udp()` and `icmp()`
for service entries; Fireman accepts both. The difference shows when a value is
bad: a builder or model fails inside your converter, so the problem names only
the entry's own field (`services[0].ports`), while a plain dict is checked by
Fireman with its full path (`services[0].entries.0.port.ports`). The examples
here return dicts for that reason.

## Scopes

Where the items belong is fixed when you declare the resource:

| Declared with                       | Scope          | Holds                      |
| ----------------------------------- | -------------- | -------------------------- |
| neither                             | `global`       | global objects             |
| `firewall="edge"`                   | `edge`         | objects of firewall `edge` |
| `firewall="edge", policy="inbound"` | `edge/inbound` | rules of policy `inbound`  |

Rules need both a firewall and a policy, and objects never take a policy. The
`scope` property reads as in the table, and every problem starts with it.

A `rules` resource can also say what its policy does with traffic no rule
matches: `default_action="accept"`, `"deny"` or `"unknown"`. Use `"unknown"`
when the export doesn't say and you can't be sure. If no resource of a policy
sets one, it is `deny`; if two set different values, that is a load problem.
Objects never take one.

```{literalinclude} ../../examples/extending/resources.py
:language: python
:start-after: "# 2. Scopes"
:end-before: "# 3. A schema"
```

```text
edge edge/inbound
core/outbound
unknown
rules: need both a firewall and a policy
```

Nothing is checked when the resource is created, so `homeless_rules()` is
fine until it is loaded. `Pipeline.load` (and `fireman load`) then reports the
scope of every resource as a `Problem` in the `LoadError`, together with the
other problems and without reading that resource. The problem has no scope or
index, since it is about the resource, not an item. Firewall and policy names
follow the usual [name rules](../input-format.md#names); a bad name, or a
resource name other than the five above, is rejected when the resource is
created. The `scope` property still gives the best label it can, so an unscoped
`rules` resource reads `global`.

The decorator fixes the scope for every call. When the scopes come from the
data itself, say one policy per element of an XML file, leave the decorator's
scope out and call `scoped` on the resource. It returns a new resource with that
firewall and policy (both default to none) and keeps the function, schema,
converters and paths. It keeps the `default_action` too, unless you pass a new one:

```python
@resource("rules")
def export_rules(export, device): ...


for device in devices(export):
    yield export_rules(export, device).scoped(firewall=device.name, policy="in")
```

`edge_rules().scoped(firewall="core", policy="outbound")` above is
`core/outbound`. Calling `export_rules(export, device)` without `scoped` is a
load error.

## A schema and converters

Raw data rarely matches Fireman's format. Two things bridge the gap:

**Schema**
: A pydantic model of your raw item, passed as `schema=`. Each item goes
through `model_validate` first, so a bad row is reported with your own
field names, and the converters get a typed object.

**Converters**
: Functions added with `add_map`, each taking the previous result. They run
in the order you add them, after the schema.

`add_map` returns a new resource with the converter appended, so calls
daisy-chain: `hosts().add_map(to_address).add_map(tag)` runs `to_address` on
each item, then `tag` on its result. Chain as many as you need; each step
stays a small function you can test on its own. The original resource is left
alone, so you can also build variants from one base:

```{literalinclude} ../../examples/extending/resources.py
:language: python
:start-after: "# 3. A schema and converters"
:end-before: "# 4. Which exceptions"
```

```text
0 2
0 {'name': 'lab-nas', 'values': ['10.0.0.5']}
2 {'name': 'lab-scanner', 'values': ['10.0.0.7']}
global/addresses[1].ip: Field required
```

The printer row has no `ip`, so the schema rejects it and the converters never
see it. The scanner keeps index 2: an item's index is its position in what the
resource yielded, never renumbered when earlier items fail. Problems found
later by Fireman's own models use the same index.

The schema is yours, so it can be as lax as your data needs. Pydantic's
default mode turns the string `"10"` into the integer `10`, for example, and
ignores extra fields such as `rack`. Fireman's models stay strict either way.
Add `model_config = ConfigDict(extra="forbid")` to your schema if unknown
columns should be errors.

## Which exceptions become problems

A converter reports a bad item by raising. These become a `Problem` for that
item, and loading carries on with the next one:

**ValueError**
: The message is used as is. Raise it with a clear message for anything your
converter rejects. Pydantic's `ValidationError` is a `ValueError` too, and
gives one problem per error, with its field path.

**TypeError**
: Usually a value of the wrong type in your data.

**KeyError**
: A missing key. The problem reads `missing key 'ip'`.

```{literalinclude} ../../examples/extending/resources.py
:language: python
:start-after: "# 4. Which exceptions become problems"
:end-before: "# 5. csv_file"
```

```text
global/addresses[1]: missing key 'ip'
global/addresses[2]: laptop uses a home network address
global/addresses[3]: unsupported operand type(s) for +: 'NoneType' and 'str'
propagated: 'NoneType' object has no attribute 'strip'
```

Any other exception, such as the `AttributeError` above, is a bug in the
converter, and it propagates.

An error from the generator itself is reported too, once for the whole
resource: `OSError` (a missing file), `csv.Error`, `ValueError`, `TypeError` and
`KeyError` become one problem with no index, such as
`global/addresses: [Errno 2] No such file or directory: 'hosts.csv'`. The items
yielded before the error are kept and that resource stops. Keep the reading in
the generator and every check that can fail per item in a converter or the
schema.

`missing key 'ip'` doesn't say which record is meant. When a missing key is
likely, check for it and raise a `ValueError` that names the record.

## csv_file

`csv_file(path, name, *, schema=None, firewall=None, policy=None, default_action=None, delimiter=",", encoding="utf-8-sig")`
is a ready-made resource for CSV files with a header row. It lists `path` in
the resource's `paths` (see [below](#files-a-resource-reads)). The default encoding
reads plain UTF-8 and drops the byte order mark Excel adds. Each
item is the row as a `dict[str, str]`, keyed by the header:

```{literalinclude} ../../examples/extending/resources.py
:language: python
:start-after: "# 5. csv_file"
:end-before: "# 6. CSV options and missing files"
```

```text
0 {'Name': 'nas', 'Address': '10.0.0.5', 'Owner': 'storage'}
1 {'Name': 'printer', 'Address': '10.0.0.6', 'Owner': 'office'}
```

Every cell is a string, an empty cell is `""`, and index 0 is the first row
after the header, so the item at index _n_ is on line _n_ + 2 of the file. The
file is opened when the resource is extracted, not when you call `csv_file`, so
a missing file is a problem, not an exception.

A row must have as many cells as the header. Any other row is a problem, and the
rest of the file is still read:

```text
global/addresses[1]: line 3 has 4 cells, the header has 3
```

A comma in an unquoted cell is the usual cause. Fireman doesn't guess which cell it
belongs to, since every later column would be off by one.

Since cells are text, you'll nearly always add a schema or a converter;
{doc}`csv-example` shows both.

## Other dialects and formats

Pass `delimiter` and `encoding` for other CSV flavours. Here is Excel's
semicolon-separated export, with its byte order mark, and then a file that
doesn't exist:

```{literalinclude} ../../examples/extending/resources.py
:language: python
:start-after: "# 6. CSV options and missing files"
:end-before: "# 7. A Resource"
```

```text
0 {'name': 'build-01', 'values': ['10.60.0.11']}
1 {'name': 'build-02', 'values': ['10.60.0.12']}
global/addresses: [Errno 2] No such file or directory: 'missing.csv'
```

For any other format, write the generator yourself. A generator reads anything Python can: a database cursor, an HTTP API
with pagination, a vendor SDK. Yield the raw records and leave the reshaping
to converters, so a bad record becomes a problem instead of stopping the load.

## A Resource built directly

The decorator is a shortcut for the `Resource` class:

```python
Resource(name, fn, schema=None, maps=(), firewall=None, policy=None, paths=(), default_action=None)
```

`fn` takes no arguments and returns an iterable of raw items. To pass
arguments, wrap the function with `functools.partial`:

```{literalinclude} ../../examples/extending/resources.py
:language: python
:start-after: "# 7. A Resource built directly"
:end-before: "# 8. Declaring"
```

```text
edge/inbound 1
```

Build resources like this when you want every field in one place. When only
the scope comes from the data, `Resource(...).scoped(...)` does the same job.

## Files a resource reads

`fireman load` remembers the files it read, and later commands warn when one
changed. A resource tells Fireman which data files it reads in `paths`.
`csv_file` fills it in. For your own generator, call `reads`, which returns a
new resource with the files added (repeats are dropped):

```{literalinclude} ../../examples/extending/resources.py
:language: python
:start-after: "# 8. Declaring the files a resource reads"
:end-before: "# 9. Several rows"
```

```text
['hosts.csv']
['excel-hosts.csv']
```

`reads` is a method, not a decorator argument, because the files are often
known only when the resource is built, like the path given to `branch(path)`
in {doc}`xml-example`. A `Source` exposes the union of its resources' files as
`Source.paths`.

## Several rows per item

`csv_file` makes one item of every row. Some exports spread an item over
several rows, like `networks.csv` with one row per network. Read those with
`csv_rows(path, *, delimiter=",", encoding="utf-8-sig")` in a resource of your
own, which can gather rows before it yields:

```{literalinclude} ../../examples/extending/resources.py
:language: python
:start-after: "# 9. Several rows per item"
```

```text
0 {'name': 'berlin-1', 'values': ('10.20.0.0/24', '10.20.8.0/24')}
1 {'name': 'oslo-1', 'values': ('10.30.0.0/24',)}
```

`csv_rows` yields the same rows as `csv_file`, and opens the file when the
resource is extracted, so a missing file is still a problem. A row with the wrong
number of cells raises a `ValueError`, which stops the resource there with one
problem. `csv_rows` doesn't know the resource it's used in, so declare the file
with `reads`.

Lists have a limit, and an export may go past it. Split a long list into several
objects, as above, and put those in a group to use them under one name. Import the
limits rather than writing the numbers out:

**`MAX_MEMBERS`**
: 512, the most items one list in an object, group or rule may hold.

**`MAX_GROUP_DEPTH`**
: 64, the most groups a chain of nested groups may hold in one scope.

Both come from `fireman`.

Next, {doc}`sources` puts resources together and loads them.
