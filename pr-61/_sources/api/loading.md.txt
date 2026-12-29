---
description: >-
  Load firewall policies from YAML or JSON in Python with Pipeline.load and get a validated Inventory, the same one fireman load stores.
---

# Loading an estate

`Pipeline.load` turns one or more sources into a validated `Inventory` model, the
same object `fireman load` stores as a workspace. Nothing is compiled yet, so
loading is quick even for a large estate.

The full script is below; it reads `estate.yaml` and `branch.json` from the
current directory.

:::{dropdown} `loading.py`

```{literalinclude} ../../examples/api/loading.py
:language: python
```

:::

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

:::{dropdown} `branch.json`

```{literalinclude} ../../examples/api/branch.json
:language: json
```

:::

## From files

`yaml_file` and `json_file` read Fireman's own [format](../input-format.md) and
return a `Source`. `file_source` picks one of them by suffix (`.yaml`, `.yml`
or `.json`). Reading only splits the file into resources; the checks run in
`load`.

```{literalinclude} ../../examples/api/loading.py
:language: python
:start-at: "from collections.abc"
:end-before: "@resource"
```

```{literalinclude} ../../examples/api/loading.py
:language: python
:start-at: "pipeline = Pipeline()"
:end-before: "# Several sources"
```

`Pipeline()` takes an optional `name`, the workspace name the CLI uses; it
makes no difference to `load`. The result is a frozen pydantic model: global
objects in `inventory.objects`, then `inventory.firewalls`, each with its own
`objects` and `policies`.

## Several sources at once

Pass any number of sources. Their resources are merged by scope (global, a
firewall, or a firewall's policy) in the order given, then the whole estate is
validated once. So a firewall in one file can use global objects from another.
`branch.json` holds only a firewall `branch`, whose rules use `dns` and `web`
from `estate.yaml`:

```{literalinclude} ../../examples/api/loading.py
:language: python
:start-at: "# Several sources"
:end-before: "# A bad field"
```

Names must still be unique within a scope across all sources, and a firewall
that appears in two sources is one firewall: its objects and policies are
joined.

## When loading fails

`load` raises `LoadError` with every problem it found, not just the first. Its
`problems` attribute is a tuple of `Problem` models:

**Resource**
: The resource name (`rules`, `addresses`, ...), a file path for a problem in
the file's structure, or `inventory` for a cross-check of groups or the whole
estate. A rule's cross-check problem is `rules`.

**Scope**
: Where the resource lives: `global`, `edge` or `edge/inbound`. `None` for
a problem in a file's structure or a resource created with a bad scope.

**Index**
: The item's position in its resource, counted from 0, or `None` when the
problem is not tied to one item.

**Name and order id**
: The `name` of an item that has a valid one (a rule, an address, a service, a
group, ...), and for a rule also its `order_id`. `None` when there is none.

**Loc**
: The field path inside the item, as in pydantic's `errors()`.

**Message**
: What is wrong, in words.

`str(problem)` joins them into one line, and `str(exc)` is every problem, one
per line. `fireman load` shows the same problems as a table, or as JSON with
`--format json`.

The script adds a rule to `edge/inbound` from a small in-code resource (see
{doc}`../extending/index` for writing your own) to show both kinds of failure:

```{literalinclude} ../../examples/api/loading.py
:language: python
:start-at: "@resource"
:end-before: "pipeline = Pipeline()"
```

```{literalinclude} ../../examples/api/loading.py
:language: python
:start-at: "# A bad field"
```

There are two passes. First every item is checked against its model on its
own; a bad item is reported with its index and field (a named item also with
its `name`, and a rule with its `order_id`, both kept when they are valid), and the second
pass does not run, since a skipped item would show up as an unknown name. Then
the whole estate is cross-checked: names exist and have the right kind, groups
have no cycles, and so on. Cross-check problems have no `index`; their
`scope` is `global`, the firewall or `firewall/policy`. A rule's problem carries
its `name` and `order_id` and gives the field in `loc`; a group's message names
the group.

Reading a file can fail too: `yaml_file`, `json_file` and `file_source` raise
`LoadError` straight away for a parse error, an unknown section or an
unsupported suffix, with the file path as `resource`.

## Output

```text
== estate.yaml
global: 3 addresses, 2 fqdns, 3 services, 1 groups
firewall edge: own objects ['web-servers']; policies inbound (6 rules), outbound (4 rules)
== estate.yaml + branch.json
global: 3 addresses, 2 fqdns, 3 services, 1 groups
firewall edge: own objects ['web-servers']; policies inbound (6 rules), outbound (4 rules)
firewall branch: own objects ['branch-lan']; policies outbound (3 rules)
== a rule with a bad action
LoadError with 1 problem(s):
  edge/inbound rule 'drop-telnet' (order_id 70) action: Input should be 'accept' or 'deny' [rules[0]]
    resource='rules' scope='edge/inbound' index=0 loc=('action',)
== a rule with unknown service names
LoadError with 2 problem(s):
  edge/inbound rule 'allow-monitoring' (order_id 70) services: unknown service name 'ntp'
    resource='rules' scope='edge/inbound' index=None loc=('services',)
  edge/inbound rule 'allow-monitoring' (order_id 70) services: unknown service name 'snmp'
    resource='rules' scope='edge/inbound' index=None loc=('services',)
```

The bad rule is `rules[0]` because it is the first item of its own resource,
not the seventh rule of the policy.

## Editing an inventory

The models are frozen, and `model_copy(update=...)` skips validation, so a
copy can hold a rule that names a service that does not exist. To change an
inventory, dump it, edit the plain data and validate it again:
`Inventory.model_validate` runs every cross-check that `load` does.

```{literalinclude} ../../examples/api/loading.py
:language: python
:start-at: "# Models are frozen"
```

```text
== editing an inventory
block-abusers: deny -> accept
Value error, firewall 'edge' policy 'inbound' rule 'block-abusers' (order_id 10) services: unknown service name 'ntp'
```

## What `load` does

```mermaid
sequenceDiagram
    participant You
    participant Pipeline
    participant Resource
    participant Inventory

    You->>Pipeline: load(source, ...)
    loop each resource of each source
        Pipeline->>Resource: extract()
        Resource-->>Pipeline: items + problems (schema, converters)
        Pipeline->>Pipeline: validate each item (Rule, AddressObject, ...)
    end
    alt any item problem
        Pipeline-->>You: raise LoadError(problems)
    else all items valid
        Pipeline->>Pipeline: merge by scope, in source order
        Pipeline->>Inventory: model_validate(estate)
        alt cross-check fails
            Inventory-->>Pipeline: ValidationError
            Pipeline-->>You: raise LoadError(one problem per line)
        else valid
            Inventory-->>Pipeline: inventory
            Pipeline-->>You: Inventory
        end
    end
```
