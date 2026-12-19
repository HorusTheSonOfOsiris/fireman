---
description: >-
  Use Fireman as a Python library: load firewall policies, classify rules, place new ones and render reports from your own scripts.
---

# Python API

Everything the `fireman` command does is a library call you can make yourself:
load an estate, compile it, classify every policy, ask where a rule should go,
and render the answers. The pages in this part are walkthroughs of complete
scripts. Each one runs as is next to the sample files, and its output is shown
as it really prints.

## Install

Add Fireman to your project:

```sh
uv add fireman        # or: pip install fireman
```

The scripts read the sample estate, `estate.yaml`, and some also read
`requests.yaml` and `branch.json`, a second file that adds a firewall `branch`.
Save them in the folder you run the scripts from:

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

:::{dropdown} `requests.yaml`

```{literalinclude} ../../examples/requests.yaml
:language: yaml
```

:::

:::{dropdown} `branch.json`

```{literalinclude} ../../examples/api/branch.json
:language: json
```

:::

## How the pieces fit

Input comes in through sources, the pipeline validates it into an inventory,
and the core compiles each policy into exact traffic sets. Everything after that
reads the compiled policies.

```mermaid
flowchart LR
    F["YAML or JSON files,<br>your own feeds"] --> L["fireman.load<br>Source, Resource"]
    L --> P["Pipeline.load"]
    P --> I["Inventory<br>validated estate"]
    I --> C["compile_inventory"]
    B["BDDManager"] --> C
    C --> CI["CompiledInventory<br>one CompiledPolicy per policy"]
    CI --> Q["classify, place, coverage<br>Finding, Placement, Coverage"]
    Q --> R["fireman.report<br>JSON, YAML, rich tables"]
    I --> U["Usage<br>who uses a name"]
    U --> R
    I --> PC["Pipeline.classify"]
    PC <--> S["Store<br>findings cache"]
    PC --> R
```

`load` never imports the core, and the core never renders anything: each layer
only knows the one below it. That is why you can feed your own data in (see
{doc}`../extending/index`) or take the findings out as plain pydantic models.

## The main types

```mermaid
classDiagram
    direction TB
    class Pipeline {
        name: str
        load(sources) Inventory
        run(sources, bdd) CompiledInventory
        classify(inventory, make_bdd, store, reuse) Classification
    }
    class Source {
        resources: Resource[]
    }
    class Resource {
        name: addresses, fqdns, services, groups or rules
        firewall: str | None
        policy: str | None
        default_action: accept | deny | unknown | None
        extract() Extracted
        add_map(fn) Resource
    }
    class Inventory {
        objects: Objects
        firewalls: Firewall[]
    }
    class CompiledInventory {
        bdd: BDDManager
        catalogs: scope to Catalog
        policies: (firewall, policy) to CompiledPolicy
        rules: (firewall, policy) to Rule[]
        request(firewall, sources, destinations, services) TrafficSet
        path_request(firewalls, sources, destinations, services) TrafficSet
        path_coverage(hops, rule) PathCoverage
    }
    class CompiledPolicy {
        bdd: BDDManager
        universe: TrafficSet | None
        default_action: accept | deny | unknown
        states: State[]
        classify() Finding[]
        place(rule) Placement
        coverage(rule) Coverage
        is_covered(rule) bool
    }
    class State {
        accept: TrafficSet
        deny: TrafficSet
        effective: TrafficSet
        residual: TrafficSet
        rule: TrafficRule
        id: RuleId
    }
    class TrafficRule {
        action: accept | deny
        traffic: TrafficSet
        id: RuleId | None
    }
    class TrafficSet {
        bdd: BDDManager
        node: BDDFunction
        is_empty: bool
        rows: FormattedTraffic[]
        union, intersection, difference()
        project(axis) TrafficSet
        widen(other) TrafficSet
    }
    class BDDManager {
        nodes: int
        cache: int
        threads: int
        gc() int
    }
    class Store {
        root: Path
        digest(inventory, firewall) str
        findings(digest) PolicyFindings[]
        save(entries)
        clear(name)
    }
    Source o-- Resource
    Pipeline ..> Source : reads
    Pipeline ..> Inventory : validates
    Pipeline ..> CompiledInventory : run
    Pipeline ..> Store : classify
    CompiledInventory o-- CompiledPolicy
    CompiledPolicy *-- State
    State --> TrafficRule
    TrafficRule --> TrafficSet
    TrafficSet --> BDDManager
```

A `TrafficSet` belongs to the `BDDManager` it was built in, and sets from two
managers never mix (combining them raises `ValueError`). A `CompiledInventory`
builds every set in the one manager you give it.

## What to import

Import the data models from `fireman.model` and everything else from the
package root:

```python
from fireman import BDDManager, Pipeline  # and the rest below
from fireman import report  # rendering
from fireman.model import Finding, Inventory, Placement, Rule  # the data models
```

**Root `fireman`**
: `Pipeline`, `BDDManager`, `compile_inventory`, `CompiledInventory`,
  `CompiledPolicy`, `State`, `TrafficRule`, `Store`; the load API (`yaml_file`,
  `json_file`, `file_source`, `csv_file`, `csv_rows`, `Source`, `source`, `Resource`,
  `resource`, `LoadError`); the builders `traffic`, `tcp`, `udp`, `icmp` and the
  constants `ANY`, `TCP_ANY`, `UDP_ANY`, `ICMP_ANY`; the limits `MAX_MEMBERS`
  and `MAX_GROUP_DEPTH`; the logging switch `configure_logging` and its
  `LogLevelEnum`; and `FormattedTraffic` from `fireman.bdd`.

**`fireman.model`**
: Plain data: the input models (`Inventory`, `Firewall`, `Policy`,
  `Rule`, the objects and groups, `PlaceRequest`), the results
  (`Finding`, `Anomaly`, `RuleId`, `Placement`, `Insert`, `Widen`,
  `Decision`, `Coverage`, `PathCoverage`, `Hop`, `PolicyFindings`, `Classification`,
  `PlacedRequest`, `CoveredRequest`, `CoveredPath`), `Problem`, `Usage` and `NameUsage`, and
  `TrafficSet`. The input and result models are frozen pydantic models, so
  they compare by value, hash, and dump to JSON. `Usage` and `TrafficSet` are
  frozen pydantic dataclasses; `TrafficSet` holds a BDD, so it does not dump.

**`fireman.report`**
: `to_json`, `to_yaml`, and the rich tables `to_table`, `to_usage_table`,
  `to_place_table`, `to_covered_table` and `to_path_table`.

**`fireman.bdd`**
: `FormattedTraffic`, the row type of `TrafficSet.rows`, `Decision.traffic`
  and the options' `left`. You only need it for type annotations.

## Logging

Fireman logs with structlog. On import, if nothing has configured structlog
yet, it calls `configure_logging()`, which writes to stderr, as a coloured
console on a terminal and as JSON otherwise. This is the same setup the CLI's
`--log-level` uses; see {doc}`../cli/index`. If your app configures structlog
before importing Fireman, your setup always wins and Fireman leaves it alone.
If you configure it after, pass a full setup, including `wrapper_class` and
`logger_factory`, or call `structlog.reset_defaults()` first, since
`structlog.configure` only replaces the arguments it is given.

:::{note}
When Fireman configures logging itself, it logs at `WARNING` unless told
otherwise, so a script sees only warnings and errors. If your app configured
structlog first, its level applies. Call `configure_logging` with a lower level
to see more.
:::

```python
from fireman import LogLevelEnum, configure_logging

configure_logging(LogLevelEnum.INFO)  # the default level is WARNING
```

## Pages

{doc}`loading`
: Read files and sources into a validated `Inventory` model, and handle
  `LoadError`.

{doc}`compiling`
: Size a `BDDManager`, compile, classify, and map findings back to rules.

{doc}`classify-cache`
: Classify a whole estate one firewall at a time, with the findings cache.

{doc}`placement`
: Ask whether traffic is allowed and where a new rule would go.

{doc}`traffic-sets`
: Build and combine traffic sets by hand, and walk a policy with no inventory.

{doc}`usage-reports`
: Find what uses a name, and render results as JSON, YAML or tables.

```{toctree}
:hidden:

loading
compiling
classify-cache
placement
traffic-sets
usage-reports
Reference <reference/fireman>
```
