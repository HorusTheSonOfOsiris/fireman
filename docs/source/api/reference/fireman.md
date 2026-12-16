# fireman

The package root re-exports the names most scripts need, so
`from fireman import Pipeline` works. Each one is documented where it is
defined; the table links there. `Pipeline` and the builders live in
`fireman.pipeline` and `fireman.build`, documented below.

| Export | Documented at |
| --- | --- |
| `Pipeline` | {py:class}`fireman.pipeline.Pipeline` |
| `BDDManager` | {py:class}`fireman.bdd.BDD` (an alias) |
| `compile_inventory`, `CompiledInventory` | {py:func}`fireman.core.compiler.compile_inventory`, {py:class}`fireman.core.compiler.CompiledInventory` |
| `CompiledPolicy`, `State`, `TrafficRule` | {py:class}`fireman.core.compiled.CompiledPolicy`, {py:class}`fireman.core.compiled.State`, {py:class}`fireman.core.compiled.TrafficRule` |
| `Store` | {py:class}`fireman.store.Store` |
| `yaml_file`, `json_file`, `file_source`, `csv_file`, `csv_rows` | {py:func}`fireman.load.yaml_file`, {py:func}`fireman.load.json_file`, {py:func}`fireman.load.file_source`, {py:func}`fireman.load.csv_file`, {py:func}`fireman.load.csv_rows` |
| `Source`, `source`, `Resource`, `resource`, `LoadError` | {py:class}`fireman.load.Source`, {py:func}`fireman.load.source`, {py:class}`fireman.load.Resource`, {py:func}`fireman.load.resource`, {py:exc}`fireman.load.LoadError` |
| `traffic`, `tcp`, `udp`, `icmp` | {py:func}`fireman.build.traffic`, {py:func}`fireman.build.tcp`, {py:func}`fireman.build.udp`, {py:func}`fireman.build.icmp` |
| `TCP_ANY`, `UDP_ANY`, `ICMP_ANY` | {py:data}`fireman.build.TCP_ANY`, {py:data}`fireman.build.UDP_ANY`, {py:data}`fireman.build.ICMP_ANY` |
| `ANY` | The string `"any"`, which matches everything wherever a name goes |
| `MAX_MEMBERS` | The integer `512`: the most items one list in an object, group, rule or place request may hold |
| `MAX_GROUP_DEPTH` | The integer `64`: the most groups a chain of nested groups may hold within one scope |
| `Inventory`, `Usage`, `NameUsage`, `Problem` | {py:class}`fireman.model.Inventory`, {py:class}`fireman.model.Usage`, {py:class}`fireman.model.NameUsage`, {py:class}`fireman.model.Problem` |
| `Finding`, `Anomaly`, `RuleId`, `PolicyFindings` | {py:class}`fireman.model.Finding`, {py:class}`fireman.model.Anomaly`, {py:class}`fireman.model.RuleId`, {py:class}`fireman.model.PolicyFindings` |
| `Placement`, `Insert`, `Widen`, `Decision`, `Coverage` | {py:class}`fireman.model.Placement`, {py:class}`fireman.model.Insert`, {py:class}`fireman.model.Widen`, {py:class}`fireman.model.Decision`, {py:class}`fireman.model.Coverage` |
| `TrafficSet`, `PortEntry`, `IcmpEntry`, `ProtocolEntry` | {py:class}`fireman.model.TrafficSet`, {py:class}`fireman.model.PortEntry`, {py:class}`fireman.model.IcmpEntry`, {py:class}`fireman.model.ProtocolEntry` |
| `FormattedTraffic` | {py:class}`fireman.bdd.FormattedTraffic` |

## fireman.pipeline

```{eval-rst}
.. automodule:: fireman.pipeline
```

## fireman.build

```{eval-rst}
.. automodule:: fireman.build
```
