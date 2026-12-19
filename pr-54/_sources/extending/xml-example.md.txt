---
description: >-
  Load a firewall XML export into Fireman with a Python source built on ElementTree, and see how broken elements and files are reported.
---

# Example: an XML export

A branch office firewall, `branch`, comes from a management system that
exports XML. The format below is made up for this page, but it has what real
exports have: object sections, nested firewalls with their own objects, one
ruleset per policy, and inline values in rules. This page reads it with the
standard library's `xml.etree.ElementTree`, loads it from the command line and
from Python, and shows how broken elements and broken files are reported.

Save these files into one folder: the source `xml_source.py`, the export
`export.xml`, `bad-export.xml`, a copy with broken elements, and
`classify_xml.py`, the Python version.

:::{dropdown} `xml_source.py`

```{literalinclude} ../../examples/extending/xml/xml_source.py
:language: python
```

:::

:::{dropdown} `export.xml`

```{literalinclude} ../../examples/extending/xml/export.xml
:language: xml
```

:::

:::{dropdown} `bad-export.xml`

```{literalinclude} ../../examples/extending/xml/bad-export.xml
:language: xml
```

:::

:::{dropdown} `classify_xml.py`

```{literalinclude} ../../examples/extending/xml/classify_xml.py
:language: python
```

:::

## The export

```{literalinclude} ../../examples/extending/xml/export.xml
:language: xml
```

The format, element by element:

**Sections**
: `<addresses>`, `<services>` and `<groups>` hold objects. At the top level
they are global; inside a `<device>` they belong to that firewall.

**Addresses**
: `<host name ip>` is one address, `<network name prefix>` one network.

**Services**
: A `<service name>` holds entries: `<tcp port>` and `<udp port>` with a port
or a `low-high` range, `<icmp>` with optional `type` and `code`, and
`<proto number>` for any other protocol.

**Groups**
: A `<group name kind>` lists `<member>` names and, optionally, `<except>`
names.

**Devices and rulesets**
: A `<device name>` is a firewall, and each `<ruleset name>` in it a policy.

**Rules**
: A `<rule seq name verdict>`, where the verdict is `allow` or `block`, has
`<sources>`, `<destinations>` and `<services>`. Each holds `<ref>` elements
with a name, `any` or an address, and `<services>` may also hold inline
entries like `<tcp port="8443"/>`. `negate="true"` on a list matches
everything except it. An optional `<comment>` becomes the description.

## The source

```{literalinclude} ../../examples/extending/xml/xml_source.py
:language: python
```

It reads the file in two passes, at two levels.

### The structure: `branch()`

`branch()` parses the file and walks its outline: which sections, devices and
rulesets there are. That decides the resources and their scopes, so it has to
happen before any item is read. Problems at this level aren't tied to one
item: a file that isn't XML, an unknown element, a device without a name.
`branch()` collects them and raises one `LoadError` with all of them, the same
way Fireman's own YAML reader reports file problems.

The scopes come from the data (the device and ruleset names), so the
resources are built with `Resource(...)` directly rather than with
`@resource`. Each gets `functools.partial(children, element)` as its `fn`:
a generator that yields the section's elements as they are. Each resource also
calls `reads(path)`, so editing
`export.xml` after a load gives the stale-workspace warning.

### The items: converters

Each element is converted by `add_map`: `to_address`, `to_service`,
`to_group` or `to_rule` turns it into a dictionary in Fireman's
{doc}`input format <../input-format>`. They raise a `ValueError` for anything
they can't read, which becomes a problem for that element only, so one bad
element doesn't hide the others.

The generator does no checking on purpose. An error raised while generating
items is reported once for the whole section and stops it, so a bad element
would hide the ones after it. Keep the generator to "yield what is there" and
put every check in a converter.

`describe` names the element in each message, since an index alone, like
`rules[1]`, is hard to find in a large XML file.

## Load it from the command line

From the folder holding the files:

```sh
fireman load --source xml_source.branch
fireman classify
```

```text
Loaded workspace 'default': 1 firewalls, 2 policies, 9 rules, 15 objects.
                                                        Findings
┏━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Firewall ┃ Policy  ┃ Rule                            ┃ Anomaly    ┃ Related                                          ┃
┡━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ branch   │ wan-in  │ block-spam-net (order_id 20)    │ shadowed   │ allow-mail (order_id 10)                         │
├──────────┼─────────┼─────────────────────────────────┼────────────┼──────────────────────────────────────────────────┤
│ branch   │ lan-out │ allow-hq-print (order_id 30)    │ redundant  │ allow-hq (order_id 20)                           │
├──────────┼─────────┼─────────────────────────────────┼────────────┼──────────────────────────────────────────────────┤
│ branch   │ lan-out │ block-devices-out (order_id 50) │ correlated │ allow-dns (order_id 10), allow-hq (order_id 20), │
│          │         │                                 │            │ allow-web-out (order_id 40)                      │
└──────────┴─────────┴─────────────────────────────────┴────────────┴──────────────────────────────────────────────────┘
0 of 1 firewall from cache
```

The 15 objects are 5 addresses, 6 services and 2 groups global, plus the
device's own `scanner` and `consoles`. What the findings mean:

**Shadowed**
: `block-spam-net` was added to stop a spam network, but `allow-mail` above it
already accepts SMTP to `mail` from anywhere. The block never fires.

**Redundant**
: `allow-hq-print` allows printing to head office, which `allow-hq` already
allows along with everything else.

**Correlated**
: `block-devices-out` blocks the printer and scanner, but three earlier rules
already accept some of their traffic: DNS, anything to head office, and,
for the scanner, the web. The printer is one of the `servers`, which
`office-hosts` leaves out, but the scanner's address is in `branch-lan`
and not in `servers`, so `allow-web-out` covers it. If the devices should
be blocked, the rule has to come first.

## Load it from Python

`classify_xml.py` loads and classifies the export, then tries the broken one:

```{literalinclude} ../../examples/extending/xml/classify_xml.py
:language: python
```

```text
global objects: 13
branch/wan-in: 4 rules
branch/lan-out: 5 rules
branch/wan-in block-spam-net: shadowed (allow-mail)
branch/lan-out allow-hq-print: redundant (allow-hq)
branch/lan-out block-devices-out: correlated (allow-dns, allow-hq, allow-web-out)
bad-export.xml: 4 problems
  global/addresses[4]: <host name="nas"> has no 'ip' attribute
  global/services[4].entries.0.icmp.icmp_type: ICMP value 300 is outside 0-255
  branch/services[0]: <tcp> port 'http' is not a number
  branch/wan-in/rules[1]: <rule name="block-spam-net"> verdict 'deny' is not one of allow, block
```

## Broken elements

`bad-export.xml` is the same export with four broken elements:

- `<host name="nas"/>` has no `ip`.
- `ping` has `<icmp type="300"/>`, beyond the largest ICMP type, 255.
- The device's `consoles` service has `<tcp port="8000-http"/>`.
- `block-spam-net` says `verdict="deny"`, which isn't this format's word.

```sh
fireman load --source xml_source.branch_bad
```

```text
                                                        Problems
┏━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Scope         ┃ Kind    ┃ Name    ┃ Field                    ┃ Problem                                               ┃
┡━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ branch        │ service │ index 0 │                          │ <tcp> port 'http' is not a number                     │
├───────────────┼─────────┼─────────┼──────────────────────────┼───────────────────────────────────────────────────────┤
│ branch/wan-in │ rule    │ index 1 │                          │ <rule name="block-spam-net"> verdict 'deny' is not    │
│               │         │         │                          │ one of allow, block                                   │
├───────────────┼─────────┼─────────┼──────────────────────────┼───────────────────────────────────────────────────────┤
│ global        │ address │ index 4 │                          │ <host name="nas"> has no 'ip' attribute               │
├───────────────┼─────────┼─────────┼──────────────────────────┼───────────────────────────────────────────────────────┤
│ global        │ service │ ping    │ entries.0.icmp.icmp_type │ ICMP value 300 is outside 0-255                       │
└───────────────┴─────────┴─────────┴──────────────────────────┴───────────────────────────────────────────────────────┘
4 problems; nothing was loaded.
```

All four come out in one run, and the command exits 1 and stores nothing.
Three come from the converters and carry their own messages. The ICMP type
passed the converter, which only checks that it is a number, and Fireman's
`ServiceObject` rejected it; its field points into the converted item.

The scope and kind tell the rows apart: `ping` is the global service that
failed, and `index 0` in `branch` is the device's first service.

## A broken file

Problems with the file itself come from `branch()` before any item is read.
Copy `export.xml` to `truncated.xml`, delete its last line, and call the
source directly:

```python
import click
from xml_source import branch

from fireman import LoadError

try:
    branch("truncated.xml")
except LoadError as exc:
    click.echo(exc)
```

```text
truncated.xml: not well-formed XML: no element found: line 92, column 0
```

These problems have no scope or index, only the file name, like the file
problems of {doc}`../input-format`. An unknown element reads the same way, for
example `export.xml: unexpected <rulesets name="lan-out"> in <device name="branch">`.
`fireman load --source` prints them and exits 1.
