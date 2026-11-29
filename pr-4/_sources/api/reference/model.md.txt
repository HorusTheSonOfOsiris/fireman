# fireman.model

```{eval-rst}
.. automodule:: fireman.model
```

## fireman.model.types

Field types shared by the models above, and the aliases built from them.

```{eval-rst}
.. automodule:: fireman.model.types
   :members:

.. autodata:: fireman.model.group.GroupT
.. autodata:: fireman.model.service_object.ServiceEntryT
.. autodata:: fireman.model.service_object.ServiceRefT
.. autodata:: fireman.model.placement.OptionT
.. autodata:: fireman.model.usage.ScopeT
```

## fireman.model.catalog

What one scope of a compiled inventory holds. `Catalog` is built by
{py:func}`~fireman.core.compiler.compile_inventory`, so it is documented here
and not exported from `fireman.model`.

```{eval-rst}
.. automodule:: fireman.model.catalog
   :members:
```
