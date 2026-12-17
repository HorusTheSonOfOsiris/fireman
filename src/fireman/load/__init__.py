"""Feed data in through resources and sources.

Import these from ``fireman.load``; the readers, ``resource``, ``source`` and ``LoadError`` are also in ``fireman``.
"""

from fireman.load.errors import DuplicateKeyError, LoadError, NestingError
from fireman.load.parsing import load_json, load_yaml
from fireman.load.readers import csv_file, csv_rows, file_source, json_file, yaml_file
from fireman.load.resource import Extracted, Resource, ResourceNameT, resource
from fireman.load.source import Source, source

__all__ = [
    "DuplicateKeyError",
    "Extracted",
    "LoadError",
    "NestingError",
    "Resource",
    "ResourceNameT",
    "Source",
    "csv_file",
    "csv_rows",
    "file_source",
    "json_file",
    "load_json",
    "load_yaml",
    "resource",
    "source",
    "yaml_file",
]
