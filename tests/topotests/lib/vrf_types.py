# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The type of each entry of the root list frr-vrf:vrf of a complete document
(the vrf list and frr-services, RFC 7951 JSON): the derivation of
tools/vrf-migrate (entry_type()), loaded from the tree by its path, so a
test that builds a whole configuration writes the types a stored file of
the same content has.
"""

import copy
import importlib.util
import os

_TOOL = os.path.join(
    os.path.dirname(os.path.realpath(__file__)),
    "..",
    "..",
    "..",
    "tools",
    "vrf-migrate",
    "migrate.py",
)
_spec = importlib.util.spec_from_file_location("vrf_migrate", _TOOL)
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

VRF_LIST = "frr-vrf:vrf"


def typed(doc):
    """doc with the type of each vrf entry as its content asks: underlay,
    tenant or shared written, plain left out. A type the entry has stays,
    joined with the derived one (underlay and tenant: shared). doc is not
    changed."""
    return copy.deepcopy(tool.typed(doc))


def joined(doc, kinds):
    """typed(doc) where each vrf entry that writes no type has the type
    kinds names for it ({name: type}, the types the entries have now)
    joined with the derived one. doc is not changed."""
    doc = dict(doc)
    if VRF_LIST in doc:
        doc[VRF_LIST] = [
            dict(entry, type=kinds[entry["name"]])
            if kinds.get(entry["name"]) and "type" not in entry
            else entry
            for entry in doc[VRF_LIST]
        ]
    return typed(doc)
