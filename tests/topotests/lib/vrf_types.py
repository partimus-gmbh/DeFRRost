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

# what each type permits: (underlay, tenant)
_PERMITS = {
    None: (False, False),
    "plain": (False, False),
    "underlay": (True, False),
    "tenant": (False, True),
    "shared": (True, True),
}


def typed(doc):
    """A copy of doc with the type of each vrf entry as its content asks:
    underlay, tenant or shared written, plain left out. A type the entry
    has stays, joined with the derived one (underlay and tenant: shared)."""
    out = copy.deepcopy(doc)
    entries = out.get(tool.VRF)
    if not entries:
        return out
    svc = out.get(tool.SVC) or {}
    underlays = {
        d["underlay-vrf"] for d in svc.get("domain", []) if "underlay-vrf" in d
    }
    vpls_vrfs = {v["vrf"] for v in svc.get("vpls", []) if "vrf" in v}
    for i, entry in enumerate(entries):
        derived = _PERMITS[tool.entry_type(entry, underlays, vpls_vrfs)]
        written = _PERMITS[entry.get("type")]
        want = tool.TYPES[(derived[0] or written[0], derived[1] or written[1])]
        if want is None or want == entry.get("type"):
            continue
        if "type" in entry:
            entry["type"] = want
        else:
            entries[i] = tool._with_after(entry, ("name",), "type", want)
    return out
