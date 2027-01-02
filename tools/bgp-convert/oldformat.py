# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the format with route-maps was: its modules, its clauses and what the
places that name a policy refuse. A stored file is converted after the
upgrade, when the daemons no longer have any of it, so the converter reads
the copies in old-format/. No module of today is held against them.

What the places refuse is the table that the check of a commit is held to,
for a policy that the converter writes has to pass it.

  oldformat.py    copy that table again from the tree around it
"""

import functools
import json
import os
import shutil

import policyforms

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.join(HERE, os.pardir, os.pardir)
COPIES = os.path.join(HERE, "old-format")

YANG = os.path.join(COPIES, "yang")
CLAUSES = os.path.join(COPIES, "clauses.json")
PLACES = os.path.join(COPIES, "places.tbl")

LIVE_PLACES = os.path.join(TREE, "tests", "lib", "test_policy_places.tbl")

# the modules that /policy has replaced, and those that name a policy
GONE = (
    "frr-bgp-filter",
    "frr-bgp-policy",
    "frr-bgp-route-map",
    "frr-ospf-route-map",
    "frr-ospf6-route-map",
    "frr-pim-route-map",
    "frr-route-map",
    "frr-zebra-route-map",
)
MODULES = GONE + policyforms.MODULES


@functools.lru_cache()
def clause_table():
    """The inventory of the clauses, which the model checks a bound map
    with: ({"module:identity": (set clause, daemons, flags, rank, attribute,
    classic rule)}, the contexts)."""
    with open(CLAUSES, encoding="utf-8") as f:
        data = json.load(f)
    rows = {
        identity: (
            row["set"],
            set(row["daemons"]),
            set(row["flags"]),
            row["rank"],
            row["attribute"],
            row["rule"],
        )
        for identity, row in data["clauses"].items()
    }
    return rows, data["contexts"]


if __name__ == "__main__":
    shutil.copyfile(LIVE_PLACES, PLACES)
