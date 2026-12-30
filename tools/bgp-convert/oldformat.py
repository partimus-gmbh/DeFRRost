# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the format with route-maps was: its modules, its clauses and what the
places that name a policy refuse. A stored file is converted after the
upgrade, when the daemons no longer have any of it, so the converter reads
the copies in old-format/.

  oldformat.py    write the copies again from the tree around them
"""

import functools
import json
import os
import re
import shutil

import policyforms

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.join(HERE, os.pardir, os.pardir)
COPIES = os.path.join(HERE, "old-format")

YANG = os.path.join(COPIES, "yang")
CLAUSES = os.path.join(COPIES, "clauses.json")
PLACES = os.path.join(COPIES, "places.tbl")

LIVE_YANG = os.path.join(TREE, "yang")
LIVE_CLAUSES = os.path.join(TREE, "lib", "routemap_clauses.c")
LIVE_PLACES = os.path.join(TREE, "tests", "lib", "test_policy_places.tbl")

# the modules that /policy replaces, and those that name a policy
GONE = (
    "frr-bgp-policy",
    "frr-bgp-route-map",
    "frr-ospf-route-map",
    "frr-ospf6-route-map",
    "frr-pim-route-map",
    "frr-route-map",
    "frr-zebra-route-map",
)
MODULES = GONE + policyforms.MODULES


def read_clauses(path):
    """The rows of lib/routemap_clauses.c: {"clauses": {"module:identity":
    a row}, "contexts": {context name: the set clauses it keeps: ALL, NONE
    or RIB}}."""
    with open(path, encoding="utf-8") as f:
        text = re.sub(r"/\*.*?\*/", "", f.read(), flags=re.S)
    mods = dict(re.findall(r'#define (MOD_\w+)\s+"([^"]+)"', text))
    rows = {}
    body = text[text.index("routemap_clauses[] = {") :]
    body = body[: body.index("\n};")]
    for row in re.split(r"\n\s*\{ (?=MOD_)", body)[1:]:
        m = re.match(
            r'(MOD_\w+), "([^"]+)", (CL_MATCH|CL_SET),\s*"([^"]*)",\s*([^,]+),', row
        )
        if not m:
            continue
        rank = re.search(r'RANK\((\w+), "([^"]+)"\)', row)
        rows["%s:%s" % (mods[m[1]], m[2])] = {
            "set": m[3] == "CL_SET",
            "daemons": sorted(set(re.findall(r"D_(\w+)", m[5]))),
            "flags": sorted(set(re.findall(r"\.flags = (\w+)", row))),
            "rank": rank[1] if rank else None,
            "attribute": rank[2] if rank else None,
            "rule": m[4],
        }
    contexts = dict(
        re.findall(
            r'\[ROUTEMAP_CTX_\w+\] = \{ "([^"]+)", \w+, ROUTEMAP_SETS_(\w+)', text
        )
    )
    return {"clauses": rows, "contexts": contexts}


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


def write():
    os.makedirs(YANG, exist_ok=True)
    for module in MODULES:
        shutil.copyfile(
            os.path.join(LIVE_YANG, module + ".yang"),
            os.path.join(YANG, module + ".yang"),
        )
    with open(CLAUSES, "w", encoding="utf-8") as f:
        json.dump(read_clauses(LIVE_CLAUSES), f, indent=1)
        f.write("\n")
    shutil.copyfile(LIVE_PLACES, PLACES)


if __name__ == "__main__":
    write()
