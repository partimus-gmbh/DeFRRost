#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Helpers for suites that configure zebra's router wide settings through
frr-router (/frr-router:router) and read them back from mgmtd.

A kernel table import is named by its RIB and table: the RIB is one of
frr-router's afi-safi values (ipv4-unicast, ipv4-multicast, ipv6-unicast,
ipv6-multicast).
"""

from lib.mgmt_edit import datastore, edit_ok, edits_ok

TOP = "/frr-router:router"
IMPORTS = TOP + "/rib/kernel-table-import"


def import_xpath(afi_safi, table):
    "The xpath of the kernel table import of table into afi_safi."
    return "%s[afi-safi='%s'][table-id='%d']" % (IMPORTS, afi_safi, table)


def table_import(node, afi_safi, table, distance=None, route_map=None):
    """Import kernel table table into afi_safi with distance and route_map
    (None: unset), one commit that replaces the import as it was."""
    entry = {"afi-safi": afi_safi, "table-id": table}
    if distance is not None:
        entry["distance"] = distance
    if route_map is not None:
        entry["route-map"] = route_map
    edits_ok(
        node,
        [
            ("remove", import_xpath(afi_safi, table), None),
            (
                "merge",
                TOP,
                {"frr-router:router": {"rib": {"kernel-table-import": [entry]}}},
            ),
        ],
    )


def table_import_delete(node, afi_safi, table):
    "The kernel table import of table into afi_safi goes, one commit."
    edit_ok(node, "delete", import_xpath(afi_safi, table))


def table_imports(node):
    """The kernel table imports in mgmtd's running datastore:
    {(afi-safi, table): (distance or None, route-map or None)}."""
    data = datastore(node, "running", TOP).get("frr-router:router", {})
    return {
        (entry["afi-safi"], int(entry["table-id"])): (
            int(entry["distance"]) if "distance" in entry else None,
            entry.get("route-map"),
        )
        for entry in data.get("rib", {}).get("kernel-table-import", [])
    }


def check_table_imports(node, present=None, absent=None):
    """None when mgmtd holds each import of present and none of absent,
    else what differs. An import of present is (afi-safi, table, distance,
    route-map), distance and route-map None for unset. An import of absent
    is (afi-safi, table)."""
    have = table_imports(node)
    for afi_safi, table, distance, route_map in present or []:
        got = have.get((afi_safi, table))
        if got != (distance, route_map):
            return "import of table %d into %s: %s, not %s" % (
                table,
                afi_safi,
                got,
                (distance, route_map),
            )
    for afi_safi, table in absent or []:
        if (afi_safi, table) in have:
            return "table %d is still imported into %s: %s" % (
                table,
                afi_safi,
                have[(afi_safi, table)],
            )
    return None
