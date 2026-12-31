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


def table_import(node, afi_safi, table, distance=None, policies=None):
    """Import kernel table table into afi_safi with distance and the names of
    policies (None: unset), one commit that replaces the import as it was."""
    entry = {"afi-safi": afi_safi, "table-id": table}
    if distance is not None:
        entry["distance"] = distance
    if policies is not None:
        entry["policy"] = policies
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
    {(afi-safi, table): (distance or None, names of policies or None)}."""
    data = datastore(node, "running", TOP).get("frr-router:router", {})
    return {
        (entry["afi-safi"], int(entry["table-id"])): (
            int(entry["distance"]) if "distance" in entry else None,
            entry.get("policy"),
        )
        for entry in data.get("rib", {}).get("kernel-table-import", [])
    }


def check_table_imports(node, present=None, absent=None):
    """None when mgmtd holds each import of present and none of absent,
    else what differs. An import of present is (afi-safi, table, distance,
    names of policies), distance and names None for unset. An import of absent
    is (afi-safi, table)."""
    have = table_imports(node)
    for afi_safi, table, distance, policies in present or []:
        got = have.get((afi_safi, table))
        if got != (distance, policies):
            return "import of table %d into %s: %s, not %s" % (
                table,
                afi_safi,
                got,
                (distance, policies),
            )
    for afi_safi, table in absent or []:
        if (afi_safi, table) in have:
            return "table %d is still imported into %s: %s" % (
                table,
                afi_safi,
                have[(afi_safi, table)],
            )
    return None


VRF = "/frr-vrf:vrf"


def vrf_router_xpath(vrf, path=""):
    "The xpath of path (empty: the router itself) below the router of vrf."
    return "%s[name='%s']/frr-router:router%s" % (VRF, vrf, path)


def vrf_router_merge(node, vrf, tree):
    """Merge tree into the router of the vrf entry of that name, made when
    missing, one commit."""
    edit_ok(
        node,
        "merge",
        "%s[name='%s']" % (VRF, vrf),
        {"frr-vrf:vrf": [{"name": vrf, "frr-router:router": tree}]},
    )


def vrf_router_delete(node, vrf, path):
    'Delete path ("/next-hop-tracking", say) below the router of vrf.'
    edit_ok(node, "delete", vrf_router_xpath(vrf, path))


def install_filter(protocol, policies, family=4):
    "The router's tree of an install filter: the policies of protocol."
    return {
        "install-filter": {
            "ipv%d" % family: {"protocol": [{"name": protocol, "policy": policies}]}
        }
    }


def install_filter_xpath(protocol, family=4):
    "The path below a vrf entry's router of protocol's install filter."
    return "/install-filter/ipv%d/protocol[name='%s']" % (family, protocol)


def router_config(node, vrf):
    "The router of the vrf entry of that name in running, {} when it holds nothing."
    for entry in datastore(node, "running", VRF).get("frr-vrf:vrf", []):
        if entry["name"] == vrf:
            return entry.get("frr-router:router", {})
    return {}


def fec_nexthop_resolution(node, on, vrf="default"):
    """mpls-fec-nexthop-resolution of the router of vrf: true when on,
    else removed (unset is off), one commit."""
    if on:
        vrf_router_merge(node, vrf, {"mpls-fec-nexthop-resolution": True})
    else:
        edit_ok(node, "remove", vrf_router_xpath(vrf, "/mpls-fec-nexthop-resolution"))
