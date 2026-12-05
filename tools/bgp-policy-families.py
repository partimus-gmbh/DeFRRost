#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The address families in which classic bgpd has each policy setting of a
neighbor and of an instance: for each leaf of the BGP model that names a
route-map or a list, the families whose node installs its classic
command (install_element() in bgpd/*.c; a leaf with several commands, one
per address family, has the union). The other families of the leaf's
YANG are "not of family" in the model's leaf table, as for the other
settings of a neighbor.

The command under router bgp itself (the hidden variant in BGP_NODE)
writes ipv4-unicast and adds no family. A command that is not defined, or
whose text lacks its keyword, stops the script.

Usage: tools/bgp-policy-families.py [--json] [SRCDIR]
"""

import json
import os
import re
import sys

# the leaf of a neighbor's address family, the classic command and a word of its text
LEAVES = [
    ("import-route-map, export-route-map", "neighbor_route_map_cmd", "route-map"),
    (
        "import-prefix-list, export-prefix-list",
        "neighbor_prefix_list_cmd",
        "prefix-list",
    ),
    (
        "import-access-list, export-access-list",
        "neighbor_distribute_list_cmd",
        "distribute-list",
    ),
    (
        "import-as-path-list, export-as-path-list",
        "neighbor_filter_list_cmd",
        "filter-list",
    ),
    ("allow-own-as-route-map", "neighbor_allowas_in_cmd", "route-map"),
    ("unsuppress-route-map", "neighbor_unsuppress_map_cmd", "unsuppress-map"),
    ("conditional-advertisement/*", "neighbor_advertise_map_cmd", "advertise-map"),
    ("default-originate/route-map", "neighbor_default_originate_rmap_cmd", "route-map"),
    ("outbound-route-filter", "neighbor_capability_orf_prefix_cmd", "prefix-list"),
    # the instance's leaves
    ("network/route-map", ("bgp_network_cmd", "ipv6_bgp_network_cmd"), "route-map"),
    (
        "aggregate-address/route-map, suppress-route-map",
        ("aggregate_addressv4_cmd", "aggregate_addressv6_cmd"),
        "route-map",
    ),
    (
        "redistribute/route-map",
        ("bgp_redistribute_ipv4_rmap_cmd", "bgp_redistribute_ipv6_rmap_cmd"),
        "redistribute",
    ),
    ("rib-route-map", "bgp_table_map_cmd", "table-map"),
    ("distance-by-source/access-list", "bgp_distance_source_access_list_cmd", "WORD"),
]

# the node of a family and its container below address-family in frr-bgp
NODE_FAMILY = {
    "BGP_IPV4_NODE": "ipv4-unicast",
    "BGP_IPV4M_NODE": "ipv4-multicast",
    "BGP_IPV4L_NODE": "ipv4-labeled-unicast",
    "BGP_IPV6_NODE": "ipv6-unicast",
    "BGP_IPV6M_NODE": "ipv6-multicast",
    "BGP_IPV6L_NODE": "ipv6-labeled-unicast",
    "BGP_VPNV4_NODE": "ipv4-vpn",
    "BGP_VPNV6_NODE": "ipv6-vpn",
    "BGP_FLOWSPECV4_NODE": "ipv4-flowspec",
    "BGP_FLOWSPECV6_NODE": "ipv6-flowspec",
    "BGP_EVPN_NODE": "l2vpn-evpn",
    "BGP_IPV4U_NODE": "ipv4-unreachability",
    "BGP_IPV6U_NODE": "ipv6-unreachability",
    "BGP_LS_NODE": "link-state",
}
FAMILY_ORDER = list(NODE_FAMILY.values())

# re.S: a command text may continue a string over a line with a backslash
RE_DEF = re.compile(
    r"\b(?:DEFUN|DEFPY|ALIAS)\w*\s*\(\s*\w+\s*,\s*(\w+_cmd)\s*,\s*((?:\"(?:[^\"\\]|\\.)*\"\s*)+)",
    re.S,
)
RE_STRING = re.compile(r"\"((?:[^\"\\]|\\.)*)\"", re.S)
RE_INSTALL = re.compile(r"install_element\s*\(\s*(\w+)\s*,\s*&(\w+)\s*\)")


def sources(srcdir):
    bgpd = os.path.join(srcdir, "bgpd")
    for name in sorted(os.listdir(bgpd)):
        if name.endswith(".c"):
            with open(os.path.join(bgpd, name), encoding="utf-8") as f:
                yield name, f.read()


def families(srcdir):
    texts = {}
    nodes = {}
    for _, text in sources(srcdir):
        for m in RE_DEF.finditer(text):
            texts[m.group(1)] = "".join(RE_STRING.findall(m.group(2)))
        for m in RE_INSTALL.finditer(text):
            nodes.setdefault(m.group(2), set()).add(m.group(1))

    table = []
    for leaf, cmds, word in LEAVES:
        if isinstance(cmds, str):
            cmds = (cmds,)
        installed = set()
        for cmd in cmds:
            if cmd not in texts:
                sys.exit("{}: {} is not defined".format(leaf, cmd))
            if word not in texts[cmd]:
                sys.exit("{}: the text of {} lacks {}".format(leaf, cmd, word))
            installed |= nodes.get(cmd, set())
        unknown = installed - set(NODE_FAMILY) - {"BGP_NODE"}
        if unknown:
            sys.exit(
                "{}: {} in nodes of no family: {}".format(leaf, cmds, sorted(unknown))
            )
        fams = [f for n, f in NODE_FAMILY.items() if n in installed]
        fams.sort(key=FAMILY_ORDER.index)
        table.append({"leaf": leaf, "command": " ".join(cmds), "families": fams})
    return table


def main(argv):
    as_json = "--json" in argv
    args = [a for a in argv if a != "--json"]
    srcdir = args[0] if args else os.path.join(os.path.dirname(__file__), "..")
    table = families(srcdir)
    if as_json:
        print(json.dumps(table, indent=2))
        return
    for row in table:
        print("{}\t{}".format(row["leaf"], " ".join(row["families"])))


if __name__ == "__main__":
    main(sys.argv[1:])
