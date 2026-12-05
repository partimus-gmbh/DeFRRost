# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The family sets of the policy leaves of the BGP model:
tools/bgp-policy-families.py derives them
from the install_element() calls of classic bgpd; the sets below are the
ones the model uses (ORF in the unicast, multicast and labeled
families; neighbor prefix-lists not in l2vpn-evpn; the own-AS map also in
l2vpn-evpn; the RIB map in v4 unicast and multicast and v6 unicast). A
command moved to another node changes a set here first.
"""

import importlib.util
import os

basedir = os.path.dirname(os.path.abspath(__file__))
srcdir = os.path.normpath(os.path.join(basedir, "..", ".."))

SHORT = {
    "ipv4-unicast": "v4u",
    "ipv4-multicast": "v4m",
    "ipv4-labeled-unicast": "v4lu",
    "ipv6-unicast": "v6u",
    "ipv6-multicast": "v6m",
    "ipv6-labeled-unicast": "v6lu",
    "ipv4-vpn": "v4vpn",
    "ipv6-vpn": "v6vpn",
    "ipv4-flowspec": "v4fs",
    "ipv6-flowspec": "v6fs",
    "l2vpn-evpn": "evpn",
    "ipv4-unreachability": "v4unreach",
    "ipv6-unreachability": "v6unreach",
    "link-state": "ls",
}

EXPECTED = {
    "import-route-map, export-route-map": "v4u v4m v4lu v6u v6m v6lu v4vpn v6vpn v4fs v6fs evpn v4unreach v6unreach ls",
    "import-prefix-list, export-prefix-list": "v4u v4m v4lu v6u v6m v6lu v4vpn v6vpn v4fs v6fs",
    "import-access-list, export-access-list": "v4u v4m v4lu v6u v6m v6lu v4vpn v6vpn",
    "import-as-path-list, export-as-path-list": "v4u v4m v4lu v6u v6m v6lu v4vpn v6vpn v4fs v6fs",
    "allow-own-as-route-map": "v4u v4m v4lu v6u v6m v6lu v4vpn v6vpn evpn v4unreach v6unreach",
    "unsuppress-route-map": "v4u v4m v4lu v6u v6m v6lu v4vpn v6vpn",
    "conditional-advertisement/*": "v4u v4m v4lu v6u v6m v6lu v4vpn v6vpn",
    "default-originate/route-map": "v4u v4m v4lu v6u v6m v6lu",
    "outbound-route-filter": "v4u v4m v4lu v6u v6m v6lu",
    "network/route-map": "v4u v4m v4lu v6u v6m v6lu",
    "aggregate-address/route-map, suppress-route-map": "v4u v4m v4lu v6u v6lu",
    "redistribute/route-map": "v4u v6u",
    "rib-route-map": "v4u v4m v6u",
    "distance-by-source/access-list": "v4u v4m",
}


def load_script():
    """The script as a module (its file name is not an identifier)."""
    path = os.path.join(srcdir, "tools", "bgp-policy-families.py")
    spec = importlib.util.spec_from_file_location("bgp_policy_families", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_family_sets():
    table = load_script().families(srcdir)
    found = {row["leaf"]: " ".join(SHORT[f] for f in row["families"]) for row in table}
    assert found == EXPECTED, "the family sets changed: {}".format(
        {
            leaf: (EXPECTED.get(leaf), found.get(leaf))
            for leaf in set(found) | set(EXPECTED)
            if found.get(leaf) != EXPECTED.get(leaf)
        }
    )
