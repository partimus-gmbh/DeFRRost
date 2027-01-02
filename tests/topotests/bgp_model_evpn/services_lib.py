# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The services of bgp_model_evpn's routers and the BGP of l3vpn default, the
instance of the default VRF: an entry of the services like the tenants, so
a test that puts the whole services (replace) keeps that entry in the tree
it puts.
"""

import copy

from lib import static_model
from lib.topogen import get_topogen

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
# The instance of the default VRF: the BGP of l3vpn default.
BGP = ROOT + "/l3vpn[name='default']/frr-bgp:bgp"


def with_base(tree, base):
    """tree, the services ({MODULE: {...}}, None for none), with l3vpn
    default whose BGP is base ({"frr-bgp:bgp": ...}, as the test wrote it
    last): a replace of the services by it changes every service but the
    instance of the default VRF and r1's static routes. tree must not hold
    l3vpn default."""
    tree = copy.deepcopy(tree) if tree else {MODULE: {}}
    l3vpns = tree[MODULE].setdefault("l3vpn", [])
    assert all(entry["name"] != "default" for entry in l3vpns), tree
    entry = {"name": "default"}
    entry.update(copy.deepcopy(base))
    l3vpns.append(entry)
    return static_model.with_routes(get_topogen().gears["r1"], tree)
