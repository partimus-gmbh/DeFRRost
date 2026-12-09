# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the modules of bgp_af_session share: the topology of a module, the
JSON of a neighbor, and waiting for a condition without a sleep.
"""

import ipaddress
import json
import os

from lib import topotest
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))


def start(request, directory, routers):
    """The routers on one switch, each with its frr.conf of directory/;
    the started Topogen."""
    tgen = Topogen({"s1": tuple(routers)}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, directory, name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    return tgen


def vtysh_json(router, command):
    "The JSON answer of command, {} when it is not JSON."
    try:
        return json.loads(router.vtysh_cmd(command))
    except ValueError:
        return {}


def neighbor(router, address):
    "The JSON of router's neighbor address ({} when it is not shown)."
    return vtysh_json(router, "show bgp neighbors %s json" % address).get(address, {})


def stat(router, address, key):
    "One counter of messageStats, or of the neighbor itself (None: not shown)."
    peer = neighbor(router, address)
    if key in peer:
        return peer[key]
    return peer.get("messageStats", {}).get(key)


BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"


def _peer(peer):
    "The list and the key of peer, a neighbor address or a group name."
    try:
        ipaddress.ip_address(peer)
        return "neighbor", "address"
    except ValueError:
        return "group", "name"


def af_merge(peer, family, leaves):
    "The edit merging leaves into family of peer in the default instance."
    lst, key = _peer(peer)
    bgp = {lst: [{key: peer, "address-family": {family: leaves}}]}
    return (
        "merge",
        "/frr-services:services",
        {"frr-services:services": {"l3vpn": [{"name": "default", "frr-bgp:bgp": bgp}]}},
    )


def af_delete(peer, family, leaf):
    "The edit deleting leaf of family of peer in the default instance."
    lst, key = _peer(peer)
    xpath = "%s/%s[%s='%s']/address-family/%s/%s" % (BGP, lst, key, peer, family, leaf)
    return ("delete", xpath, None)


def configure(router, *edits):
    "The edits (af_merge, af_delete) in one commit."
    edits_ok(router, list(edits))


def established(router, address):
    "A check: router's neighbor address is Established."

    def check():
        state = neighbor(router, address).get("bgpState")
        if state != "Established":
            return "%s of %s is %s" % (address, router.name, state)
        return None

    return check


def wait_for(check, what, count=60, wait=1):
    """Waits until check() returns None and fails with its last answer and
    what otherwise."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)
