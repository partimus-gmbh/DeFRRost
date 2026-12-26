# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""The hosts of bgp_evpn_irb_mh and the rows leaf1 has for them, for the modules
of bgp_evpn_neigh_rows with a segment."""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_mh"))

# pylint: disable=C0413
from irb_mh_common import (
    HM_IP,
    HM_IP6,
    HM_MAC,
    HOSTS,
    expect,
    hm_announce,
    ping,
    set_active,
    vip,
    vip6,
)
from irb_edge_common import host_mac
from neigh_rows_common import check_rows, kind, rows

VNI = 100
SVI = "vlan%d" % VNI


def hosts_rows(tgen, *hosts):
    "The remote rows of hosts behind leaf2 alone, as check_rows() wants them."
    return {
        HOSTS[h][family]: ("remote", host_mac(tgen.gears[h]))
        for h in hosts
        for family in ("ip", "ip6")
    }


SYNCHRONIZED = {HM_IP: ("synchronized", HM_MAC), HM_IP6: ("synchronized", HM_MAC)}


def everybody_speaks(tgen):
    """hm through leaf2, h2 and hx resolve both gateway addresses: leaf2
    learns all three, leaf1 has them from leaf2's routes. They speak until it
    is so: a bridge does not learn a host while it has the MAC from a route,
    and leaf2 takes back a neighbor that the kernel holds for stale."""
    want = dict(SYNCHRONIZED, **hosts_rows(tgen, "h2", "hx"))

    def _round():
        hm_announce(tgen)
        expect(ping, tgen.gears["hm"], vip6(VNI))
        for h in ("h2", "hx"):
            for gw in (vip(VNI), vip6(VNI)):
                expect(ping, tgen.gears[h], gw)
        return check_rows(tgen.gears["leaf1"], want, SVI)

    set_active(tgen, "leaf2")
    expect(_round, count=60)


def check_no_mark(leaf, dev=SVI):
    "No row on dev is zebra's remote or synchronized one."
    marked = {
        ip: r
        for ip, r in rows(leaf, dev).items()
        if kind(r) in ("remote", "synchronized")
    }
    return "%s %s: %s" % (leaf.name, dev, marked) if marked else None
