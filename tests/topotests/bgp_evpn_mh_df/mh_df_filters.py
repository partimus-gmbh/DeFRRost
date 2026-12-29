# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The tc filters zebra keeps for the segment of mh_df_common.py with two leaves
and the single VXLAN device: what the kernel shows of them, and what zebra says.
"""

import functools
import json

from lib import topotest

from mh_df_common import ES_IF, ESI, evpn_zebra_es, host_port, ready

ES_LEAVES = ("leaf1", "leaf2")

# (device, hook, chain, preference) of each filter: the one peer has one index
MARKER = ("vxlan0", "ingress", 0, 17)
PEER_MARKER = ("vxlan0", "ingress", 0, 18)
JUMP = (ES_IF, "egress", 0, 20)
# for what the bridge floods, where the kernel tells tc of it (Linux 6.5 and later,
# with CONFIG_NET_TC_SKB_EXT): zebra tests that when the first segment comes
JUMP_MISS = (ES_IF, "egress", 0, 21)
BIAS_DROP = (ES_IF, "egress", 17, 20)
NON_DF_DROP = (ES_IF, "egress", 17, 23)
CLEARS = (("bridge", "ingress", 0, 22), ("bridge", "egress", 0, 22))
OF_DF = sorted((MARKER, PEER_MARKER, JUMP, JUMP_MISS, BIAS_DROP) + CLEARS)
OF_NON_DF = sorted(OF_DF + [NON_DF_DROP])

# A change of the kernel's filters by hand is an event: a pass or two behind it.
# But a device that needs writes again and again, as in the cases here, is held
# for up to 10 s between two of them.
SOON = 12
# the clsact first, then its filters: each of the two can be held
SOON_CLSACT = 24
# behind a restart: the start of zebra and bgpd, then 3 s in which all is there
START = 60

# the leaf that is DF and has no peer: only what the next peer or role needs
OF_LONE_DF = sorted((MARKER,) + CLEARS)
# the leaf without a word of bgpd and without a peer
OF_LONE_CLOSED = sorted((MARKER, JUMP, JUMP_MISS, NON_DF_DROP) + CLEARS)
# what a new device costs: its clsact, its filters, for a bridge the markers
NEW = 5
# a pass is due 30 s after the last one
PERIOD = 30

# the handle of each, as tc takes it: the one peer has index 1
HANDLES = {
    MARKER: "0x60000001",
    PEER_MARKER: "0x60010001",
    JUMP: "0x60030001",
    JUMP_MISS: "0x60030001",
    BIAS_DROP: "0x81000000/0xff000000",
    NON_DF_DROP: "0x80000000/0x80000000",
    CLEARS[0]: "0x60040001",
    CLEARS[1]: "0x60040001",
}

# zebra's words for the filters
ROWS = {
    MARKER: "marker",
    PEER_MARKER: "peer-marker",
    JUMP: "jump",
    JUMP_MISS: "jump-miss",
    BIAS_DROP: "bias-drop",
    NON_DF_DROP: "non-df-drop",
    CLEARS[0]: "clear",
    CLEARS[1]: "clear",
}


def filters(leaf, devs=None):
    """The filters at the hooks of devs, by default the leaf's bridge, VXLAN device
    and access ports."""
    found = []
    for dev in devs or ("bridge", "vxlan0", ES_IF, host_port(leaf.name)):
        for hook in ("ingress", "egress"):
            raw = leaf.cmd_raises("tc -j filter show dev %s %s" % (dev, hook)).strip()
            for entry in json.loads(raw) if raw else []:
                # the head of a preference has no options
                if entry.get("options"):
                    found.append((dev, hook, entry.get("chain", 0), entry["pref"]))
    return sorted(found)


def filters_are(leaf, want, limit=SOON, devs=None):
    topotest.expect_within(
        functools.partial(filters, leaf, devs),
        want,
        limit,
        "%s: the filters of the segment" % leaf.name,
    )


def settled(tgen):
    "leaf1 is the DF, and both leaves have their filters."
    ready(tgen, ES_LEAVES)
    filters_are(tgen.gears["leaf1"], OF_DF, START)
    filters_are(tgen.gears["leaf2"], OF_NON_DF, START)


def es_filter(leaf):
    return leaf.vtysh_cmd("show evpn es-filter json", isjson=True)


def state(leaf):
    "What zebra says of the segment's filters: (state, reason)."
    found = evpn_zebra_es(leaf, ESI).get("bumFilter", {})
    return (found.get("state"), found.get("reason"))


def state_is(leaf, want, limit=SOON):
    topotest.expect_within(
        functools.partial(state, leaf),
        want,
        limit,
        "%s: the state of the segment's filters" % leaf.name,
    )


ENFORCED = ("enforced", None)
