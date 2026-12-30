# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
leaf2 whose daemons end and start again, and what holds the ports of its segment then.
"""

import json
import os
import sys
import time

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.common_config import (  # noqa: E402
    kill_router_daemons,
    start_router_daemons,
)
from lib.evpn import evpn_zebra_es  # noqa: E402
from lib.evpn_segment import segment_path  # noqa: E402
from lib.mgmt_edit import config, edit_ok  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import ES_IF, ES_LEAVES, ESI, running, vtep  # noqa: E402
from mh_df_common import role  # noqa: E402
from mh_host_common import HOST_BOND  # noqa: E402
from mh_port_down_common import OPEN, link, member, reasons  # noqa: E402

START = "startup-delay"
NO_UPLINK = "uplinks-down"
OTHER_SERVES = "other-node-serves"
# a port that serves, as port_at() has it
ON = OPEN + (None, False)
# far longer than the routes need, and one that a test can wait for
LONG = 120
SHORT = 15
UPLINK = "leaf2-eth0"
PREFERENCE = {"leaf1": 50000, "leaf2": 40000}


def set_uplink(node, state):
    node.cmd_raises("ip link set %s %s" % (UPLINK, state))


def set_delay(node, seconds):
    config(node, "configure terminal\nevpn mh startup-delay %d\n" % seconds)


def kill(node, *daemons):
    "What is configured now is in the file that a daemon reads at its start."
    node.vtysh_cmd("write memory")
    kill_router_daemons(get_topogen(), node.name, list(daemons), save_config=False)


def start_again(node, *daemons):
    failed = start_router_daemons(get_topogen(), node.name, list(daemons))
    assert not failed, failed


def host_uses_leaf2(mode):
    "An active-backup host sends by leaf2 alone, one with LACP by both."
    if mode == "active-backup":
        running().gears["hm"].cmd_raises(
            "ip link set %s type bond active_slave hm-eth1" % HOST_BOND
        )


def entry_mode(name, es_mode, **election):
    entry = {
        "name": ES_IF,
        "esi": ESI,
        "interface": ES_IF,
        "mode": es_mode,
        "df-election": {"preference": PREFERENCE[name], **election},
    }
    data = {"frr-services:ethernet-segment": [entry]}
    edit_ok(running().gears[name], "replace", segment_path(ES_IF), data)


def leaf2_serves():
    "It is the forwarder of the segment and leaf1 is not, and each knows of the other."

    def _seen():
        seen = {}
        for name in ES_LEAVES:
            es = evpn_zebra_es(running().gears[name], ESI)
            seen[name] = role(es), [v.get("vtep") for v in es.get("vteps", [])]
        return seen

    want = {"leaf1": ("nonDF", [vtep("leaf2")]), "leaf2": ("df", [vtep("leaf1")])}
    topotest.expect_within(_seen, want, 60, "leaf2 serves the segment")


def says(node):
    shown = json.loads(node.vtysh_cmd("show evpn json"))
    return shown.get("startupHold"), shown.get("firstRoutes")


def knows_h3(node):
    h3 = running().gears["h3"]
    address = json.loads(h3.cmd_raises("ip -j link show h3-eth0"))[0]["address"]
    fdb = json.loads(node.cmd_raises("bridge -j fdb show dev vxlan100"))
    return any(r["mac"] == address and r.get("dst") for r in fdb)


def out_of_sync(node, name=None):
    "The filter that has LACP tell the host to use its other links is at the member."
    dev = name or member(node)
    shown = node.cmd_raises("tc -j filter show dev %s egress" % dev)
    return any("options" in row for row in json.loads(shown or "[]"))


def off(mode, why):
    """The port of an all-active segment while the node keeps its hosts off. The links stay
    up whatever happens, and a host without LACP hears nothing: for it the port is on.
    """
    return OPEN + (why, True) if mode == "802.3ad" else ON


def port_at(node, name=None, esi=ESI):
    "The link and what holds it down, for what the hosts are kept off, and whether LACP says it."
    held_for = evpn_zebra_es(node, esi).get("linkHeldFor")
    return link(node, name), reasons(node, name), held_for, out_of_sync(node, name)


def port_is(node, want, limit, name=None, esi=ESI):
    topotest.expect_within(
        lambda: port_at(node, name, esi), want, limit, "%s: the port" % node.name
    )


def _stays(look, want, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        now = look()
        assert now == want, now
        topotest.sleep(0.5, "the port has to stay as it is")


def port_stays(node, want, seconds):
    "It is so for as long, by the kernel and by zebra."
    _stays(lambda: port_at(node), want, seconds)


def stays(node, want, seconds):
    "The same of the link and what holds it down."
    _stays(lambda: (link(node), reasons(node)), want, seconds)


def signs(node, during):
    "Whether out_of_sync() was so, looked at each 20 ms meanwhile."
    look = (
        "while :; do tc filter show dev %s egress | grep -q flower && echo 1 || echo 0;"
        " sleep .02; done" % member(node)
    )
    watch = node.popen(["bash", "-c", look], text=True)
    try:
        during()
    finally:
        watch.terminate()
        seen, _ = watch.communicate(timeout=10)
    assert len(seen.split()) > 10, seen
    return [one == "1" for one in seen.split()]
