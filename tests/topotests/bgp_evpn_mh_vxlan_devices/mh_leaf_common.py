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
from mh_port_down_common import link, reasons  # noqa: E402

START = "startup-delay"
NO_UPLINK = "uplinks-down"
OTHER_SERVES = "other-node-serves"
HELD = ((False, 1), [START])
CUT_OFF = ((False, 1), [NO_UPLINK])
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


def stays(node, want, seconds):
    "It is so for as long, by the kernel and by zebra."
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        now = link(node), reasons(node)
        assert now == want, now
        topotest.sleep(0.5, "the port has to stay as it is")
