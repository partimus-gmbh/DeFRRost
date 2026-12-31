# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
leaf2 whose daemons end and start again, and what holds the ports of its segment then.
"""

import contextlib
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
from lib.evpn_segment import link_hold_ok, segment_path  # noqa: E402
from lib.mgmt_edit import config, edit_ok, vtysh_ok  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import ES_IF, ES_LEAVES, ESI, running, vtep  # noqa: E402
from mh_df_common import role  # noqa: E402
from mh_host_common import HOST_BOND, host_bond  # noqa: E402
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


# the host's bond, with LACP or without. ADMIN_DOWN: without, and a hold sets the links down
ADMIN_DOWN = "admin-down"
MODES = ["active-backup", "802.3ad", ADMIN_DOWN]


def bond_mode(mode):
    return "active-backup" if mode == ADMIN_DOWN else mode


def host_and_hold(mode):
    "The host's bond, those that it ends in, and what the nodes set for all segments."
    running()
    host_bond(bond_mode(mode))
    for name in ES_LEAVES:
        link_hold_ok(running().gears[name], mode if mode == ADMIN_DOWN else None)


def set_uplink(node, state):
    node.cmd_raises("ip link set %s %s" % (UPLINK, state))


def uplink_counts(node, on):
    line = "%sevpn mh uplink" % ("" if on else "no ")
    status, out, err = node.net.cmd_status(
        "vtysh -c 'configure terminal' -c 'interface %s' -c '%s'" % (UPLINK, line),
        warn=False,
    )
    vtysh_ok(node, line, status, out + err)


def second_uplink(node):
    "uplink0 is good, and leads nowhere."
    config(node, "configure terminal\ninterface uplink0\n evpn mh uplink\n")
    node.cmd_raises("ip link set far0 up")
    node.cmd_raises("ip link set uplink0 up")


def no_second_uplink(node):
    "An uplink that is configured and is not there counts as one without a link."
    config(node, "configure terminal\ninterface uplink0\n no evpn mh uplink\n")
    node.cmd_raises("ip link del uplink0 || true")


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
    if mode != "802.3ad":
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


@contextlib.contextmanager
def leaf2_elected():
    """leaf2 has the higher preference of the two in each entry_mode() from here on. The
    files of one worker share what they import, so the end takes it back in any case."""
    PREFERENCE.update(leaf1=30000)
    try:
        yield
    finally:
        PREFERENCE.update(leaf1=50000)


def _preference(node):
    "What is configured there, by bgpd, or None."
    es = node.vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI, isjson=True) or {}
    return es.get("localEsDfPreference")


def leaf2_serves():
    """It is the forwarder of the segment and leaf1 is not, and each knows of the other. The
    preferences have to say so too: a leaf also serves for as long as the port of the
    other one is not up, and that ends by itself."""

    def _seen():
        seen = {}
        for name in ES_LEAVES:
            es = evpn_zebra_es(running().gears[name], ESI)
            seen[name] = role(es), [v.get("vtep") for v in es.get("vteps", [])]
        prefer = [_preference(running().gears[name]) for name in ES_LEAVES]
        seen["leaf2 is preferred"] = None not in prefer and prefer[1] > prefer[0]
        return seen

    want = {
        "leaf1": ("nonDF", [vtep("leaf2")]),
        "leaf2": ("df", [vtep("leaf1")]),
        "leaf2 is preferred": True,
    }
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
    # a port that is no bond has the filters of its VLANs there too
    return "pedit" in node.cmd_raises("tc filter show dev %s egress" % dev)


def off(mode, why):
    """The port of an all-active segment while the node keeps its hosts off. The links stay
    up unless the setting is another one, and a host without LACP hears nothing: for it the
    port is on.
    """
    if mode == ADMIN_DOWN:
        return ((False, 1), [why], why, False)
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
