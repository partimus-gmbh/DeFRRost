#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The bond of a leaf that does not serve its port-active segment changes between LACP and
active-backup while zebra runs, beside a server that says nothing in LACP.

- Linux takes another mode only for a bond that is down and has no member.
- By that way the sign follows, with each value of link-hold: out of sync in LACP with the
  link up, or the link is down.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.evpn_segment import link_hold_ok
from lib.topogen import get_topogen
from port_active import (
    MEMBER,
    SIGN,
    SYSTEM,
    bond,
    lab,
    links_come_back,
    one_serves,
    within,
    zebra_es,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

PORT = "leaf2-eth1"
MODES = {
    "lacp": "%s ad_actor_system %s" % (bond("lacp", "fast"), SYSTEM),
    "active-backup": bond("active-backup", "fast"),
}


@pytest.fixture(scope="module", autouse=True)
def tgen(request):
    "leaf1 serves. Then the server has no bond, and its links are up."
    made = lab(request.module.__name__, "lacp")
    within(90, lambda: one_serves("leaf1", "lacp"), "leaf1 serves the port")
    net = made.net["hm"]
    # a link that leaves its bond is down for a moment, and leaf2 can serve then
    for member in MEMBER.values():
        for words in ("nomaster", "down"):
            net.cmd_raises("ip link set %s %s" % (member, words))
    links_come_back(lambda leaf: net.cmd_raises("ip link set %s up" % MEMBER[leaf]))
    within(30, lambda: signs("lacp"), "leaf2 does not serve and says so")
    yield made
    made.stop_topology()


def leaf2(*commands):
    for command in commands:
        get_topogen().net["leaf2"].cmd_raises("ip link set " + command)


def link_is_up():
    flags = get_topogen().net["leaf2"].cmd("cat /sys/class/net/%s/flags" % PORT)
    return bool(int(flags, 16) & 1)


def changed_to(mode):
    "By the only way there is."
    leaf2(PORT + " nomaster", "es1 down", "es1 type bond " + MODES[mode], "es1 up")
    leaf2(PORT + " down", PORT + " master es1")


def signs(mode):
    es = zebra_es("leaf2")
    if es.get("hostSignal") == SIGN[mode] and link_is_up() == (mode == "lacp"):
        return None
    return "link %s, %s" % (link_is_up(), es)


def test_a_bond_in_use_keeps_its_mode(record_property):
    "With a member, with the bond up, and with both."
    states = {
        "member, up": (),
        "member, down": ("es1 down",),
        "no member, up": ("es1 up", PORT + " nomaster"),
    }
    try:
        for state, commands in states.items():
            leaf2(*commands)
            status, out, err = (
                get_topogen()
                .net["leaf2"]
                .cmd_status("ip link set es1 type bond mode active-backup", warn=False)
            )
            record_property(state, out + err)
            topotest.logger.info("MEASURED %s: %s %s%s", state, status, out, err)
            assert status, "%s: the kernel takes another mode" % state
            mode = "cat /sys/class/net/es1/bonding/mode"
            assert "802.3ad" in get_topogen().net["leaf2"].cmd(mode), state
    finally:
        leaf2(PORT + " down", PORT + " master es1", "es1 up")
    within(10, lambda: signs("lacp"), "the sign is there again")


@pytest.mark.parametrize("link_hold", (None, "none", "admin-down"))
def test_the_sign_follows_the_mode(link_hold):
    link_hold_ok(get_topogen().gears["leaf2"], link_hold)
    try:
        for mode in ("active-backup", "lacp", "active-backup"):
            changed_to(mode)
            # below the 10 s of silence: the change itself is noticed
            within(8, lambda to=mode: signs(to), "the sign of " + mode)
    finally:
        link_hold_ok(get_topogen().gears["leaf2"], None)
        changed_to("lacp")
    within(8, lambda: signs("lacp"), "the sign of lacp")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
