#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A port-active segment, and a server with a static bond (balance-xor): it sends by each
link that is up, and speaks no LACP.

- The bonds of the leaves speak LACP: the server can not be told. The link of leaf2 stays
  up, and "show evpn es" says at both leaves that nobody answers.
- They are in active-backup mode: the link of leaf2 is down, and no frame is lost.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen
from port_active import (
    MEMBER,
    SIGN,
    VNIS,
    Stream,
    forwards,
    lab,
    links_come_back,
    one_serves,
    within,
    zebra_es,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module", params=("lacp", "active-backup"))
def how(request):
    "How the bonds of the leaves are, beside a server with a static one."
    tgen = lab("%s_%s" % (request.module.__name__, request.param), request.param)
    within(90, lambda: one_serves("leaf1", request.param), "leaf1 serves")
    commands = ["ip link set bond0 down"]
    for member in MEMBER.values():
        commands += ["ip link set %s nomaster" % member, "ip link set %s down" % member]
    commands += ["ip link set bond0 type bond mode balance-xor miimon 50"]
    for command in commands + ["ip link set bond0 up"]:
        tgen.net["hm"].cmd_raises(command)
    links_come_back(
        lambda leaf: tgen.net["hm"].cmd_raises(
            "ip link set %s master bond0" % MEMBER[leaf]
        )
    )
    yield request.param
    tgen.stop_topology()


def carriers():
    "The leaves that the server has a link to."
    net = get_topogen().net["hm"]
    path = "/sys/class/net/%s/operstate"
    return [n for n, m in MEMBER.items() if net.cmd("cat " + path % m).strip() == "up"]


def settled(how):
    "None if leaf1 serves the port, and leaf2 gives its sign."
    said = {leaf: zebra_es(leaf) for leaf in MEMBER}
    if forwards("leaf1") != list(VNIS) or forwards("leaf2"):
        return said
    if [es.get("hostSignal") for es in said.values()] != ["none", SIGN[how]]:
        return said
    links = list(MEMBER) if how == "lacp" else ["leaf1"]
    if carriers() != links:
        return "the server has links to %s" % carriers()
    # there only where the bond of the leaf speaks it
    want = [False, False] if how == "lacp" else [None, None]
    return None if [es.get("hostSpeaksLacp") for es in said.values()] == want else said


def test_a_static_bond(how, record_property):
    within(90, lambda: settled(how), "leaf1 serves, and leaf2 gives its sign")
    said = get_topogen().gears["leaf2"].vtysh_cmd("show evpn es detail")
    assert ("nobody answers" in said) == (how == "lacp"), said
    # longer than any time that something waits for an answer in LACP
    topotest.sleep(25, "the server says nothing")
    assert settled(how) is None, settled(how)
    if how == "active-backup":
        with Stream(4) as stream:
            pass
        stream.check(record_property, "a static bond", 0.01, "leaf1")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
