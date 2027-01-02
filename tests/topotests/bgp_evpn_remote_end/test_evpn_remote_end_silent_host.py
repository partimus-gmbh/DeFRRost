#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_evpn_remote_end_silent_host.py
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The bridge domain bd100 of pe1 stops to serve and serves again in one go, before
zebra has a turn for the rows of its bridge. The host hs of the segment does not
speak meanwhile and has nothing to say later: that it is there says its row in the
kernel's bridge alone, and zebra has written that one. The row stays, zebra reads
it and pe4 has the route of pe1 again.

zebra is held while the kernel takes the bridge domain away and gives it back, so
it reads both at once.
"""

import json
import os
import re
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topolog import logger
from remote_end_common import MACS, SVI, arrived, begin, expect, start

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# the RD of pe1's bd100
RD = "10.0.0.1:100"
# what the kernel does to bd100, and the undoing
WAYS = {
    "tenant": ["ip link set %s master t2", "ip link set %s master t1"],
    "device": ["ip link set vxlan100 down", "ip link set vxlan100 up"],
    "vlan": [
        "bridge vlan del vid 100 dev vxlan100",
        "bridge vlan add vid 100 pvid untagged dev vxlan100",
    ],
}


TENANT = "/frr-services:services/vpls[name='bd100']/vrf"


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    yield from start(request.module, svi_of_its_own=True)


@pytest.fixture(scope="module", name="pe1")
def fixture_pe1(tgen):
    "The VRF t2 of the tenant T2 beside T1"
    pe1 = tgen.gears["pe1"]
    pe1.cmd_raises("ip link add t2 type vrf table 1002")
    pe1.cmd_raises("ip link set t2 up")
    edit_ok(
        pe1,
        "merge",
        "/frr-vrf:vrf[name='T2']",
        {"frr-vrf:vrf": [{"name": "T2", "type": "tenant", "linux-vrf": "t2"}]},
    )
    return pe1


def row(pe1):
    "The port and the state of hs in the kernel's bridge, None without a row"
    for entry in json.loads(pe1.cmd_raises("bridge -j fdb show br br100 vlan 100")):
        if entry["mac"] == MACS["hs"]:
            return entry["ifname"], entry.get("state", "")
    return None


def told(pe4):
    "Whether pe4 has a route of pe1 for hs"
    out = json.loads(pe4.vtysh_cmd("show bgp l2vpn evpn route type macip json"))
    return any("[%s]" % MACS["hs"] in key for key in out.get(RD, {}))


def zebra_log(pe1, since=0):
    path = os.path.join(pe1.logdir, "pe1", "zebra.log")
    with open(path, encoding="utf-8", errors="replace") as log:
        return log.read().splitlines()[since:]


def words_of(pe1, since):
    "What zebra logs of bd100, and what it asks of the row of hs, in their order"
    found = []
    for line in zebra_log(pe1, since):
        stands = re.search(r"L2-VNI 100: .*, ([\w-]+)$", line)
        asked = re.search(r"bridge row of MAC %s .*: (\w+) port" % MACS["hs"], line)
        if stands:
            found.append(stands.group(1))
        elif asked:
            found.append("row " + asked.group(1))
    return found


def serves_again(pe1, way):
    "What zebra logs of bd100 and of the row of hs while it reads both changes at once"
    commands = [x % SVI["pe1"] if "%s" in x else x for x in WAYS[way]]
    since = len(zebra_log(pe1))
    zebra = pe1.claim_locked_pidfile("/var/run/frr/zebra.pid")
    assert zebra is not None, "zebra does not run on pe1"
    assert zebra.signal(signal.SIGSTOP), "zebra on pe1 exited"
    try:
        for command in commands:
            pe1.cmd_raises(command)
    finally:
        assert zebra.signal(signal.SIGCONT), "zebra on pe1 exited"

    def turned():
        words = words_of(pe1, since)
        return "up" in words and any(x.startswith("row") for x in words)

    expect(turned, True, "bd100 serves again and the row had its turn")
    return words_of(pe1, since)


@pytest.mark.parametrize("way", list(WAYS))
def test_silent_host_is_found_again(tgen, pe1, way):
    begin()
    pe4 = tgen.gears["pe4"]
    arrived("h4", "hs")
    expect(lambda: told(pe4), True, "a route of pe1 for hs at pe4")
    # zebra's own row: a peer of the segment has hs too
    expect(lambda: row(pe1), ("hostbond1", "static"), "the row of hs at pe1")

    words = serves_again(pe1, way)
    logger.info("bd100 and the row of hs: %s", words)
    first = next(at for at, word in enumerate(words) if word.startswith("row"))
    assert first and words[first - 1] == "up" and set(words[:first]) != {"up"}, (
        "the row had its turn before bd100 served again: %s" % words
    )
    topotest.sleep(2, "pe4 has heard the end of the routes")
    topotest.expect_within(
        lambda: (told(pe4), (row(pe1) or [None])[0]),
        (True, "hostbond1"),
        30,
        "pe4 has a route of pe1 for hs, and pe1 the row of hs",
    )
    assert "row none" not in words, "zebra deleted the row of hs unread: %s" % words
    assert arrived("hs", "h4") == 3, "frames of h4 at hs"


def test_silent_host_moves_with_its_tenant(tgen, pe1):
    """The configuration takes bd100 to T2 and its SVI follows, then both go back.
    The first change ends the hosts, the second one lets bd100 serve again."""
    begin()
    pe4 = tgen.gears["pe4"]
    arrived("h4", "hs")
    expect(lambda: told(pe4), True, "a route of pe1 for hs at pe4")
    expect(lambda: row(pe1), ("hostbond1", "static"), "the row of hs at pe1")

    for vrf in ("t2", "t1"):
        since = len(zebra_log(pe1))
        edit_ok(pe1, "replace", TENANT, {"frr-services:vrf": vrf.upper()})
        pe1.cmd_raises("ip link set %s master %s" % (SVI["pe1"], vrf))
        topotest.sleep(2, "pe4 has heard the end of the routes")
        topotest.expect_within(
            lambda: (told(pe4), (row(pe1) or [None])[0]),
            (True, "hostbond1"),
            30,
            "in %s: pe4 has a route of pe1 for hs, and pe1 the row of hs" % vrf,
        )
        words = words_of(pe1, since)
        assert "row none" not in words, "zebra deleted the row of hs unread: %s" % words
    expect(lambda: arrived("hs", "h4"), 3, "frames of h4 at hs", count=5)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
