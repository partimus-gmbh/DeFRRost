#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A frame to an address that the bridge does not know is flooded as a broadcast is, and
the port of an all-active segment filters it as one: a host does not get its own frame
back by the other leaf, and one from the overlay once. A virtual machine behind the
host stays where the host's bridge has it. Known unicast passes, whichever leaf it
comes by.

The host's bond has LACP. leaf1 is the forwarder, leaf2 is not, h3 is behind leaf3.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.evpn_segment import no_segment_ok, segment_ok  # noqa: E402
from lib.mgmt_edit import config_loads_ok  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import (  # noqa: E402
    ES_IF,
    ES_LEAVES,
    ESI,
    LEAVES,
    converged,
    filter_is as bum_filter_is,
    running,
    start,
    stop,
)
from mh_host_common import HOST_BOND, host_bond, traffic  # noqa: E402
from mh_leaf_common import PREFERENCE, kill, leaf2_serves, start_again  # noqa: E402
from mh_port_down_common import OPEN, is_now  # noqa: E402
from mh_unknown_common import (  # noqa: E402
    VERIFIED,
    VLAN,
    filter_is,
    filters,
    heard,
    row,
    row_is,
    unknown_filter,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

HOST = "02:00:00:5e:01:00"
VM = "02:00:00:5e:04:01"
# nobody has them. The bond takes its link by the address, so both leaves get some
NOBODY = ["02:00:00:99:99:%02x" % n for n in range(8)]
ALL = "ff:ff:ff:ff:ff:ff"
EARS = {"hm": ("hm", VLAN), "h3": ("h3", "h3-eth0")}


def setup_module(mod):
    start(mod, "external")
    for name in LEAVES:
        config_loads_ok(get_topogen().gears[name])
    host_bond("802.3ad")
    _settled()


def teardown_module(_mod):
    stop()


def _settled():
    tgen = running()
    for name in ES_LEAVES:
        is_now(tgen.gears[name], OPEN, 60)
        bum_filter_is(tgen.gears[name], ("enforced", None))
    converged(tgen)


def _address(node, dev):
    return json.loads(node.cmd_raises("ip -j link show %s" % dev))[0]["address"]


def test_kernel_is_verified():
    "Both leaves have seen the kernel tell of a flooded frame, and have the filter."
    tgen = running()
    for name in ES_LEAVES:
        filter_is(tgen.gears[name], VERIFIED)
        row_is(tgen.gears[name], True)
        assert "jump-miss" in filters(tgen.gears[name])
        # without the ESI: a line for the node, and each segment of the list has it
        text = tgen.gears[name].vtysh_cmd("show evpn es")
        assert text.startswith("Unknown unicast filter: verified"), text
        listed = json.loads(tgen.gears[name].vtysh_cmd("show evpn es json"))
        assert [e["unknownUnicastFilter"]["state"] for e in listed] == ["verified"]
        # nothing of the test is left at the leaf
        assert "in-far" not in tgen.gears[name].cmd_raises("ip -br link show")
    assert unknown_filter(tgen.gears["leaf3"]) is None
    assert not row(tgen.gears["leaf3"], "leaf3-eth0")


def test_host_gets_none_of_its_own_back():
    "By each of the two links."
    got = heard("hm", VLAN, NOBODY, HOST, EARS)
    assert got == {"hm": (0, 0), "h3": (1000, 0)}


def test_vm_stays_behind_its_host():
    """The host has a bridge with a virtual machine, which sends to addresses nobody has.
    The bridge keeps it at its port, and h3 reaches it."""
    hm, h3 = running().gears["hm"], running().gears["h3"]
    hm.cmd_raises("ip link add vmbr type bridge mcast_snooping 0")
    hm.cmd_raises("ip link set %s master vmbr" % VLAN)
    hm.cmd_raises("ip link add vm-port type veth peer name vm address %s" % VM)
    hm.cmd_raises("ip link set vm-port master vmbr")
    for dev in ("vmbr", "vm-port", "vm"):
        hm.cmd_raises("ip link set %s up" % dev)
    try:
        ears = {"vm": ("hm", "vm"), "h3": ("h3", "h3-eth0")}
        got = heard("hm", "vm", NOBODY, VM, ears, 200)
        assert got == {"vm": (0, 0), "h3": (200, 0)}
        places = json.loads(hm.cmd_raises("bridge -j fdb show br vmbr"))
        assert {p["ifname"] for p in places if p["mac"] == VM} == {"vm-port"}
        got = heard("h3", "h3-eth0", [VM], _address(h3, "h3-eth0"), ears, 2000)
        assert got["vm"] == (2000, 0)
    finally:
        hm.cmd_raises("ip link set %s nomaster" % VLAN)
        hm.cmd_raises("ip link del vm-port")
        hm.cmd_raises("ip link del vmbr")


@pytest.mark.parametrize("forwarder", ES_LEAVES)
def test_unknown_comes_once(forwarder):
    "From the overlay to an address that nobody has: by the forwarder alone."
    tgen = running()
    source = _address(tgen.gears["h3"], "h3-eth0")
    if forwarder == "leaf2":
        segment_ok(tgen.gears["leaf2"], ES_IF, ESI, preference=60000)
        leaf2_serves()
        bum_filter_is(tgen.gears["leaf1"], ("enforced", None))
        bum_filter_is(tgen.gears["leaf2"], ("enforced", None))
    try:
        got = heard("h3", "h3-eth0", NOBODY, source, {"hm": EARS["hm"]}, 2000)
        assert got == {"hm": (2000, 0)}
        # so does a broadcast
        got = heard("h3", "h3-eth0", [ALL], source, {"hm": EARS["hm"]})
        assert got == {"hm": (1000, 0)}
    finally:
        if forwarder == "leaf2":
            leaf2 = tgen.gears["leaf2"]
            segment_ok(leaf2, ES_IF, ESI, preference=PREFERENCE["leaf2"])
            _settled()


def test_known_comes_by_both():
    """h3 and the host know each other: each frame comes once, broadcast between them too.
    The host speaks before that: a frame that leaf3 floods and the others know comes twice.
    """
    count = 8 * 20
    for n in range(8):
        source = HOST[:-2] + "%02x" % n
        heard("hm", VLAN, [ALL], source, {"h3": EARS["h3"]}, count // 8)
    results = traffic(5, lambda: None, back=True)
    for result in results:
        for what in ("broadcast", "unicast"):
            assert (result[what]["lost"], result[what]["twice"]) == (0, 0), results


def test_local_host_reaches_a_silent_one():
    """h2 is behind leaf2, which is not the forwarder. Its frame to an address of the segment
    that is not known came by no tunnel, so leaf2 lets it out."""
    h2 = running().gears["h2"]
    got = heard("h2", "h2-eth0", NOBODY, _address(h2, "h2-eth0"), {"hm": EARS["hm"]})
    assert got == {"hm": (1000, 0)}


def test_known_passes_while_zebra_is_away():
    "zebra of the leaf that is not the forwarder is killed and comes back under traffic."
    leaf2 = running().gears["leaf2"]

    def _restart():
        kill(leaf2, "zebra")
        start_again(leaf2, "zebra")

    results = traffic(20, _restart, back=True)
    assert [r["unicast"]["lost"] for r in results] == [0, 0], results
    filter_is(leaf2, VERIFIED)
    row_is(leaf2, True)
    _settled()


def test_new_address_under_traffic():
    "h3 sends to the host before that has ever spoken: from its first frame on, no frame is lost."
    tgen = running()
    hm, h3 = tgen.gears["hm"], tgen.gears["h3"]
    fresh = "02:00:00:5e:07:01"
    source = _address(h3, "h3-eth0")

    def _speaks():
        args = [
            "python3",
            "-c",
            "import socket,sys\ns=socket.socket(17,3)\n"
            "s.bind((sys.argv[1],0))\ns.send(bytes.fromhex(sys.argv[2])+bytes(48))",
        ]
        hm.cmd_raises([*args, VLAN, "ffffffffffff" + fresh.replace(":", "") + "88b9"])

    got = heard("h3", "h3-eth0", [fresh], source, {"hm": EARS["hm"]}, 4000, _speaks)
    assert got["hm"][0] >= 3999, got


def test_deleted_by_somebody():
    "It comes back."
    leaf2 = running().gears["leaf2"]
    row_is(leaf2, True)
    # zebra hears of it, and can be faster than the next question here
    leaf2.cmd_raises("tc filter del dev %s egress pref 21 chain 0" % ES_IF)
    row_is(leaf2, True)
    bum_filter_is(leaf2, ("enforced", None))


def test_segment_goes_and_comes():
    """The filter goes with the segment, at once or in the middle of what is written for it,
    and nothing is said of it any more. The kernel is not tested again for the next one.
    """
    leaf2 = running().gears["leaf2"]
    for wait in (0, 0.05, 0.2, 0.5, 1, 2):
        no_segment_ok(leaf2, ES_IF)
        topotest.expect_within(
            lambda: [f for f in filters(leaf2) if f], [], 30, "the filters go"
        )
        assert not row(leaf2)
        assert "Unknown unicast" not in leaf2.vtysh_cmd("show evpn es")
        segment_ok(leaf2, ES_IF, ESI, preference=PREFERENCE["leaf2"])
        topotest.sleep(wait, "the port leaves its segment again at another moment")
    filter_is(leaf2, VERIFIED, 10)
    row_is(leaf2, True)
    _settled()


def test_segment_goes_while_the_kernel_is_tested():
    "The first segment of a new zebra goes at once: no filter is left behind."
    leaf2 = running().gears["leaf2"]
    kill(leaf2, "zebra")
    start_again(leaf2, "zebra")
    no_segment_ok(leaf2, ES_IF)
    topotest.expect_within(lambda: row(leaf2), False, 90, "the filter goes")
    topotest.sleep(3, "the longest time of a test")
    assert not row(leaf2)
    segment_ok(leaf2, ES_IF, ESI, preference=PREFERENCE["leaf2"])
    filter_is(leaf2, VERIFIED, 60)
    row_is(leaf2, True)
    _settled()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
