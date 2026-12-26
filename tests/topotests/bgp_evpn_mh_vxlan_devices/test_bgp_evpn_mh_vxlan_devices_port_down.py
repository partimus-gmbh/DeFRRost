#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An all-active segment on VXLAN devices for one VNI each. No filter tells the
overlay's broadcast apart there: the host would get it from both leaves, and its
own back. So zebra sets the members of the port's bond down for as long, whoever
sets them up, and the host uses the other leaf.

A link that is held has a mark in the kernel, the altname frr-held-INDEX. It
says that the link goes up when the hold is over, also to a new zebra.
"""

import json
import os
import re
import sys
import time
from datetime import datetime

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.mgmt_edit import config, config_loads_ok, edit_ok  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402
from lib.topolog import logger  # noqa: E402

from mh_devices_common import (  # noqa: E402
    ES_IF,
    ES_LEAVES,
    HM_MEMBER,
    LEAVES,
    VNIS,
    bum_filter,
    converged,
    flooding,
    running,
    start,
    stop,
)
from mh_port_down_common import (  # noqa: E402
    AT_ONCE_S,
    DOWN,
    HELD,
    JUDGED_S,
    OPEN,
    REASON,
    in_form,
    is_now,
    link,
    mark,
    member,
    reasons,
)
from mh_df_common import BROADCAST, FRAMES, copies, send_frames  # noqa: E402

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "per-vni")


def teardown_module(_mod):
    stop()


def _hm(vni):
    return [("hm", "%s.%d" % (HM_MEMBER[leaf], vni)) for leaf in ES_LEAVES]


def to_host(vni, witness):
    """Broadcast from behind leaf3: the copies of each frame that hm has, through
    leaf1 and leaf2. Only the single homed host at witness is waited for."""
    end = ("h" + witness[len("leaf") :],)
    end += ("%s-eth%d" % (end[0], VNIS.index(vni)),)
    source = "h3-eth%d" % VNIS.index(vni)
    got = send_frames(running(), "h3", source, BROADCAST, _hm(vni) + [end], [end])
    return [copies(got, [point]) for point in _hm(vni)]


NONE = [0] * FRAMES
ONCE = [1] * FRAMES


@pytest.fixture
def leaves():
    "leaf1 and leaf2, both on supported devices with their ports open."
    tgen = running()
    nodes = [tgen.gears[name] for name in ES_LEAVES]
    for node in nodes:
        in_form(node, "external")
        # a test that failed can have left it down
        node.cmd_raises("ip link set %s up" % member(node))
        is_now(node, OPEN)
    return nodes


def test_the_start():
    """zebra started with devices for one VNI on both leaves: both ports are down,
    no frame of the overlay gets to the host."""
    tgen = running()
    for name in LEAVES:
        config_loads_ok(tgen.gears[name])
    flooding(tgen)
    for vni in VNIS:
        topotest.expect_within(
            lambda number=vni: to_host(number, "leaf2"),
            [NONE, NONE],
            JUDGED_S,
            "broadcast from leaf3 in VNI %d, through each leaf" % vni,
        )
    for name in ES_LEAVES:
        is_now(tgen.gears[name], HELD)
        state, reason = bum_filter(tgen.gears[name])
        assert state == "not enforced", (state, reason)


def test_the_other_leaf_serves(leaves):
    """One leaf gets such a device: the host has each broadcast once, through the
    other one, and its own does not come back."""
    converged(running())
    in_form(leaves[0], "per-vni")
    is_now(leaves[0], HELD)
    topotest.expect_within(
        lambda: to_host(100, "leaf2"), [NONE, ONCE], 60, "broadcast from leaf3"
    )
    got = send_frames(
        running(), "hm", _hm(100)[1][1], BROADCAST, _hm(100) + [("h2", "h2-eth0")], []
    )
    assert copies(got, _hm(100)) == NONE, got
    assert copies(got, [("h2", "h2-eth0")]) == ONCE, got


def test_how_long_it_is_open(leaves):
    """From the moment the port and such a device are in one bridge until the link
    is down: as long as zebra needs to see it, with no wait of its own."""
    leaf = leaves[1]
    watch = leaf.popen(["ip", "-ts", "-o", "monitor", "link"], text=True)
    try:
        in_form(leaf, "per-vni")
        is_now(leaf, HELD)
    finally:
        watch.terminate()
        out, _ = watch.communicate(timeout=10)

    # what comes behind the end of the devices that were there before
    lines = out.splitlines()
    lines = lines[1 + max(i for i, l in enumerate(lines) if "] Deleted " in l) :]

    def _first(dev, what):
        came = [l for l in lines if re.search(r" %s[@:]" % dev, l) and what(l)]
        assert came, "no such message of %s in:\n%s" % (dev, "\n".join(lines))
        return datetime.fromisoformat(came[0][1 : came[0].index("]")])

    begin = _first(ES_IF, lambda l: " master br0 " in l)
    end = _first(member(leaf), lambda l: ",UP" not in l)
    took = (end - begin).total_seconds()
    logger.info("the port was open for %.3f s", took)
    assert took < AT_ONCE_S, out


def test_a_sub_interface_of_the_port(leaves):
    "The other way past the filters: the port's sub-interfaces in other bridges."
    in_form(leaves[1], "tagged")
    is_now(leaves[1], HELD)
    in_form(leaves[1], "external")
    is_now(leaves[1], OPEN)


def test_somebody_sets_the_link_up(leaves):
    "It goes down again at once, each time."
    leaf = leaves[1]
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    for _ in range(4):
        leaf.cmd_raises("ip link set %s up" % member(leaf))
        is_now(leaf, HELD, AT_ONCE_S)
    leaf.cmd_raises("ip link property del dev %s altname %s" % mark(leaf))
    leaf.cmd_raises("ip link set %s up" % member(leaf))
    is_now(leaf, HELD, AT_ONCE_S)


def test_what_was_down_stays_down(leaves):
    "A link that somebody had set down is his, before the hold and after it."
    leaf = leaves[1]
    leaf.cmd_raises("ip link set %s down" % member(leaf))
    is_now(leaf, DOWN, AT_ONCE_S)
    in_form(leaf, "per-vni")
    is_now(leaf, ((False, 0), [REASON]))
    in_form(leaf, "external")
    is_now(leaf, DOWN)
    leaf.cmd_raises("ip link set %s up" % member(leaf))
    is_now(leaf, OPEN, AT_ONCE_S)


def test_a_shutdown_beside_the_hold(leaves):
    "The link is up when neither wants it down, in each order."
    leaf = leaves[1]
    shut = "configure terminal\ninterface %s\n%%s" % member(leaf)
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    config(leaf, shut % "shutdown")
    assert reasons(leaf) == ["shutdown", REASON]
    in_form(leaf, "external")
    is_now(leaf, DOWN)
    config(leaf, shut % "no shutdown")
    is_now(leaf, OPEN, AT_ONCE_S)

    config(leaf, shut % "shutdown")
    is_now(leaf, DOWN, AT_ONCE_S)
    in_form(leaf, "per-vni")
    is_now(leaf, ((False, 0), ["shutdown", REASON]))
    config(leaf, shut % "no shutdown")
    is_now(leaf, HELD, AT_ONCE_S)
    in_form(leaf, "external")
    is_now(leaf, OPEN)


def test_a_member_comes_and_goes(leaves):
    "A second member is held with the first, and is let go when it leaves."
    leaf = leaves[1]
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    leaf.cmd_raises("ip link add spare type veth peer name spare-far")
    try:
        leaf.cmd_raises("ip link set spare master %s" % ES_IF)
        topotest.expect_within(
            lambda: (link(leaf, "spare"), reasons(leaf, "spare")),
            HELD,
            AT_ONCE_S,
            "the new member",
        )
        leaf.cmd_raises("ip link set spare nomaster")
        topotest.expect_within(
            lambda: (link(leaf, "spare"), reasons(leaf, "spare")),
            DOWN,
            AT_ONCE_S,
            "the member that left",
        )
    finally:
        leaf.cmd_raises("ip link del spare")
    is_now(leaf, HELD, AT_ONCE_S)


def test_the_uplinks_beside_the_hold(leaves):
    "The uplinks' reason for protodown comes and goes, the hold stays."
    leaf = leaves[1]
    uplink = "configure terminal\ninterface leaf2-eth0\n%s"

    def _protodown():
        name = member(leaf)
        shown = json.loads(leaf.vtysh_cmd("show interface %s json" % name))[name]
        return shown.get("protodownReason", ""), reasons(leaf)

    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    config(leaf, uplink % "evpn mh uplink")
    try:
        leaf.cmd_raises("ip link set leaf2-eth0 down")
        topotest.expect_within(
            _protodown,
            ("(uplinks-down)", [REASON, "uplinks-down"]),
            AT_ONCE_S,
            "both reasons",
        )
    finally:
        leaf.cmd_raises("ip link set leaf2-eth0 up")
        config(leaf, uplink % "no evpn mh uplink")
    is_now(leaf, HELD)


# Broadcast at 1 ms, so many frames of a type nobody else sends, and who counts them
STREAM = """
import socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((sys.argv[1], 0))
for _ in range(int(sys.argv[2])):
    s.send(b"\\xff" * 6 + bytes.fromhex("0200005e0001") + b"\\x88\\xb6" + bytes(50))
    time.sleep(0.001)
"""
COUNT = """
import signal, socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88b6))
s.bind((sys.argv[1], 0))
got = 0
def end(*_):
    print(got, flush=True)
    sys.exit(0)
signal.signal(signal.SIGTERM, end)
print("ready", flush=True)
while True:
    s.recv(2048)
    got += 1
"""


def _counter(node, port):
    ear = node.popen(["python3", "-c", COUNT, port], text=True)
    assert ear.stdout.readline().strip() == "ready"
    return ear


def _counted(ear):
    ear.terminate()
    return int(ear.communicate(timeout=10)[0])


def test_a_held_member_gets_a_name_with_an_address(leaves):
    """The link is held and gets a name that has an address in the configuration.
    An address needs its link up, and to zebra the device is a new one. That it is
    the segment's port comes first: it is never set up. The mark is still zebra's."""
    leaf, name = leaves[1], "renamed"
    tgen = running()
    address = "configure terminal\ninterface %s\n%%sip address 192.0.2.1/32" % name
    config(leaf, address % "")
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    flooding(tgen)
    number = mark(leaf)[1].rsplit("-", maxsplit=1)[1]
    watch = leaf.popen(["ip", "-o", "monitor", "link"], text=True)
    host = _counter(tgen.gears["hm"], "%s.100" % HM_MEMBER["leaf2"])
    witness = _counter(tgen.gears["h2"], "h2-eth0")
    source = tgen.gears["h3"].popen(["python3", "-c", STREAM, "h3-eth0", "3000"])
    try:
        leaf.cmd_raises("ip link set %s name %s" % (member(leaf), name))
        topotest.expect_within(
            lambda: (link(leaf, name), reasons(leaf, name)),
            HELD,
            AT_ONCE_S,
            "the member under its new name",
        )
        source.wait(timeout=30)
        watch.terminate()
        lines = watch.communicate(timeout=10)[0].splitlines()
        got, seen = _counted(host), _counted(witness)
        in_form(leaf, "external")
        topotest.expect_within(
            lambda: (link(leaf, name), reasons(leaf, name)),
            OPEN,
            JUDGED_S,
            "the renamed member when the segment is covered",
        )
    finally:
        for left in (watch, host, witness, source):
            if left.poll() is None:
                left.kill()
        leaf.cmd_raises("ip link set %s down" % name)
        leaf.cmd_raises("ip link set %s name %s" % (name, member(leaf)))
        config(leaf, address % "no ")
    own = [l for l in lines if l.startswith("%s: %s" % (number, name))]
    ups = [l for l in own if ",UP" in l or "<UP" in l]
    logger.info("%d frames at the host, %d at h2, %d messages", got, seen, len(own))
    assert own and seen >= 2900, (len(own), seen)
    assert (got, ups) == (0, []), "through leaf2, and the link set up"


def test_the_operator_s_word_is_one_look(leaves):
    """ "no shutdown" leads to as many looks at the link and writes to it with
    many addresses on the interface as with one. The kernel took them off at the
    shutdown, IPv6 ones, so each is set again."""
    leaf = leaves[1]
    line = "configure terminal\ninterface many\n%s"
    log = os.path.join(leaf.gearlogdir, "zebra.log")

    def _messages():
        "The looks and the writes of the link that zebra asked the kernel for."
        with open(log, encoding="utf-8", errors="replace") as text:
            asked = [l for l in text if "netlink_talk: netlink-cmd" in l]
        kinds = ("RTM_GETLINK", "RTM_SETLINK")
        return [sum("type %s(" % kind in l for l in asked) for kind in kinds]

    def _cost():
        config(leaf, line % "shutdown")
        topotest.expect_within(
            lambda: link(leaf, "many"), (False, 0), AT_ONCE_S, "the shutdown"
        )
        time.sleep(1)
        before = _messages()
        config(leaf, line % "no shutdown")
        topotest.expect_within(
            lambda: link(leaf, "many"), (True, 0), AT_ONCE_S, "the link is up"
        )
        time.sleep(1)
        return [now - then for now, then in zip(_messages(), before)]

    keep = "sysctl -w net.ipv6.conf.all.keep_addr_on_down=%d"
    leaf.cmd_raises("ip link add many up type dummy")
    leaf.cmd_raises(keep % 0)
    leaf.vtysh_cmd("debug zebra kernel")
    try:
        config(leaf, line % "ipv6 address 2001:db8::1/128")
        one = _cost()
        for last in range(2, 21):
            config(leaf, line % ("ipv6 address 2001:db8::%d/128" % last))
        many = _cost()
        logger.info("looks and writes: %s with one address, %s with 20", one, many)
        assert one[1] == many[1] == 1, (one, many)
        assert many[0] <= one[0] + 1, (one, many)
    finally:
        leaf.cmd_raises(keep % 1)
        leaf.vtysh_cmd("no debug zebra kernel")
        for last in range(1, 21):
            config(leaf, line % ("no ipv6 address 2001:db8::%d/128" % last))
        leaf.cmd_raises("ip link del many")


def test_a_segment_that_goes(leaves):
    "Without the segment the port is an ordinary one, and up."
    leaf = leaves[1]
    segment = "/frr-services:services/ethernet-segment[name='%s']" % ES_IF
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    edit_ok(leaf, "delete", segment)
    is_now(leaf, OPEN, AT_ONCE_S)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
