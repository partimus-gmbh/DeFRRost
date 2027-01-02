#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf without a link to the underlay gives its hosts back: "evpn mh uplink".

leaf2 has two uplinks, leaf2-eth0 and the veth uplink0, whose other end is in
leaf2 too: it carries nothing, only its link counts. While neither has a link,
the members of leaf2's segments are down in the kernel, and the host uses leaf1.
The host's two links are a bond here, with LACP or active-backup.
"""

import functools
import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.common_config import (  # noqa: E402
    kill_router_daemons,
    start_router_daemons,
)
from lib.evpn import evpn_df_preference, evpn_zebra_es  # noqa: E402
from lib.evpn_segment import (  # noqa: E402
    no_segment_ok,
    preference_ok,
    segment_ok,
)
from lib.mgmt_edit import config, config_loads_ok, vtysh_ok  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import (  # noqa: E402
    ES_IF,
    ES_LEAVES,
    ESI,
    LEAVES,
    bum_filter,
    converged,
    filter_is,
    role,
    running,
    start,
    stop,
    vtep,
)
from mh_port_down_common import (  # noqa: E402
    AT_ONCE_S,
    DOWN,
    JUDGED_S,
    OPEN,
    REASON,
    in_form,
    is_now,
    link,
    member,
    reasons,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

NO_UPLINK = "uplinks-down"
HELD = ((False, 1), [NO_UPLINK])
UPLINKS = ("leaf2-eth0", "uplink0")
SYS_ID = "02:00:00:00:00:aa"
HOST_BOND = "hmbond"

# One frame each ms, first a broadcast and then one to the address given, from 8
# sources in turn. Each has its number.
SEND = """
import socket, sys, time
dev, to, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((dev, 0))
begin = time.monotonic()
for n in range(count):
    dst = b"\\xff" * 6 if n % 2 == 0 else bytes.fromhex(to.replace(":", ""))
    src = bytes.fromhex("0200005e01%02x" % (n // 2 % 8))
    try:
        s.send(dst + src + b"\\x88\\xb6" + n.to_bytes(4, "big") + bytes(46))
    except OSError:
        pass
    time.sleep(max(0, begin + (n + 1) / 1000 - time.monotonic()))
"""
HEAR = """
import signal, socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88b6))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
s.bind((sys.argv[1], 0))
got = {}
def end(*_):
    print(sorted(got.items()), flush=True)
    sys.exit(0)
signal.signal(signal.SIGTERM, end)
print("ready", flush=True)
while True:
    n = int.from_bytes(s.recv(2048)[14:18], "big")
    got[n] = got.get(n, 0) + 1
"""


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")
    leaf = running().gears["leaf2"]
    leaf.cmd_raises("ip link add uplink0 type veth peer name far0")
    leaf.cmd_raises("ip link set uplink0 up")
    leaf.cmd_raises("ip link set far0 up")


def teardown_module(_mod):
    stop()


def _uplinks(node, names, on=True):
    "Each of names is an uplink, or none is any more: in one load and one commit."
    line = (
        "interface %s\n evpn mh uplink\n"
        if on
        else "interface %s\n no evpn mh uplink\n"
    )
    path = topotest.get_file("".join(line % name for name in names))
    try:
        status, out, err = node.net.cmd_status("vtysh -f %s" % path, warn=False)
    finally:
        os.unlink(path)
    vtysh_ok(node, "the uplinks %s" % (names,), status, out + err)


def _bond(node, name, members, mode):
    "The bond anew in this mode, with its members and its place in a bridge."
    for port in members:
        node.cmd_raises("ip link set %s nomaster" % port)
    node.cmd_raises("ip link set %s down" % name)
    node.cmd_raises("ip link set %s type bond mode %s" % (name, mode))
    if mode == "802.3ad":
        node.cmd_raises(
            "ip link set %s type bond lacp_rate fast ad_actor_system %s"
            % (name, SYS_ID if name == ES_IF else "02:00:00:00:00:bb")
        )
    for port in members:
        node.cmd_raises("ip link set %s down" % port)
        node.cmd_raises("ip link set %s master %s" % (port, name))
        node.cmd_raises("ip link set %s up" % port)
    node.cmd_raises("ip link set %s up" % name)


@pytest.fixture(scope="module", params=["active-backup", "802.3ad"])
def mode(request):
    "The host's bond, and the bonds of leaf1 and leaf2 that it ends in."
    tgen = running()
    hm = tgen.gears["hm"]
    if HOST_BOND not in hm.cmd_raises("ip -br link show"):
        hm.cmd_raises("ip link add %s type bond miimon 100" % HOST_BOND)
        hm.cmd_raises("ip link set %s up" % HOST_BOND)
        hm.cmd_raises(
            "ip link add link %s name %s.100 type vlan id 100" % (HOST_BOND, HOST_BOND)
        )
        hm.cmd_raises("ip link set %s.100 up" % HOST_BOND)
    for name in ES_LEAVES:
        _bond(tgen.gears[name], ES_IF, [member(tgen.gears[name])], request.param)
    _bond(hm, HOST_BOND, ["hm-eth0", "hm-eth1"], request.param)
    return request.param


@pytest.fixture
def leaf(mode):  # pylint: disable=unused-argument
    "leaf2 with its two uplinks, both good, and with its port open."
    node = running().gears["leaf2"]
    links = node.cmd_raises("ip -br link show")
    if "uplink0" not in links:
        node.cmd_raises("ip link add uplink0 type veth peer name far0")
    for name in UPLINKS + ("far0",):
        node.cmd_raises("ip link set %s up" % name)
    in_form(node, "external")
    _uplinks(node, UPLINKS)
    is_now(node, OPEN, 60)
    return node


def _set(node, state, *names):
    for name in names:
        node.cmd_raises("ip link set %s %s" % (name, state))


def _told(node, during, dev=None):
    "How often the kernel said that the link of the port went down, or came up."
    dev = dev or member(node)
    watch = node.popen(["ip", "-o", "monitor", "link", "dev", dev], text=True)
    time.sleep(0.5)
    try:
        during()
    finally:
        watch.terminate()
        out, _ = watch.communicate(timeout=10)
    up = [",UP" in line or "<UP" in line for line in out.splitlines()]
    return {
        "down": sum(1 for a, b in zip([True] + up, up) if a and not b),
        "up": sum(1 for a, b in zip([True] + up, up) if b and not a),
    }


def _node_says(node):
    shown = json.loads(node.vtysh_cmd("show evpn json"))
    return shown["uplinksDown"], shown["uplinkActiveCount"], shown["uplinkConfigCount"]


#
# traffic of the host
#


def _known(address):
    "Both leaves of the segment have the address of h3 behind leaf3."
    rows = {}
    for name in ES_LEAVES:
        fdb = json.loads(
            running().gears[name].cmd_raises("bridge -j fdb show dev vxlan100")
        )
        rows[name] = any(r["mac"] == address and r.get("dst") for r in fdb)
    return rows


def _traffic(seconds, during, leaves=ES_LEAVES):
    """The host sends for so long, during runs 1 s after the begin. leaves have the
    address of h3 before that. What h3 behind
    leaf3 did not get: how many frames, and the time from the first of them to the
    last in ms, broadcast and known unicast apart, and what came twice."""
    tgen = running()
    hm, h3 = tgen.gears["hm"], tgen.gears["h3"]
    address = json.loads(h3.cmd_raises("ip -j link show h3-eth0"))[0]["address"]

    def _speaks():
        h3.cmd_raises("ping -c 1 -W 1 -I h3-eth0 10.1.0.51 || true")
        rows = _known(address)
        return {name: rows[name] for name in leaves}

    want = {name: True for name in leaves}
    topotest.expect_within(_speaks, want, 60, "the address of h3 is known")
    count = seconds * 1000
    ear = h3.popen(["python3", "-c", HEAR, "h3-eth0"], text=True)
    assert ear.stdout.readline().strip() == "ready"
    args = ["python3", "-c", SEND, "%s.100" % HOST_BOND, address, str(count)]
    mouth = hm.popen(args, text=True)
    time.sleep(1)
    during()
    assert mouth.wait(timeout=seconds + 60) == 0
    time.sleep(0.5)
    ear.terminate()
    got = dict(eval(ear.communicate(timeout=10)[0]))  # pylint: disable=eval-used
    res = {}
    for what, first in (("broadcast", 0), ("unicast", 1)):
        lost = [n for n in range(first, count, 2) if n not in got]
        res[what] = {
            "lost": len(lost),
            "ms": lost[-1] - lost[0] if lost else 0,
            "last": lost[-1] if lost else None,
            "twice": sum(1 for n in range(first, count, 2) if got.get(n, 0) > 1),
        }
    return res


#
# tests
#


def test_the_start():
    tgen = running()
    for name in LEAVES:
        config_loads_ok(tgen.gears[name])
    converged(tgen)


def test_the_host_leaves_a_node_without_uplinks(mode, leaf, record_property):
    """All uplinks of leaf2 go while the host sends: its port leaves the host,
    whose frames go by leaf1. They come back, and so does the port."""
    tgen = running()
    converged(tgen)
    hm = tgen.gears["hm"]

    def _links_in_use():
        shown = json.loads(hm.cmd_raises("ip -d -j link show %s" % HOST_BOND))[0]
        return shown["linkinfo"]["info_data"].get("ad_info", {}).get("num_ports")

    if mode == "active-backup":
        hm.cmd_raises("ip link set %s type bond active_slave hm-eth1" % HOST_BOND)
    else:
        topotest.expect_within(_links_in_use, 2, 60, "the host's bundle has both links")

    def _gone():
        # the one by its own end, the other by its carrier
        _set(leaf, "down", "far0", "leaf2-eth0")
        is_now(leaf, HELD, AT_ONCE_S)

    got = _traffic(12, _gone)
    record_property("the uplinks go", str(got))
    assert _node_says(leaf) == (True, 0, 2)
    for what in ("broadcast", "unicast"):
        # the host sees the link go within miimon, LACP settles after it
        assert got[what]["ms"] < 3000, (what, got)
        assert got[what]["twice"] == 0, (what, got)

    def _back():
        _set(leaf, "up", "far0", "leaf2-eth0")
        is_now(leaf, OPEN, AT_ONCE_S)

    # the sessions are not back at once: what is lost here is written down only
    record_property("the uplinks return", str(_traffic(20, _back, ["leaf1"])))
    assert _node_says(leaf) == (False, 2, 2)
    converged(tgen)


def test_no_sign_to_the_host(mode, leaf):
    """Both leaves of an all-active segment serve the port, so neither tells the
    host to use the other one: no filter for LACP is at a member and no hold but
    that of the uplinks, whichever leaf is there."""
    tgen = running()
    leaves = [tgen.gears[name] for name in ES_LEAVES]

    def _filters():
        """The hooks of all members that have a filter."""
        return [
            (node.name, hook)
            for node in leaves
            for hook in ("ingress", "egress")
            if json.loads(
                node.cmd_raises("tc -j filter show dev %s %s" % (member(node), hook))
                or "[]"
            )
        ]

    def _bundle():
        shown = json.loads(tgen.gears["hm"].cmd_raises("ip -d -j link show hmbond"))
        return shown[0]["linkinfo"]["info_data"].get("ad_info", {}).get("num_ports")

    want = 2 if mode == "802.3ad" else None
    topotest.expect_within(_bundle, want, 60, "the host uses both links")
    assert _filters() == []
    _set(leaf, "down", "far0", "leaf2-eth0")
    is_now(leaf, HELD, AT_ONCE_S)
    assert _filters() == []
    _set(leaf, "up", "far0", "leaf2-eth0")
    is_now(leaf, OPEN, AT_ONCE_S)
    topotest.expect_within(_bundle, want, 60, "the host uses both links again")
    assert _filters() == []
    converged(tgen)


def test_one_of_two_goes(leaf):
    "Nothing happens to the port for as long as one uplink is good."

    def _one_by_one():
        for name in ("leaf2-eth0", "far0"):
            _set(leaf, "down", name)
            topotest.expect_within(
                functools.partial(_node_says, leaf), (False, 1, 2), AT_ONCE_S, name
            )
            _set(leaf, "up", name)
            topotest.expect_within(
                functools.partial(_node_says, leaf), (False, 2, 2), AT_ONCE_S, name
            )

    assert _told(leaf, _one_by_one) == {"down": 0, "up": 0}
    assert (link(leaf), reasons(leaf)) == OPEN


def test_the_uplinks_flap(leaf):
    "Down and up five times in 10 s: the port follows each time, and ends open."

    def _flaps():
        for _ in range(5):
            _set(leaf, "down", *UPLINKS)
            time.sleep(1)
            _set(leaf, "up", *UPLINKS)
            time.sleep(1)

    got = _told(leaf, _flaps)
    assert got == {"down": 5, "up": 5}
    is_now(leaf, OPEN, AT_ONCE_S)


def test_an_uplink_is_back_at_once(leaf):
    "The messages of the loss and of the return are read together, or nearly."
    for _ in range(10):
        lines = ["link set %s down" % name for name in UPLINKS]
        lines += ["link set %s up" % name for name in UPLINKS]
        leaf.cmd_raises("printf '%s\\n' | ip -batch -" % "\\n".join(lines))
    is_now(leaf, OPEN, AT_ONCE_S)
    time.sleep(2)
    assert (link(leaf), reasons(leaf)) == OPEN


def _seen_by_the_bond(node):
    "The member as its bond has it: its link, and how often it was lost."
    shown = json.loads(node.cmd_raises("ip -d -j link show %s" % member(node)))[0]
    data = shown["linkinfo"]["info_slave_data"]
    return data["mii_status"], data["link_failure_count"]


def test_the_bond_sees_each_loss(mode, leaf):
    """The uplinks are away for 30 ms, less than the bond needs to look. With LACP
    a member that is back before stays without an active aggregator now and then:
    it is set up only when the bond has seen it down."""

    def _is_up():
        return _seen_by_the_bond(leaf)[0]

    topotest.expect_within(_is_up, "UP", AT_ONCE_S, "the bond has its member")
    begin = _seen_by_the_bond(leaf)[1]

    def _blinks():
        for _ in range(10):
            _set(leaf, "down", *UPLINKS)
            time.sleep(0.03)
            _set(leaf, "up", *UPLINKS)
            is_now(leaf, OPEN, AT_ONCE_S)
            topotest.expect_within(_is_up, "UP", AT_ONCE_S, "the bond has it again")

    got = _told(leaf, _blinks)
    seen = _seen_by_the_bond(leaf)[1] - begin
    assert got["down"] > 0 and got["down"] == got["up"], got
    if mode == "802.3ad":
        assert seen == got["down"]

    def _carrier():
        shown = json.loads(leaf.cmd_raises("ip -j link show %s" % ES_IF))[0]
        return "LOWER_UP" in shown["flags"]

    topotest.expect_within(_carrier, True, 10, "the bond has a carrier")


def test_a_commit_that_names_a_dead_uplink_first(leaf):
    """One commit takes the uplinks away and one names them again, first the one
    without a link: the port does not go down on the way."""
    leaf.cmd_raises("ip link add aport type dummy")
    _uplinks(leaf, UPLINKS, False)
    try:
        got = _told(
            leaf,
            lambda: (_uplinks(leaf, ("aport",) + UPLINKS), time.sleep(1)),
        )
        assert _node_says(leaf) == (False, 2, 3)
        assert got == {"down": 0, "up": 0}
    finally:
        _uplinks(leaf, ("aport",), False)
        leaf.cmd_raises("ip link del aport")


def test_the_last_uplink_is_taken_away(leaf):
    "Its device goes: that is a loss. Its configuration goes: nothing is tracked."
    _set(leaf, "down", "leaf2-eth0")
    leaf.cmd_raises("ip link del uplink0")
    is_now(leaf, HELD, AT_ONCE_S)
    _uplinks(leaf, UPLINKS, False)
    is_now(leaf, OPEN, AT_ONCE_S)
    _uplinks(leaf, ("leaf2-eth0",))
    is_now(leaf, HELD, AT_ONCE_S)
    _set(leaf, "up", "leaf2-eth0")
    is_now(leaf, OPEN, AT_ONCE_S)


def test_a_shutdown_meanwhile(leaf):
    "The operator's shutdown outlasts the hold, and ends with his word."
    text = "configure terminal\ninterface %s\n%%s\n" % member(leaf)
    _set(leaf, "down", *UPLINKS)
    is_now(leaf, HELD, AT_ONCE_S)
    config(leaf, text % "shutdown")
    try:
        _set(leaf, "up", *UPLINKS)
        is_now(leaf, DOWN, AT_ONCE_S)
    finally:
        config(leaf, text % "no shutdown")
    is_now(leaf, OPEN, AT_ONCE_S)


def test_beside_the_hold_of_the_segment(leaf):
    "Two holds: the port is back with the end of the second, in either order."
    both = ((False, 1), [REASON, NO_UPLINK])
    for first in ("segment", "uplinks"):
        in_form(leaf, "per-vni")
        is_now(leaf, ((False, 1), [REASON]))
        _set(leaf, "down", *UPLINKS)
        is_now(leaf, both, AT_ONCE_S)
        if first == "segment":
            in_form(leaf, "external")
            is_now(leaf, HELD, JUDGED_S)
            _set(leaf, "up", *UPLINKS)
        else:
            _set(leaf, "up", *UPLINKS)
            is_now(leaf, ((False, 1), [REASON]), AT_ONCE_S)
            in_form(leaf, "external")
        is_now(leaf, OPEN, JUDGED_S)


def _peer_drop_kept_out(node):
    """The place of what drops leaf1's frames at the port is somebody else's: the
    kernel refuses zebra's filter there. zebra sees its own go and may be back at the
    place first: then it is taken from it again."""
    at = "dev %s egress chain 17 pref 20" % ES_IF
    lines = "filter del %s\\nfilter add %s protocol ip flower action continue\\n"
    node.cmd_raises(
        "for i in 1 2 3 4 5; do printf '%s' | tc -force -batch - ; tc filter show"
        " dev %s egress | grep -q 'protocol ip pref 20 flower' && exit 0; done; exit 1"
        % (lines % (at, at), ES_IF)
    )
    return lambda: node.cmd_raises("tc filter del %s" % at)


def _said(node):
    "The holds of the port, and whose filters it is open or closed without."
    found = evpn_zebra_es(node, ESI)
    filters = found.get("bumFilter", {})
    return (
        reasons(node),
        role(found),
        filters.get("openWithoutFiltersFor"),
        filters.get("closedWithoutFiltersFor", "-"),
    )


def _drops(node):
    "The drop of a port that is not the DF is at the port."
    out = node.cmd_raises("tc -j filter show dev %s egress" % ES_IF)
    return any(f["pref"] == 23 and "options" in f for f in json.loads(out or "[]"))


def _no_contradiction(node, seconds):
    "For so long: a port that is held down is never said to be open to anybody."
    end = time.monotonic() + seconds
    seen = []
    while time.monotonic() < end:
        before = reasons(node)
        said = _said(node)
        if before == reasons(node) == said[0] and (not seen or seen[-1] != said):
            seen.append(said)
    wrong = [s for s in seen if s[2] and (s[0] or s[3] != "-")]
    assert not wrong, seen
    return seen


def test_the_uplinks_beside_the_filters_of_a_peer(leaf, record_property):
    """The uplinks return while the filter for the frames of leaf1 cannot be put:
    the link comes up at once, and the port opens a second later without it, and
    says so. They go again, while the port waits and when it is open: it is held
    down, and that alone is said."""
    held = ([NO_UPLINK], "nonDF", None, "-")
    peer = vtep("leaf1")
    # the sessions stay, only what counts as an uplink goes
    _uplinks(leaf, ("leaf2-eth0",), False)
    before = evpn_df_preference(leaf, ESI)
    preference_ok(leaf, ES_IF, 60000)

    def _is(want, what):
        topotest.expect_within(functools.partial(_said, leaf), want, 15, what)

    free = None
    try:
        _is(([], "df", None, "-"), "leaf2 is the DF")
        _set(leaf, "down", "far0")
        is_now(leaf, HELD, AT_ONCE_S)
        _is(held, "held down")
        free = _peer_drop_kept_out(leaf)

        _set(leaf, "up", "far0")
        is_now(leaf, OPEN, AT_ONCE_S)
        record_property("the uplinks return", str(_no_contradiction(leaf, 4)))
        _is(([], "df", peer, "-"), "open without the filter")
        assert not _drops(leaf)

        _set(leaf, "down", "far0")
        is_now(leaf, HELD, AT_ONCE_S)
        record_property("the uplinks go", str(_no_contradiction(leaf, 2)))
        _is(held, "held down again")

        # and they go while the port waits
        waited = []
        for _ in range(5):
            _set(leaf, "up", "far0")
            topotest.expect_within(
                lambda: _said(leaf)[1], "df", 15, "leaf2 is the DF", wait=0.05
            )
            state = bum_filter(leaf)
            if _drops(leaf):
                waited.append(state)
            _set(leaf, "down", "far0")
            is_now(leaf, HELD, AT_ONCE_S)
            _no_contradiction(leaf, 1)
            _is(held, "held down in the wait")
        record_property("said of the filters in the wait", str(waited))
        assert waited, "the port never waited when the uplinks went"
        assert "enforced" not in [state for state, _ in waited], waited

        _set(leaf, "up", "far0")
        _is(([], "df", peer, "-"), "open without the filter")
        free()
        free = None
        _is(([], "df", None, "-"), "open behind the filter")
        filter_is(leaf, ("enforced", None))
    finally:
        if free:
            free()
        _set(leaf, "up", "far0")
        preference_ok(leaf, ES_IF, before)
        _uplinks(leaf, UPLINKS)


def test_a_member_joins_meanwhile(leaf):
    "It is held from its join on, and is as it was when it leaves."
    name = member(leaf)
    _set(leaf, "down", *UPLINKS)
    is_now(leaf, HELD, AT_ONCE_S)
    leaf.cmd_raises("ip link set %s nomaster" % name)
    is_now(leaf, DOWN, AT_ONCE_S)
    leaf.cmd_raises("ip link set %s master %s" % (name, ES_IF))
    is_now(leaf, HELD, AT_ONCE_S)
    _set(leaf, "up", *UPLINKS)
    is_now(leaf, OPEN, AT_ONCE_S)


@pytest.mark.parametrize("place", ["a bridge without VXLAN", "no bridge"])
def test_a_segment_without_an_evpn_vlan(leaf, place):
    """The uplinks count for each segment, also for one that no EVPN instance
    serves here. The hold for want of filters is not for that one: no broadcast
    of the overlay comes to it."""
    esi = "03:44:38:39:ff:ff:02:00:00:02"

    def _port(want, what):
        topotest.expect_within(
            lambda: (link(leaf, "apart0"), reasons(leaf, "apart0")), want, 10, what
        )

    leaf.cmd_raises("ip link add apart type bond mode active-backup miimon 100")
    leaf.cmd_raises("ip link add apart0 type dummy")
    leaf.cmd_raises("ip link set apart0 master apart")
    leaf.cmd_raises("ip link set apart up")
    if place != "no bridge":
        leaf.cmd_raises("ip link add brapart type bridge vlan_filtering 1")
        leaf.cmd_raises("ip link set brapart up")
        leaf.cmd_raises("ip link set apart master brapart")
    try:
        segment_ok(leaf, "apart", esi)
        topotest.expect_within(
            lambda: evpn_zebra_es(leaf, esi).get("bumFilter", {}).get("state"),
            "none",
            JUDGED_S,
            "the judge of the filters has nothing to do there",
        )
        _port(OPEN, "a port without a VXLAN device beside it")
        _set(leaf, "down", *UPLINKS)
        _port(HELD, "no uplink is good")
        _set(leaf, "up", *UPLINKS)
        _port(OPEN, "the uplinks are good again")
    finally:
        no_segment_ok(leaf, "apart")
        for name in ("apart", "apart0", "brapart"):
            leaf.cmd_raises("ip link del %s || true" % name)


@pytest.mark.parametrize("daemon", ["zebra", "bgpd"])
def test_a_restart_meanwhile(leaf, daemon):
    """The uplinks are down while the daemon is away, or come back meanwhile. The
    port never goes up before they are good, and is open when they are."""
    tgen = get_topogen()

    def _restart(meanwhile=None):
        kill_router_daemons(tgen, leaf.name, [daemon], save_config=False)
        if meanwhile:
            meanwhile()
        start_router_daemons(tgen, leaf.name, [daemon])

    _set(leaf, "down", *UPLINKS)
    is_now(leaf, HELD, AT_ONCE_S)
    got = _told(leaf, lambda: (_restart(), is_now(leaf, HELD, 60), time.sleep(3)))
    assert got["up"] == 0, got
    _restart(lambda: _set(leaf, "up", *UPLINKS))
    is_now(leaf, OPEN, 60)
    # and with good uplinks no start takes the port down
    got = _told(leaf, lambda: (_restart(), is_now(leaf, OPEN, 60), time.sleep(3)))
    assert got == {"down": 0, "up": 0}
    # they go while the daemon is away
    _restart(lambda: _set(leaf, "down", *UPLINKS))
    is_now(leaf, HELD, 60)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
