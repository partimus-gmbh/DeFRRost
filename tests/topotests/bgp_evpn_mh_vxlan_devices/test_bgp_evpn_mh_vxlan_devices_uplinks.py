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
from mh_host_common import (  # noqa: E402
    HOST_BOND,
    told,
    traffic,
)
from mh_leaf_common import (  # noqa: E402
    ADMIN_DOWN,
    MODES,
    NO_UPLINK,
    ON,
    bond_mode,
    host_and_hold,
    off,
    out_of_sync,
    port_at,
    port_is,
    port_stays,
    signs,
)
from mh_port_down_common import (  # noqa: E402
    AT_ONCE_S,
    DOWN,
    JUDGED_S,
    REASON,
    in_form,
    is_now,
    link,
    member,
    reasons,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

UPLINKS = ("leaf2-eth0", "uplink0")
# Linux waits so long before it says of a new member that it is in sync, and before it
# sends or takes a frame there (AD_AGGREGATE_WAIT_TIME of drivers/net/bonding/bond_3ad.c)
WAIT_WHILE_S = 2
# Synchronization of the port state in a frame of LACP (IEEE 802.1AX)
IN_SYNC = 0x08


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


@pytest.fixture(scope="module", params=MODES)
def mode(request):
    "The host's bond, and the bonds of leaf1 and leaf2 that it ends in."
    host_and_hold(request.param)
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
    port_is(node, ON, 60)
    return node


def _set(node, state, *names):
    for name in names:
        node.cmd_raises("ip link set %s %s" % (name, state))


def _node_says(node):
    shown = json.loads(node.vtysh_cmd("show evpn json"))
    return shown["uplinksDown"], shown["uplinkActiveCount"], shown["uplinkConfigCount"]


#
# tests
#


def test_the_start():
    tgen = running()
    for name in LEAVES:
        config_loads_ok(tgen.gears[name])
    converged(tgen)


def test_the_host_leaves_a_node_without_uplinks(mode, leaf, record_property):
    """All uplinks of leaf2 go while the host sends: LACP tells it to use leaf1, and its
    link to leaf2 stays up. They come back, and so does the host. One without LACP hears
    nothing, and what it loses is written down only, unless its link is to go down."""
    tgen = running()
    converged(tgen)
    hm = tgen.gears["hm"]

    def _links_in_use():
        shown = json.loads(hm.cmd_raises("ip -d -j link show %s" % HOST_BOND))[0]
        return shown["linkinfo"]["info_data"].get("ad_info", {}).get("num_ports")

    if mode != "802.3ad":
        hm.cmd_raises("ip link set %s type bond active_slave hm-eth1" % HOST_BOND)
    else:
        topotest.expect_within(_links_in_use, 2, 60, "the host's bundle has both links")

    def _gone():
        # the one by its own end, the other by its carrier
        _set(leaf, "down", "far0", "leaf2-eth0")
        port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)

    got = traffic(12, _gone)
    record_property("the uplinks go", str(got))
    assert _node_says(leaf) == (True, 0, 2)
    for what in () if mode == "active-backup" else ("broadcast", "unicast"):
        # the host hears it within a second, and LACP settles after that
        assert got[what]["ms"] < 3000, (what, got)
        assert got[what]["twice"] == 0, (what, got)

    def _back():
        _set(leaf, "up", "far0", "leaf2-eth0")
        port_is(leaf, ON, AT_ONCE_S)

    # the sessions are not back at once: what is lost here is written down only
    record_property("the uplinks return", str(traffic(20, _back, ["leaf1"])))
    assert _node_says(leaf) == (False, 2, 2)
    converged(tgen)


def test_no_sign_to_the_host(mode, leaf):
    """Both leaves of an all-active segment serve the port, so neither tells the
    host to use the other one: no filter changes what a member sends, but at the leaf that
    has lost its uplinks. With LACP the one that has the bond read "each second" is at what
    each of them receives, for a sign that can come."""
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

    lacp = mode == "802.3ad"
    want = 2 if lacp else None
    stands = [(node.name, "ingress") for node in leaves] if lacp else []
    topotest.expect_within(_bundle, want, 60, "the host uses both links")
    assert _filters() == stands
    _set(leaf, "down", "far0", "leaf2-eth0")
    port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
    assert _filters() == stands + ([(leaf.name, "egress")] if lacp else [])
    _set(leaf, "up", "far0", "leaf2-eth0")
    port_is(leaf, ON, AT_ONCE_S)
    topotest.expect_within(_bundle, want, 60, "the host uses both links again")
    assert _filters() == stands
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

    assert told(leaf, _one_by_one) == {"down": 0, "up": 0}
    assert port_at(leaf) == ON


def test_the_uplinks_flap(mode, leaf):
    """Down and up five times in 10 s: the links stay up, or follow each time where that is
    set, and the port ends open."""

    def _flaps():
        for _ in range(5):
            _set(leaf, "down", *UPLINKS)
            time.sleep(1)
            _set(leaf, "up", *UPLINKS)
            time.sleep(1)

    got = told(leaf, _flaps)
    times = 5 if mode == ADMIN_DOWN else 0
    assert got == {"down": times, "up": times}
    port_is(leaf, ON, AT_ONCE_S)


def test_an_uplink_is_back_at_once(leaf):
    "The messages of the loss and of the return are read together, or nearly."
    for _ in range(10):
        lines = ["link set %s down" % name for name in UPLINKS]
        lines += ["link set %s up" % name for name in UPLINKS]
        leaf.cmd_raises("printf '%s\\n' | ip -batch -" % "\\n".join(lines))
    port_is(leaf, ON, AT_ONCE_S)
    time.sleep(2)
    assert port_at(leaf) == ON


def _seen_by_the_bond(node):
    "The member as its bond has it: its link, and how often it was lost."
    shown = json.loads(node.cmd_raises("ip -d -j link show %s" % member(node)))[0]
    data = shown["linkinfo"]["info_slave_data"]
    return data["mii_status"], data["link_failure_count"]


def test_the_bond_keeps_its_member(mode, leaf):
    """The uplinks are away for 30 ms, ten times: the bond loses no member for that, and
    with LACP it keeps an active aggregator. A link that is set down for it comes back.
    """

    def _is_up():
        return _seen_by_the_bond(leaf)[0]

    topotest.expect_within(_is_up, "UP", AT_ONCE_S, "the bond has its member")
    begin = _seen_by_the_bond(leaf)[1]

    def _blinks():
        for _ in range(10):
            _set(leaf, "down", *UPLINKS)
            time.sleep(0.03)
            _set(leaf, "up", *UPLINKS)
            port_is(leaf, ON, AT_ONCE_S)
            topotest.expect_within(_is_up, "UP", AT_ONCE_S, "the bond has it again")

    got = told(leaf, _blinks)
    if mode == ADMIN_DOWN:
        assert got["down"] > 0 and got["down"] == got["up"], got
    else:
        assert got == {"down": 0, "up": 0}
        assert _seen_by_the_bond(leaf)[1] == begin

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
        got = told(
            leaf,
            lambda: (_uplinks(leaf, ("aport",) + UPLINKS), time.sleep(1)),
        )
        assert _node_says(leaf) == (False, 2, 3)
        assert got == {"down": 0, "up": 0}
    finally:
        _uplinks(leaf, ("aport",), False)
        leaf.cmd_raises("ip link del aport")


def test_the_last_uplink_is_taken_away(mode, leaf):
    "Its device goes: that is a loss. Its configuration goes: nothing is tracked."
    _set(leaf, "down", "leaf2-eth0")
    leaf.cmd_raises("ip link del uplink0")
    port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
    _uplinks(leaf, UPLINKS, False)
    port_is(leaf, ON, AT_ONCE_S)
    _uplinks(leaf, ("leaf2-eth0",))
    port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
    _set(leaf, "up", "leaf2-eth0")
    port_is(leaf, ON, AT_ONCE_S)


def test_a_shutdown_meanwhile(mode, leaf):
    "The operator's shutdown outlasts the hold, and ends with his word."
    text = "configure terminal\ninterface %s\n%%s\n" % member(leaf)
    _set(leaf, "down", *UPLINKS)
    port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
    config(leaf, text % "shutdown")
    try:
        _set(leaf, "up", *UPLINKS)
        port_is(leaf, DOWN + (None, False), AT_ONCE_S)
    finally:
        config(leaf, text % "no shutdown")
    port_is(leaf, ON, AT_ONCE_S)


def test_beside_the_hold_of_the_segment(mode, leaf):
    """Filters that can not cover the port take its link down, whatever the uplinks do. The
    host is let in with the end of the second, in either order."""
    uncovered = ((False, 1), [REASON])
    both = uncovered + off(mode, NO_UPLINK)[2:]
    if mode == ADMIN_DOWN:
        both = ((False, 1), [REASON, NO_UPLINK], NO_UPLINK, False)
    for first in ("segment", "uplinks"):
        in_form(leaf, "per-vni")
        port_is(leaf, uncovered + (None, False), JUDGED_S)
        _set(leaf, "down", *UPLINKS)
        port_is(leaf, both, AT_ONCE_S)
        if first == "segment":
            in_form(leaf, "external")
            port_is(leaf, off(mode, NO_UPLINK), JUDGED_S)
            _set(leaf, "up", *UPLINKS)
        else:
            _set(leaf, "up", *UPLINKS)
            port_is(leaf, uncovered + (None, False), AT_ONCE_S)
            in_form(leaf, "external")
        port_is(leaf, ON, JUDGED_S)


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
    "What the host is kept off for, and whose filters the port is open or closed without."
    found = evpn_zebra_es(node, ESI)
    filters = found.get("bumFilter", {})
    return (
        found.get("linkHeldFor"),
        role(found),
        filters.get("openWithoutFiltersFor"),
        filters.get("closedWithoutFiltersFor", "-"),
    )


def _drops(node):
    "The drop of a port that is not the DF is at the port."
    out = node.cmd_raises("tc -j filter show dev %s egress" % ES_IF)
    return any(f["pref"] == 23 and "options" in f for f in json.loads(out or "[]"))


def _no_contradiction(node, seconds):
    "For so long: a port that is held is never said to be open to anybody."
    end = time.monotonic() + seconds
    seen = []
    while time.monotonic() < end:
        said = _said(node)
        if not seen or seen[-1] != said:
            seen.append(said)
    wrong = [s for s in seen if s[2] and (s[0] or s[3] != "-")]
    assert not wrong, seen
    return seen


def test_the_uplinks_beside_the_filters_of_a_peer(mode, leaf, record_property):
    """The uplinks return while the filter for the frames of leaf1 cannot be put:
    the host is let in at once, and the port opens a second later without it, and
    says so. They go again, while the port waits and when it is open: the host is kept
    off, and that alone is said."""
    if mode == "active-backup":
        pytest.skip("nobody can tell this host to keep off, so its port is not held")
    held = (NO_UPLINK, "nonDF", None, "-")
    peer = vtep("leaf1")
    # the sessions stay, only what counts as an uplink goes
    _uplinks(leaf, ("leaf2-eth0",), False)
    before = evpn_df_preference(leaf, ESI)
    preference_ok(leaf, ES_IF, 60000)

    def _is(want, what):
        topotest.expect_within(functools.partial(_said, leaf), want, 15, what)

    free = None
    try:
        _is((None, "df", None, "-"), "leaf2 is the DF")
        _set(leaf, "down", "far0")
        port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
        _is(held, "held down")
        free = _peer_drop_kept_out(leaf)

        _set(leaf, "up", "far0")
        port_is(leaf, ON, AT_ONCE_S)
        record_property("the uplinks return", str(_no_contradiction(leaf, 4)))
        _is((None, "df", peer, "-"), "open without the filter")
        assert not _drops(leaf)

        _set(leaf, "down", "far0")
        port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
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
            port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
            _no_contradiction(leaf, 1)
            _is(held, "held down in the wait")
        record_property("said of the filters in the wait", str(waited))
        assert waited, "the port never waited when the uplinks went"
        assert "enforced" not in [state for state, _ in waited], waited

        _set(leaf, "up", "far0")
        _is((None, "df", peer, "-"), "open without the filter")
        free()
        free = None
        _is((None, "df", None, "-"), "open behind the filter")
        filter_is(leaf, ("enforced", None))
    finally:
        if free:
            free()
        _set(leaf, "up", "far0")
        preference_ok(leaf, ES_IF, before)
        _uplinks(leaf, UPLINKS)


def _joined(node, name):
    """The member is put into the bond: how many ms later the row that takes it out of
    sync is there. 0 to 3000, by the clock of the node."""
    row = "tc filter show dev %s egress | grep -q flower" % name
    return int(
        node.cmd_raises(
            "s=$(date +%%s%%3N); ip link set %s master %s;"
            " for i in $(seq 300); do %s && break; sleep .01; done;"
            " echo $(($(date +%%s%%3N) - s))" % (name, ES_IF, row)
        )
    )


def test_a_member_joins_meanwhile(mode, leaf, record_property):
    """It says so from its join on, and nothing more when it leaves. The host never hears
    that the link is in sync, so it sends nothing there: the bond says that of a new
    member after a wait of its own, and the row is there before that."""
    hm = running().gears["hm"]
    name = member(leaf)
    _set(leaf, "down", *UPLINKS)
    port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
    leaf.cmd_raises("ip link set %s nomaster" % name)
    topotest.expect_within(
        lambda: (link(leaf), reasons(leaf), out_of_sync(leaf)),
        DOWN + (False,),
        AT_ONCE_S,
        "the kernel closes a link that leaves its bond",
    )
    if mode == "802.3ad":
        look = "cat /sys/class/net/hm-eth1/bonding_slave/ad_partner_oper_port_state"
        watch = hm.popen(
            ["bash", "-c", "while :; do %s; sleep .02; done" % look], text=True
        )
        try:
            late = _joined(leaf, name)
            port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
            port_stays(leaf, off(mode, NO_UPLINK), 2 * WAIT_WHILE_S)
        finally:
            watch.terminate()
            heard, _ = watch.communicate(timeout=10)
        record_property("the row behind the join, ms", late)
        assert late < 1000 * WAIT_WHILE_S, late
        states = [int(state) for state in heard.split()]
        assert len(states) > 10, heard
        assert not [state for state in states if state & IN_SYNC], states
    else:
        leaf.cmd_raises("ip link set %s master %s" % (name, ES_IF))
        port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
    _set(leaf, "up", *UPLINKS)
    port_is(leaf, ON, AT_ONCE_S)


@pytest.mark.parametrize("place", ["a bridge without VXLAN", "no bridge"])
def test_a_segment_without_an_evpn_vlan(mode, leaf, place):
    """The uplinks count for each segment, also for one that no EVPN instance
    serves here. The hold for want of filters is not for that one: no broadcast
    of the overlay comes to it."""
    esi = "03:44:38:39:ff:ff:02:00:00:02"

    def _port(want, what):
        topotest.expect_within(lambda: port_at(leaf, "apart0", esi), want, 10, what)

    leaf.cmd_raises("ip link add apart type bond mode %s miimon 100" % bond_mode(mode))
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
        _port(ON, "a port without a VXLAN device beside it")
        _set(leaf, "down", *UPLINKS)
        _port(off(mode, NO_UPLINK), "no uplink is good")
        _set(leaf, "up", *UPLINKS)
        _port(ON, "the uplinks are good again")
    finally:
        no_segment_ok(leaf, "apart")
        for name in ("apart", "apart0", "brapart"):
            leaf.cmd_raises("ip link del %s || true" % name)


@pytest.mark.parametrize("daemon", ["zebra", "bgpd"])
def test_a_restart_meanwhile(mode, leaf, daemon):
    """The uplinks are down while the daemon is away, or come back meanwhile. The
    host is never let in before they are good, and it is when they are."""
    tgen = get_topogen()

    def _restart(meanwhile=None):
        kill_router_daemons(tgen, leaf.name, [daemon], save_config=False)
        if meanwhile:
            meanwhile()
        start_router_daemons(tgen, leaf.name, [daemon])

    _set(leaf, "down", *UPLINKS)
    port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)

    def _held():
        _restart()
        port_is(leaf, off(mode, NO_UPLINK), 60)
        time.sleep(3)

    if mode == "802.3ad":
        assert all(signs(leaf, _held)), "the host was let in"
    elif mode == ADMIN_DOWN:
        got = told(leaf, _held)
        assert got == {"down": 0, "up": 0}, "the host was let in"
    _restart(lambda: _set(leaf, "up", *UPLINKS))
    port_is(leaf, ON, 60)
    # and with good uplinks no start takes the port down
    got = told(leaf, lambda: (_restart(), port_is(leaf, ON, 60), time.sleep(3)))
    assert got == {"down": 0, "up": 0}
    # they go while the daemon is away
    _restart(lambda: _set(leaf, "down", *UPLINKS))
    port_is(leaf, off(mode, NO_UPLINK), 60)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
