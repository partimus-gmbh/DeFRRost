# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Single-active on VXLAN devices for one VNI each, in the picture of mode_lab.py.

leaf_setup() of mode_lab.py has them all in one bridge that filters by VLAN,
one_domain_setup() has one in a bridge that does not filter and has the port itself.
In bridges_setup() each VLAN has such a bridge of its own, with its VXLAN device and
a VLAN sub-interface of each port: the segment has no EVI then.

Each case but the last asks for the same: one leaf lets the frames of a VLAN through and the
other none, each frame comes to the other side once and no frame of the site
comes back to it. The Ruler counts all frames, at the site and at h3.
"""

import os
import time

from lib import topotest

from downstream import (
    ES_PORT,
    FAR,
    GATEWAY_MAC,
    SEND_MS,
    SENDER,
    TRUNK,
    Ruler,
    check_sound,
    run,
)
from mode_cases import end_daemons, link, quiet, start_daemons
from mode_drivers import BOTH
from mode_lab import (
    L3VNI,
    LO,
    VLANS,
    _probe,
    configure,
    end_the_loops,
    sessions,
    within,
    zebra_segment,
)
from numbered_frames import KINDS

# all that can pass the port of a leaf in one VLAN
ALL = {(way, kind) for way in ("in", "out") for kind in KINDS}


def bridges_setup(leaf):
    "A bridge for each VLAN, with its address in RED, and one for the L3VNI."
    name = leaf.name
    ports = [name + "-eth1"]
    run(leaf, "ip link add RED type vrf table 10", "ip link set RED up")
    if name != "leaf3":
        run(
            leaf,
            "ip link add %s type bond mode active-backup miimon 100" % ES_PORT,
            "ip link set %s-eth1 down" % name,
            "ip link set %s-eth1 master %s" % (name, ES_PORT),
            "ip link set %s-eth1 up" % name,
            "ip link set %s addrgenmode none" % ES_PORT,
            "ip link set %s up" % ES_PORT,
        )
        ports = [ES_PORT, name + "-eth2"]
    own = "02:aa:00:00:00:%02x" % int(LO[name].split(".")[3])
    for vni in VLANS + (L3VNI,):
        bridge, dev = "br%d" % vni, "vxlan%d" % vni
        run(
            leaf,
            "ip link add %s type bridge" % bridge,
            "ip link set %s address %s addrgenmode none master RED"
            % (bridge, own if vni == L3VNI else GATEWAY_MAC),
            "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
            % (dev, vni, LO[name]),
            "ip link set %s master %s addrgenmode none" % (dev, bridge),
            "bridge link set dev %s learning off" % dev,
            "ip link set %s up" % dev,
            "ip link set %s up" % bridge,
        )
        if vni == L3VNI:
            continue
        run(leaf, "ip addr add 10.10.%d.1/24 dev %s" % (vni, bridge))
        for port in ports:
            sub = "%s.%d" % (port, vni)
            run(
                leaf,
                "ip link add link %s name %s type vlan id %d" % (port, sub, vni),
                "ip link set %s master %s addrgenmode none" % (sub, bridge),
                "ip link set %s up" % sub,
            )


def forwards(tgen, want):
    "A check: the leaf want passes all frames of each VLAN, and no other leaf any."

    def check():
        wrong = []
        for name, came in _probe(tgen, BOTH, False).items():
            for vlan in VLANS:
                passed = {(way, kind) for way, at, kind in came if at == vlan}
                if passed != (ALL if name == want else set()):
                    wrong.append(
                        "%s VLAN %d passes %s" % (name, vlan, sorted(passed) or "none")
                    )
        if not wrong:
            return None
        shown = {name: zebra_segment(tgen.gears[name]) for name in BOTH}
        return "%s; the segment: %s" % ("; ".join(wrong), shown)

    return check


def start(tgen, driver):
    "All links are up, both leaves have the segment and leaf1 forwards."
    for name, port in TRUNK.items():
        run(tgen.gears["sw"], "ip link set %s up" % port)
        run(tgen.gears[name], "ip link set %s-eth0 up" % name)
    end_the_loops(tgen)
    # from the first commit: no filter covers an all-active segment on these devices
    driver.start(mode="single-active")
    within(20, forwards(tgen, "leaf1"), "leaf1 forwards")


def once(ruler):
    "No frame came to the site or to h3 twice, and none of the site came back."
    quiet(ruler)
    twice = ruler._read(FAR, "seen")["twice"]
    assert not twice, "%d frames came to h3 twice" % twice


def came(ruler, node, host):
    "The frames of host that came to a reader, by the port."
    flows = ruler._read(node, "seen")["flows"]
    got = {}
    for flow in flows:
        if flow["sender"] == SENDER[host]:
            got[flow["port"]] = got.get(flow["port"], 0) + flow["frames"]
    return got


def each_frame_comes_once(tgen, driver):
    "At rest: each frame of the site comes to h3, each one of h3 by leaf1 to the site."
    start(tgen, driver)
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=300, to_end=True)
    once(ruler)
    assert came(ruler, FAR, "h1") == {FAR + "-eth0": ruler.sent("h1")}
    assert came(ruler, "sw", FAR) == {TRUNK["leaf1"]: ruler.sent(FAR)}


def dark(ruler, what, limit):
    seconds = ruler.silence()
    topotest.logger.info("%s: dark for %.2f s", what, seconds)
    assert seconds < limit, "%s: dark for %.1f s" % (what, seconds)


# Both leaves forward for a moment when the role moves between two that are there: the
# new forwarder opens by its own word, the other one closes by the route that tells it,
# which takes this long at most. In milliseconds.
ONE_ROUTE = 500


def overlap(ruler, what, changed, settled):
    """What both leaves let through while they were open at once, from changed to
    settled: it is counted, it is short, and nothing comes behind it."""
    check_sound(ruler)
    # a frame of the site comes back at most once by each leaf
    length = ruler.returned * SEND_MS / 2
    topotest.logger.info(
        "%s: both open for %d ms, %d frames of the site came back to it, %d of others"
        " came to it twice, dark for %d ms",
        what,
        length,
        ruler.returned,
        ruler.twice,
        1000 * ruler.silence(),
    )
    assert length < ONE_ROUTE, "%s: %s" % (what, ruler)
    for event in ruler.events("returned") + ruler.events("twice"):
        assert changed <= event["time"] <= settled, str(ruler)
    after = ruler.phases["settled"]
    assert (after["returned"], after["twice"]) == (0, 0), str(ruler)


def preference_moves_it(tgen, driver):
    """The other leaf gets the higher preference, and loses it again. Both ports are
    open for the time of one route then. A change without that needs a question
    between the nodes: the new forwarder asks, and opens when the other one has
    answered that it is closed."""
    start(tgen, driver)
    for want, preference in (("leaf2", 300), ("leaf1", None)):
        with Ruler(tgen, VLANS) as ruler:
            ruler.passes("before the change", frames=100, to_end=True)
            changed = time.monotonic()
            driver.set("leaf2", preference=preference)
            within(20, forwards(tgen, want), "%s has the higher preference" % want)
            settled = time.monotonic()
            with ruler.phase("settled"):
                ruler.passes("%s forwards" % want, frames=300, to_end=True)
        overlap(ruler, "the role moves to " + want, changed, settled)
        dark(ruler, "the role moves to " + want, 5)


def fails(tgen, driver, how):
    "The forwarder loses its port to the site, its bgpd or all of its links."
    leaf1 = tgen.gears["leaf1"]
    if how == "bgpd":
        end_daemons(tgen, "leaf1", ["bgpd"])
        driver.event("leaf1", "ends bgpd")
        return
    if how == "node":
        run(leaf1, "ip link set leaf1-eth0 down")
    link(tgen, driver, "leaf1", "down")


def returns(tgen, driver, how):
    if how == "bgpd":
        start_daemons(tgen, "leaf1", ["bgpd"])
        driver.event("leaf1", "starts bgpd")
        return
    if how == "node":
        run(tgen.gears["leaf1"], "ip link set leaf1-eth0 up")
    link(tgen, driver, "leaf1", "up")


def forwarder_fails(tgen, driver, how):
    "leaf2 takes over, and leaf1 is the forwarder again once it is back."
    start(tgen, driver)
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("leaf1 forwards", frames=100, to_end=True)
        fails(tgen, driver, how)
        try:
            ruler.passes("leaf2 takes over", frames=100, to_end=True)
            if how == "bgpd":
                within(20, forwards(tgen, "leaf2"), "leaf2 forwards alone")
        finally:
            returns(tgen, driver, how)
        within(60, sessions(tgen, "leaf1"), "all sessions")
        within(30, forwards(tgen, "leaf1"), "leaf1 forwards again")
        ruler.passes("leaf1 forwards again", frames=100, to_end=True)
    once(ruler)
    dark(ruler, "the forwarder fails (%s)" % how, 5 if how == "port" else 15)


def sub_interfaces_stay_closed(tgen):
    """The segment's port is in no bridge, its VLAN sub-interfaces are. No node can be
    elected for an EVI that the segment does not have, so no frame passes either leaf,
    also behind the wait of the election, and none goes round."""
    for name in BOTH:
        configure(tgen.gears[name], mode="single-active")
    within(20, forwards(tgen, None), "both leaves are closed")
    with Ruler(tgen, VLANS) as ruler:
        began = time.monotonic()
        while time.monotonic() - began < 10:
            result = forwards(tgen, None)()
            assert result is None, result
    once(ruler)
    assert came(ruler, FAR, "h1") == {} and came(ruler, "sw", FAR) == {}, str(ruler)


def sub_interfaces_are_told(tgen):
    "zebra of each leaf says in the show and in one line of its log why it is dark."
    for name in BOTH:
        leaf = tgen.gears[name]

        def check():
            shown = zebra_segment(leaf).get("bumFilter", {})
            have = (shown.get("state"), shown.get("reason"))
            want = (
                "enforced",
                "the VLAN of sub-interface %s.%d stays closed, the segment has no EVI"
                " of br%d" % (ES_PORT, VLANS[0], VLANS[0]),
            )
            return None if have == want else have

        within(10, check, "the show of " + name)
        with open(os.path.join(leaf.gearlogdir, "zebra.log"), encoding="utf-8") as log:
            told = [line for line in log if "stays CLOSED" in line]
        assert len(told) == 1, told
        assert (
            "%s.%d of the port is in bridge br%d"
            % (
                ES_PORT,
                VLANS[0],
                VLANS[0],
            )
            in told[0]
        )
