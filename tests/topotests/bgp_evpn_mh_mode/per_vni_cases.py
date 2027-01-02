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

import json
import os
import re
import shlex
import signal
import time

from lib import topotest
from lib.evpn import evpn_df_preferences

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
    ESI,
    L3VNI,
    LO,
    VLANS,
    _probe,
    configure,
    end_the_loops,
    members_are,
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


def _held(tgen):
    """What holds the links of the segment's ports: for each leaf zebra's reasons, and
    whether the kernel has the link set up."""
    got = {}
    for name in BOTH:
        leaf, port = tgen.gears[name], name + "-eth1"
        shown = json.loads(leaf.vtysh_cmd("show interface %s json" % port))[port]
        flags = json.loads(leaf.cmd_raises("ip -j link show %s" % port))[0]["flags"]
        got[name] = (shown.get("linkHeldDown", []), "UP" in flags)
    return got


HELD = (["evpn-segment-not-covered"], False)
FREE = ([], True)
# no leaf has this name: forwards() wants all ports closed then
NOBODY_YET = "nobody"


class LinkMoves:
    """Each time the kernel sets the link of a segment's port up or down, in order, as
    ip monitor tells it: also what is over before a look at the link could see it."""

    def __init__(self, tgen):
        self.tgen = tgen
        self.outs, self.monitors, self.up, self.read = {}, {}, {}, {}

    def __enter__(self):
        for name, (_, up) in _held(self.tgen).items():
            leaf = self.tgen.gears[name]
            path = os.path.join(leaf.gearlogdir, "link-moves.log")
            self.outs[name] = path
            self.monitors[name] = leaf.popen(
                "exec ip -o monitor link > %s" % shlex.quote(path)
            )
            self.up[name], self.read[name] = up, 0
        time.sleep(1)
        return self

    def __exit__(self, *_):
        for name, monitor in self.monitors.items():
            monitor.terminate()
            monitor.wait()

    def take(self):
        "For each leaf the moves since the last call."
        moves = {}
        for name in BOTH:
            assert self.monitors[name].poll() is None, "%s: ip monitor ended" % name
            moves[name] = []
            with open(self.outs[name], encoding="utf-8") as told:
                lines = told.read().splitlines()
            for line in lines[self.read[name] :]:
                found = re.match(r"\d+: %s-eth1(@\S+)?: <([^>]*)>" % name, line)
                if not found:
                    continue
                up = "UP" in found.group(2).split(",")
                if up != self.up[name]:
                    moves[name].append("up" if up else "down")
                self.up[name] = up
            self.read[name] = len(lines)
        return moves


def single_active_is_the_way_out(tgen, driver):
    """No filter covers an all-active segment on these devices, so its ports are held
    down. Single-active needs no filter: the mode alone, by a commit, ends the hold.
    All-active again begins it again. Nobody touches a link meanwhile.

    The first commit ends the hold at both leaves: the other one hears of a
    single-active node and locks its port, and a closed port doubles nothing. But no
    frame passes while the modes differ, it takes the commit at the second leaf. As a
    lock ends a hold, the port must not go on from there: each commit moves a link
    once, or not at all."""

    def links(moves, want, moved, what):
        want = {name: want for name in BOTH}
        began = time.monotonic()
        topotest.expect_within(lambda: _held(tgen), want, 40, what)
        topotest.logger.info("%s: after %.1f s", what, time.monotonic() - began)
        time.sleep(8)
        assert _held(tgen) == want, what
        got = moves.take()
        assert got == {name: moved for name in BOTH}, "%s: the links moved %s" % (
            what,
            got,
        )

    end_the_loops(tgen)
    topotest.expect_within(
        lambda: _held(tgen), {name: FREE for name in BOTH}, 20, "no segment"
    )
    with LinkMoves(tgen) as moves:
        driver.begin()
        links(moves, HELD, ["down"], "all-active at first")
        for first, second in (BOTH, BOTH[::-1]):
            driver.set(first, mode="single-active")
            links(moves, FREE, ["up"], "%s is single-active" % first)
            within(20, forwards(tgen, NOBODY_YET), "the modes differ")
            driver.set(second, mode="single-active")
            links(moves, FREE, [], "%s is single-active too" % second)
            for name, other in (BOTH, BOTH[::-1]):
                within(60, members_are(tgen, name, LO[other]), "the members")
            within(20, forwards(tgen, "leaf1"), "leaf1 forwards")

            driver.set(second, mode=None)
            links(moves, FREE, [], "%s is all-active again" % second)
            within(20, forwards(tgen, NOBODY_YET), "the modes differ")
            driver.set(first, mode=None)
            links(moves, HELD, ["down"], "%s is all-active again" % first)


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
    """The forwarder loses its port to the site, its bgpd or all of its links, or its
    segment is disabled."""
    leaf1 = tgen.gears["leaf1"]
    if how == "disable":
        driver.set("leaf1", admin_state="disable")
        return
    if how == "killed":
        assert leaf1.signal_locked_pidfile("/var/run/frr/bgpd.pid", signal.SIGKILL)
        driver.event("leaf1", "ends bgpd")
        return
    if how == "bgpd":
        end_daemons(tgen, "leaf1", ["bgpd"])
        driver.event("leaf1", "ends bgpd")
        return
    if how == "node":
        run(leaf1, "ip link set leaf1-eth0 down")
    link(tgen, driver, "leaf1", "down")


def returns(tgen, driver, how):
    if how == "disable":
        driver.set("leaf1", admin_state="enable")
        return
    if how in ("bgpd", "killed"):
        start_daemons(tgen, "leaf1", ["bgpd"])
        driver.event("leaf1", "starts bgpd")
        return
    if how == "node":
        run(tgen.gears["leaf1"], "ip link set leaf1-eth0 up")
    link(tgen, driver, "leaf1", "up")


def forwarder_fails(tgen, driver, how):
    """leaf2 takes over, and leaf1 is the forwarder again once it is back. Each time no
    leaf is open for about 3 s, behind the hold time where leaf2 only misses leaf1."""
    limit = 5 if how in ("port", "disable") else 15
    start(tgen, driver)
    try:
        with Ruler(tgen, VLANS) as ruler:
            ruler.passes("leaf1 forwards", frames=100, to_end=True)
            fails(tgen, driver, how)
            ruler.passes("leaf2 takes over", frames=100, to_end=True)
            if how in ("bgpd", "killed"):
                within(20, forwards(tgen, "leaf2"), "leaf2 forwards alone")
        once(ruler)
        dark(ruler, "the forwarder fails (%s)" % how, limit)
    finally:
        with Ruler(tgen, VLANS) as ruler:
            returns(tgen, driver, how)
            within(60, sessions(tgen, "leaf1"), "all sessions")
            within(30, forwards(tgen, "leaf1"), "leaf1 forwards again")
            ruler.passes("leaf1 forwards again", frames=100, to_end=True)
    once(ruler)
    dark(ruler, "the forwarder is back (%s)" % how, limit)


def says_preference(tgen, name, other, preference):
    "A check: bgpd of the leaf has an ES route of the other one with the preference."

    def check():
        said = evpn_df_preferences(tgen.gears[name], ESI)
        return None if said.get(LO[other]) == preference else "%s: %s" % (name, said)

    return check


def start_with(tgen, driver, stays):
    "leaf1 forwards, stays: non-revertive on both leaves."
    start(tgen, driver)
    for name in BOTH:
        driver.set(name, df_election={"non-revertive": stays})


def maintenance(tgen, driver, stays):
    """The role is moved by the preference before the forwarder goes, and moved back
    when it is there again: the site misses nothing that counts. stays: non-revertive
    on both leaves, which changes nothing in this order."""
    start_with(tgen, driver, stays)
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("before it", frames=100, to_end=True)
        driver.set("leaf2", preference=300)
        within(20, forwards(tgen, "leaf2"), "leaf2 has the higher preference")
        driver.set("leaf1", admin_state="disable")
        driver.withdrawn("leaf1")
        ruler.passes("leaf1 is away", frames=300, to_end=True)
        driver.set("leaf1", admin_state="enable")
        within(30, says_preference(tgen, "leaf2", "leaf1", 200), "leaf1 is back")
        with ruler.phase("leaf1 stands by"):
            ruler.passes("leaf2 forwards on", frames=400, to_end=True)
        within(10, forwards(tgen, "leaf2"), "leaf1 stands by")
        driver.set("leaf2", preference=None)
        within(20, forwards(tgen, "leaf1"), "leaf1 forwards again")
        ruler.passes("behind it", frames=300, to_end=True)
    check_sound(ruler)
    assert ruler.phases["leaf1 stands by"]["returned"] == 0, str(ruler)
    dark(ruler, "a maintenance, non-revertive %s" % stays, 1)


def maintenance_by_worse_preferences(tgen, driver, stays):
    """The order of the manual. Each time the leaf that forwards says the worse preference:
    it closes by its own word, and the other one opens by the route behind that. The last
    two commits give both what they had, and move nothing."""
    start_with(tgen, driver, stays)
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("before it", frames=100, to_end=True)
        driver.set("leaf1", preference=50)
        within(20, forwards(tgen, "leaf2"), "leaf1 has the lower preference")
        driver.set("leaf1", admin_state="disable")
        driver.withdrawn("leaf1")
        ruler.passes("leaf1 is away", frames=300, to_end=True)
        driver.set("leaf1", admin_state="enable")
        within(30, says_preference(tgen, "leaf2", "leaf1", 50), "leaf1 is back")
        with ruler.phase("leaf1 stands by"):
            ruler.passes("leaf2 forwards on", frames=400, to_end=True)
        driver.set("leaf2", preference=25)
        within(20, forwards(tgen, "leaf1"), "leaf2 has the lower preference")
        with ruler.phase("all as before"):
            driver.set("leaf1", preference=None)
            within(
                20, says_preference(tgen, "leaf2", "leaf1", 200), "leaf1 has its own"
            )
            driver.set("leaf2", preference=None)
            within(
                20, says_preference(tgen, "leaf1", "leaf2", 100), "leaf2 has its own"
            )
            ruler.passes("leaf1 forwards on", frames=400, to_end=True)
        within(10, forwards(tgen, "leaf1"), "leaf1 forwards")
    check_sound(ruler)
    for name, seen in ruler.phases.items():
        assert (seen["returned"], seen["twice"]) == (0, 0), "%s: %s" % (name, ruler)
    # who hears first is no promise, but it is one route at most
    length = ruler.returned * SEND_MS / 2
    topotest.logger.info("both open for %d ms", length)
    assert length < ONE_ROUTE, str(ruler)
    dark(ruler, "a maintenance by worse preferences, non-revertive %s" % stays, 1)


def preference_goes_first(tgen, driver, stays):
    """The preference of leaf2 is as before while leaf1 is still away. leaf1 takes the
    role when it is back, for which both are closed 3 s. With non-revertive leaf2 has it
    on, and no frame is missed."""
    start_with(tgen, driver, stays)
    with Ruler(tgen, VLANS) as ruler:
        driver.set("leaf2", preference=300)
        within(20, forwards(tgen, "leaf2"), "leaf2 has the higher preference")
        driver.set("leaf1", admin_state="disable")
        driver.withdrawn("leaf1")
        driver.set("leaf2", preference=None)
        ruler.passes("leaf1 is away", frames=300, to_end=True)
        driver.set("leaf1", admin_state="enable")
        within(
            30,
            says_preference(tgen, "leaf2", "leaf1", 100 if stays else 200),
            "leaf1 is back",
        )
        # behind the wait of a leaf that opens
        ruler.passes("leaf1 is there", frames=600, to_end=True)
        within(20, forwards(tgen, "leaf2" if stays else "leaf1"), "the forwarder")
    check_sound(ruler)
    limit = 1 if stays else 5
    dark(ruler, "the preference goes first, non-revertive %s" % stays, limit)
    if not stays:
        assert ruler.silence() > 2, "leaf1 opened without its wait"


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
