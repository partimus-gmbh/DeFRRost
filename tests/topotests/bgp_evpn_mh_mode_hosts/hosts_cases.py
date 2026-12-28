# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What becomes of the hosts at a port whose VLANs close, open and change.

Each case takes the driver that makes the settings (hosts_drivers.py), so the
same steps and checks run against FRR and against a port closed by hand.
Seconds are by the clock, from the end of the commit that caused it.
"""

import time

from lib import topotest

import mode_cases
from downstream import ES_PORT, run, trunk
from mode_cases import end_daemons, link, start_daemons
from mode_drivers import BOTH
from mode_lab import VLANS, announce, configure, member, no_segment, sessions, within

from hosts_lab import (
    OURS,
    all_of,
    has_rows,
    host_at,
    hosts,
    macip_words,
    no_rows,
    not_reported_by,
    put_row,
    reported_by,
    routes_of,
    rows,
    says,
    says_to,
    shown,
    talking,
    zebra_has,
)

TEN = hosts(10)
ELEVEN = hosts(11)
# in a leaf without the host: nothing, or the host of the other leaf
ELSEWHERE = (None, "remote")
# one more port of each leaf, with a segment of its own
PORT2, ESI2 = "hostbond2", "03:44:38:39:ff:ff:02:00:00:02"
QUIET = "00:00:5e:02:00:50"
QUIET_IP, ASKS_IP = "10.10.10.50", "10.10.10.60"


def stays(check, what, seconds):
    "check() returns None at every look for so many seconds."
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = check()
        assert result is None, "%s did not stay: %s" % (what, result)
        time.sleep(0.3)


def start(tgen, driver, mode=None):
    "Both leaves have the segment with the mode and know no host."
    mode_cases.start(tgen, driver, mode)
    forget_all(tgen)


def forget_all(tgen):
    "No leaf has a host of the cases."
    announce(tgen)
    for name in BOTH:
        leaf = tgen.gears[name]
        for port in (ES_PORT, name + "-eth2"):
            for vlan, mac in rows(leaf, port):
                leaf.run("bridge fdb del %s dev %s vlan %d master" % (mac, port, vlan))

    def left():
        found = [
            (vlan, mac)
            for vlan in VLANS
            for mac, routes in routes_of(tgen, vlan).items()
            if mac.startswith(OURS) and {node for node, _ in routes} & set(BOTH)
        ]
        return found or None

    within(20, left, "nobody reports a host")


def ended(tgen, name, some):
    "A check: the hosts ended at the leaf, their rows and their routes too."
    leaf = tgen.gears[name]
    return all_of(
        not_reported_by(tgen, name, some),
        no_rows(leaf, some),
        zebra_has(leaf, some, *ELSEWHERE),
    )


def live_at(tgen, name, some):
    "A check: the leaf alone has learned the hosts at its port and reports them."
    leaf = tgen.gears[name]
    return all_of(
        reported_by(tgen, some, name),
        has_rows(leaf, some),
        zebra_has(leaf, some, "local", port=ES_PORT),
    )


def no_static_rows(leaf):
    def check():
        static = [host for host, state in rows(leaf).items() if state != "dynamic"]
        return "%s has static rows %s" % (leaf.name, static) if static else None

    return check


#
# a VLAN closes
#


def hosts_end_with_their_vlan(tgen, driver):
    """VLAN 10 moves to leaf2. Its hosts end at leaf1 at once and not when their
    rows age, the ones of VLAN 11 stay there."""
    leaf1 = tgen.gears["leaf1"]
    start(tgen, driver, "single-active")
    with talking(tgen, *TEN, *ELEVEN):
        within(10, live_at(tgen, "leaf1", TEN + ELEVEN), "leaf1 has the hosts")
    driver.lowest(10)
    within(2, ended(tgen, "leaf1", TEN), "the hosts of VLAN 10 end")
    assert live_at(tgen, "leaf1", ELEVEN)() is None, "VLAN 11 did not move"
    if driver.TELLS:
        assert (shown(leaf1, 10), shown(leaf1, 11)) == ("gone", "taken")
    with talking(tgen, *TEN, *ELEVEN):
        within(5, live_at(tgen, "leaf2", TEN), "leaf2 has the hosts of VLAN 10")
        assert live_at(tgen, "leaf1", ELEVEN)() is None, "VLAN 11 did not move"
        within(5, zebra_has(leaf1, TEN, "remote"), "leaf1 has them behind leaf2")


def hosts_talk_while_their_vlans_move(tgen, driver):
    "Every VLAN moves under the frames of its hosts. None is left behind."
    some = TEN + ELEVEN
    start(tgen, driver, "single-active")
    with talking(tgen, *some, every=10):
        within(10, live_at(tgen, "leaf1", some), "leaf1 has the hosts")
        driver.set("leaf2", preference=300)
        moved = all_of(ended(tgen, "leaf1", some), live_at(tgen, "leaf2", some))
        within(5, moved, "leaf2 has the hosts")
        stays(moved, "all hosts at leaf2", 5)


def close_and_open_again(tgen, driver, seconds):
    """leaf1 forwards again after some time under the frames of the hosts. The
    bridge tells of a row once: a row that stayed would be a host nobody knows."""
    some = TEN + ELEVEN
    start(tgen, driver, "single-active")
    with talking(tgen, *some, every=20):
        within(10, live_at(tgen, "leaf1", some), "leaf1 has the hosts")
        driver.set("leaf2", preference=300)
        time.sleep(seconds)
        if seconds >= 5:
            assert live_at(tgen, "leaf2", some)() is None, "leaf2 forwards"
        driver.set("leaf2", preference=100)
        within(2, live_at(tgen, "leaf1", some), "leaf1 has the hosts again")
        within(5, ended(tgen, "leaf2", some), "leaf2 has none")


def silent_host_after_the_takeover(tgen, driver):
    """The host quiet answers and never speaks first. Nobody reports it behind the
    change: its frames are flooded and reach it by the new forwarder."""
    quiet = [(10, QUIET)]
    start(tgen, driver, "single-active")
    h1, h3 = tgen.gears["h1"], tgen.gears["h3"]
    macs = {"h1": QUIET, "h3": "00:00:5e:02:00:60"}
    addresses = {"h1": QUIET_IP, "h3": ASKS_IP}
    for node, other in ((h1, "h3"), (h3, "h1")):
        run(
            node,
            "ip link add link %s-eth0 name quiet address %s type vlan id 10"
            % (node.name, macs[node.name]),
            "ip link set quiet addrgenmode none up",
            "ip addr add %s/24 dev quiet" % addresses[node.name],
            "ip neigh replace %s lladdr %s dev quiet nud permanent"
            % (addresses[other], macs[other]),
        )

    def answers():
        out = h3.run("ping -c 1 -W 0.2 %s" % QUIET_IP)
        return None if " 1 received" in out else "no answer"

    try:
        within(5, answers, "the host answers")
        within(5, live_at(tgen, "leaf1", quiet), "leaf1 has the host")
        driver.set("leaf2", preference=300)
        within(4, answers, "the host answers by leaf2", wait=0.05)
        within(2, live_at(tgen, "leaf2", quiet), "leaf2 has the host")
    finally:
        for node in (h1, h3):
            node.run("ip link del quiet")


#
# a closed VLAN takes no host
#


def closed_port_teaches_nothing(tgen, driver, kind):
    """A row at the port of the standby, as from a frame that came in before the
    port was closed: no host, no route, and the row goes."""
    leaf2 = tgen.gears["leaf2"]
    host = hosts(10, 1, 21 if kind == "dynamic" else 22)[0]
    start(tgen, driver, "single-active")
    heard = len(macip_words(leaf2, host))
    put_row(leaf2, host, kind=kind)
    driver.looks("leaf2")
    within(2, ended(tgen, "leaf2", [host]), "nothing is left of the row")
    stays(ended(tgen, "leaf2", [host]), "nothing", 3)
    if driver.TELLS:
        assert len(macip_words(leaf2, host)) == heard, "bgpd was told of the host"
        assert host_at(leaf2, host) == {}


def host_comes_from_another_port(tgen, driver):
    """The standby has a host at its other port. The bridge tells of its row at the
    closed port, and it has no word about the old one: the host ends there."""
    leaf2 = tgen.gears["leaf2"]
    host = hosts(10, 1, 23)[0]
    start(tgen, driver, "single-active")
    says(tgen.gears["o2"], "o2-eth0", host)
    beside = zebra_has(leaf2, [host], "local", port="leaf2-eth2")
    within(5, all_of(beside, reported_by(tgen, [host], "leaf2")), "at the other port")
    put_row(leaf2, host)
    driver.looks("leaf2")
    gone = all_of(ended(tgen, "leaf2", [host]), no_rows(leaf2, [host], "leaf2-eth2"))
    within(2, gone, "the host is at neither port")
    says(tgen.gears["o2"], "o2-eth0", host)
    within(2, beside, "it talks at the other port again")


def host_of_the_peer_stays(tgen, driver):
    """The row at the closed port is for a host leaf1 has. It goes, the row behind
    leaf1 comes back, and leaf1's route does not change."""
    leaf2 = tgen.gears["leaf2"]
    host = hosts(10, 1, 24)[0]
    start(tgen, driver, "single-active")
    says_to(tgen, "leaf1", host)
    behind = all_of(
        live_at(tgen, "leaf1", [host]),
        zebra_has(leaf2, [host], "remote"),
        has_rows(leaf2, [host], "vxlan0"),
    )
    within(5, behind, "leaf1 has the host")
    before = routes_of(tgen, 10)
    put_row(leaf2, host)
    driver.looks("leaf2")
    within(2, all_of(behind, no_rows(leaf2, [host])), "as before the row")
    stays(behind, "the host at leaf1", 3)
    assert routes_of(tgen, 10) == before


#
# settings, daemons and ports change
#


def mode_changes_with_hosts(tgen, driver, first):
    """Both leaves have hosts, some they have not heard themselves. To
    single-active, leaf by leaf: the forwarder alone has hosts, and no row is
    static. Back: both have them again."""
    second = BOTH[1 - BOTH.index(first)]
    both, one, two = TEN, ELEVEN, hosts(12)
    some = both + one + two
    leaves = [tgen.gears[name] for name in BOTH]
    synchronized = all_of(
        *[zebra_has(leaf, some, "local", port=ES_PORT) for leaf in leaves],
        *[has_rows(leaf, some) for leaf in leaves],
        reported_by(tgen, some, *BOTH),
    )
    start(tgen, driver)
    fixed = hosts(10, 1, 25)[0]
    put_row(leaves[0], fixed, kind="static")
    within(10, zebra_has(leaves[0], [fixed], "local", port=ES_PORT), "the static one")
    says_to(tgen, "leaf1", *one)
    says_to(tgen, "leaf2", *two)
    with talking(tgen, *both):
        within(20, synchronized, "both leaves have the hosts")
    assert no_static_rows(leaves[1])() is not None, "leaf2 has not heard all of them"
    for name in (first, second):
        driver.set(name, mode="single-active")
    within(10, ended(tgen, "leaf2", some + [fixed]), "the standby has none")
    within(10, ended(tgen, "leaf1", [fixed]), "nor has leaf1 the one put by hand")
    with talking(tgen, *some):
        alone = all_of(
            live_at(tgen, "leaf1", some),
            ended(tgen, "leaf2", some),
            *[no_static_rows(leaf) for leaf in leaves],
        )
        within(20, alone, "the forwarder has the hosts")
        stays(alone, "the forwarder has the hosts", 5)
        for name in (first, second):
            driver.set(name, mode="all-active")
        within(20, synchronized, "both leaves have the hosts again")


def restart_finds_old_rows(tgen, driver):
    """zebra of the standby starts and reads rows at its port from before. They
    make no host and no route, and they go."""
    leaf2 = tgen.gears["leaf2"]
    some = hosts(10, 5, 31)
    start(tgen, driver, "single-active")
    end_daemons(tgen, "leaf2", ["zebra"])
    driver.event("leaf2", "ends zebra")
    for host in some:
        put_row(leaf2, host)
    # by hand nobody reads the port at a start
    driver.looks("leaf2")
    start_daemons(tgen, "leaf2", ["zebra"])
    driver.event("leaf2", "starts zebra")
    stays(not_reported_by(tgen, "leaf2", some), "no route of an old row", 30)
    assert ended(tgen, "leaf2", some)() is None, "the old rows are gone"
    within(30, sessions(tgen, "leaf2"), "leaf2 is back")


def flaps_with_hosts(tgen, driver, mode):
    """The link of leaf1's port goes down and up ten times under the frames of the
    hosts. At rest each host has the routes it had before."""
    some = TEN + ELEVEN
    start(tgen, driver, mode)
    if mode == "single-active":
        rest = all_of(live_at(tgen, "leaf1", some), ended(tgen, "leaf2", some))
    else:
        rest = reported_by(tgen, some, *BOTH)
    with talking(tgen, *some):
        within(20, rest, "the hosts are known")
        for _ in range(10):
            link(tgen, driver, "leaf1", "down")
            time.sleep(0.4)
            link(tgen, driver, "leaf1", "up")
            time.sleep(0.4)
        within(30, rest, "the hosts are known as before")
        stays(rest, "the hosts are known", 5)


def vlan_leaves_the_port(tgen, driver, mode):
    """The kernel takes the rows of the VLAN away with it: the hosts end, those of
    the other VLAN stay. The VLAN is back: so are they."""
    leaf1 = tgen.gears["leaf1"]
    start(tgen, driver, mode)
    here = zebra_has(leaf1, TEN + ELEVEN, "local", port=ES_PORT)
    with talking(tgen, *TEN, *ELEVEN):
        within(10, all_of(here, has_rows(leaf1, TEN + ELEVEN)), "leaf1 has the hosts")
    run(leaf1, "bridge vlan del vid 10 dev %s" % ES_PORT)
    # leaf2 has synchronized the hosts of an all-active segment: they stay known
    gone = ended(tgen, "leaf1", TEN) if mode == "single-active" else no_rows(leaf1, TEN)
    within(5, gone, "the hosts of VLAN 10 end")
    assert zebra_has(leaf1, ELEVEN, "local", port=ES_PORT)() is None
    run(leaf1, "bridge vlan add vid 10 dev %s" % ES_PORT)
    with talking(tgen, *TEN, *ELEVEN):
        within(20, here, "leaf1 has the hosts again")


def port_leaves_the_bridge(tgen, driver, mode):
    "As vlan_leaves_the_port(), for all VLANs of the port."
    leaf1 = tgen.gears["leaf1"]
    some = TEN + ELEVEN
    start(tgen, driver, mode)
    here = zebra_has(leaf1, some, "local", port=ES_PORT)
    with talking(tgen, *some):
        within(10, all_of(here, has_rows(leaf1, some)), "leaf1 has the hosts")
    run(leaf1, "ip link set %s nomaster" % ES_PORT)
    try:
        # leaf2 has synchronized the hosts of an all-active segment: they stay known
        gone = no_rows(leaf1, some)
        if mode == "single-active":
            gone = ended(tgen, "leaf1", some)
        within(5, gone, "the hosts end")
    finally:
        trunk(leaf1, ES_PORT, VLANS)
    with talking(tgen, *some):
        within(20, here, "leaf1 has the hosts again")


def segment_comes_to_a_running_port(tgen, driver, mode):
    """leaf1's port has hosts before it is a segment's. They end once and are
    learned again as hosts of the segment."""
    leaf1 = tgen.gears["leaf1"]
    start(tgen, driver, mode)
    driver.delete("leaf1")
    says_to(tgen, "leaf1", *TEN)
    within(5, live_at(tgen, "leaf1", TEN), "leaf1 has the hosts")
    driver.set_again("leaf1", mode)
    if driver.TELLS or mode != "single-active":
        within(5, ended(tgen, "leaf1", TEN), "the hosts end")
    with talking(tgen, *TEN):
        within(20, zebra_has(leaf1, TEN, "local", port=ES_PORT), "leaf1 has the hosts")
        if mode == "single-active":
            within(5, ended(tgen, "leaf2", TEN), "leaf2 has none")


def bgpd_ends(tgen, driver):
    """Without bgpd nobody says who forwards: the port of leaf1 closes and its
    hosts end. They come back with their frames behind the start."""
    leaf1 = tgen.gears["leaf1"]
    start(tgen, driver, "single-active")
    with talking(tgen, *TEN):
        within(10, live_at(tgen, "leaf1", TEN), "leaf1 has the hosts")
        end_daemons(tgen, "leaf1", ["bgpd"])
        driver.event("leaf1", "ends bgpd")
        try:
            gone = all_of(no_rows(leaf1, TEN), zebra_has(leaf1, TEN, None))
            within(5, gone, "the hosts end")
        finally:
            start_daemons(tgen, "leaf1", ["bgpd"])
        driver.event("leaf1", "starts bgpd")
        within(60, sessions(tgen, "leaf1"), "leaf1 is back")
        within(30, live_at(tgen, "leaf1", TEN), "leaf1 has the hosts again")


def filter_of_somebody_else(tgen, driver):
    """What the filters of leaf1 drop cannot be told while others stand in front:
    its port does not count as closed and its hosts stay. Then they end."""
    start(tgen, driver, "single-active")
    says_to(tgen, "leaf1", *TEN)
    within(5, live_at(tgen, "leaf1", TEN), "leaf1 has the hosts")
    driver.foreign("leaf1", True)
    driver.set("leaf2", preference=300)
    stays(live_at(tgen, "leaf1", TEN), "the hosts of leaf1", 5)
    driver.foreign("leaf1", False)
    within(5, ended(tgen, "leaf1", TEN), "the hosts end")


def another_node_forwards(tgen, driver):
    """The scripted peer, a third node of the segment, has the highest preference:
    the hosts end at leaf1. It leaves: leaf1 learns them again."""
    start(tgen, driver, "single-active")
    with talking(tgen, *TEN):
        within(10, live_at(tgen, "leaf1", TEN), "leaf1 has the hosts")
        announce(tgen, member(True, preference=300))
        for name in BOTH:
            driver.event(name, "ends role")
        ends = all_of(ended(tgen, "leaf1", TEN), ended(tgen, "leaf2", TEN))
        within(5, ends, "the hosts end")
        stays(ends, "no host at the leaves", 3)
        announce(tgen)
        for name in BOTH:
            driver.event(name, "starts role")
        within(20, live_at(tgen, "leaf1", TEN), "leaf1 has the hosts again")
        assert ended(tgen, "leaf2", TEN)() is None


#
# ports that have nothing to do with it
#


def add_all_active_port(tgen):
    "The bond hostbond2 at both leaves, its member has the other end beside it."
    for name in BOTH:
        run(
            tgen.gears[name],
            "ip link add p3 type veth peer name p3h",
            "ip link set p3h up",
            "ip link add %s type bond mode active-backup miimon 100" % PORT2,
            "ip link set p3 master %s" % PORT2,
            "ip link set p3 up",
        )
        trunk(tgen.gears[name], PORT2, VLANS)


def moves_and_returns(driver):
    driver.set("leaf2", preference=300)
    driver.set("leaf2", preference=100)


def mode_and_back(driver):
    for mode in ("all-active", "single-active"):
        for name in BOTH:
            driver.set(name, mode=mode)


def port_flaps(driver):
    for state in ("down", "up"):
        link(driver.tgen, driver, "leaf1", state)


def untouched_ports(tgen, driver, mode, change):
    """Hosts at a port without a segment and at one of an all-active segment, while
    the segment at the other port changes: bgpd hears no word more about them."""
    if not tgen.gears["leaf1"].run("ip -o link show %s 2> /dev/null" % PORT2).strip():
        add_all_active_port(tgen)
    start(tgen, driver, mode)
    beside, second = hosts(10, 1, 51), hosts(10, 1, 52)
    leaves = {name: tgen.gears[name] for name in BOTH}
    try:
        for leaf in leaves.values():
            configure(leaf, port=PORT2, esi=ESI2)
        says(tgen.gears["o1"], "o1-eth0", *beside)
        says(leaves["leaf1"], "p3h", *second)
        known = all_of(
            reported_by(tgen, beside, "leaf1"),
            reported_by(tgen, second, *BOTH),
            zebra_has(leaves["leaf1"], beside, "local", port="leaf1-eth2"),
            zebra_has(leaves["leaf2"], beside, "remote"),
            *[zebra_has(leaf, second, "local", port=PORT2) for leaf in leaves.values()],
        )
        within(20, known, "the hosts are known")
        stays(known, "the hosts are known", 3)

        def words():
            return {
                (name, host): macip_words(leaf, host)
                for name, leaf in leaves.items()
                for host in beside + second
            }

        before = words()
        with talking(tgen, *TEN):
            change(driver)
            within(
                20,
                reported_by(tgen, TEN, *(BOTH if mode is None else ("leaf1",))),
                "at rest",
            )
        assert known() is None
        after = words()
        for key, lines in before.items():
            assert after[key] == lines, "more words about %s" % (key,)
    finally:
        for leaf in leaves.values():
            no_segment(leaf, PORT2)


def clean_up(tgen, driver):
    "No segment, no host, all links and VLANs as before."
    driver.end()
    for name in BOTH:
        trunk(tgen.gears[name], ES_PORT, VLANS)
    mode_cases.clean_up(tgen)
    forget_all(tgen)
