# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What two leaves with a mode do with their ports to the switch.

Each case takes the driver that makes the settings (mode_drivers.py), so the
same steps and checks run against FRR and against filters written by hand.
"""

import json
import time
from contextlib import contextmanager, nullcontext

from lib import topotest
from lib.common_config import (
    kill_router_daemons,
    start_daemons_beside_mgmtd,
    start_router_daemons,
    stop_router_daemons,
)
from lib.mgmt_edit import edit_ok

from downstream import ES_PORT, TRUNK, Ruler, check_sound, run
from mode_drivers import BOTH
from mode_lab import (
    LO,
    PEER,
    VLANS,
    bgp_segment,
    closed,
    end_of_rib,
    end_the_loops,
    known_unicast_passes,
    log_lines,
    no_segment,
    one_forwarder,
    openings,
    sessions,
    text,
    within,
)

DAEMONS = ["mgmtd", "zebra", "bgpd", "staticd"]
DEFAULT_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"


def start(tgen, driver, mode=None):
    """All links are up and both leaves have the segment, with the mode. leaf1
    has the higher preference."""
    for name, port in TRUNK.items():
        run(tgen.gears["sw"], "ip link set %s up" % port)
        run(tgen.gears[name], "ip link set %s-eth0 up" % name)
    end_the_loops(tgen)
    driver.start()
    if mode:
        for name in BOTH:
            driver.set(name, mode=mode)
        wait = one_forwarder(tgen, "leaf1") if mode == "single-active" else None
        within(40, wait or known_unicast_passes(tgen, *BOTH), "both are " + mode)


def quiet(ruler, all_active=False):
    """No frame returned to the switch and none came to it twice, in each phase
    and in all. all_active: outside of the phases both ports were open for a
    while. Each node lets unknown unicast of the overlay out then, for a bundle
    that takes a frame once, and this switch has none."""
    check_sound(ruler)
    for name, seen in ruler.phases.items():
        assert (seen["returned"], seen["twice"]) == (0, 0), "%s: %s" % (name, ruler)
    may = ruler.unknown if all_active else {"returned": 0, "twice": 0}
    assert ruler.returned == may["returned"], str(ruler)
    assert ruler.twice == may["twice"], "%d frames came twice, %s" % (
        ruler.twice,
        ruler,
    )


def end_daemons(tgen, name, daemons):
    assert not kill_router_daemons(tgen, name, daemons), daemons


def start_daemons(tgen, name, daemons):
    "With mgmtd up a daemon gets the configuration of now, not that of the file."
    if "mgmtd" not in daemons:
        start_daemons_beside_mgmtd(tgen, name, daemons)
        return
    failed = start_router_daemons(tgen, name, daemons)
    assert not failed, failed


def link(tgen, driver, name, state):
    "The cable between the switch and the leaf."
    if state == "up":
        run(tgen.gears["sw"], "ip link set %s up" % TRUNK[name])
        driver.event(name, "starts link")
    else:
        run(tgen.gears["sw"], "ip link set %s down" % TRUNK[name])
        driver.event(name, "ends link")


def standby_is_closed_both_ways(tgen, driver):
    """Each VLAN passes all frames at one leaf and none at the other, also after
    the preference has moved the role."""
    start(tgen, driver)
    for name in BOTH:
        driver.set(name, mode="single-active")
    within(20, one_forwarder(tgen, "leaf1"), "leaf1 has the higher preference")
    driver.set("leaf2", preference=300)
    within(20, one_forwarder(tgen, "leaf2"), "leaf2 has the higher preference")
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=300)
    quiet(ruler)


def mode_changes_one_by_one(tgen, driver, mode, first):
    """Both leaves go to mode, first and then the other, while frames run. No
    frame comes back at any moment, but for what an all-active segment lets
    through. 5 s behind the second commit each VLAN passes again."""
    before = "all-active" if mode == "single-active" else "single-active"
    second = BOTH[1 - BOTH.index(first)]
    start(tgen, driver, before)
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1 before", frames=100, to_end=True)
        driver.set(first, mode=mode)
        within(10, closed(tgen, *BOTH), "both ports close")
        with ruler.phase("two modes"):
            within(10, closed(tgen, *BOTH), "both ports are closed")
        driver.set(second, mode=mode)
        changed = time.monotonic()
        ruler.passes("h3 hears h1 again", frames=20, to_end=True)
        dark = time.monotonic() - changed
        if mode == "single-active":
            with ruler.phase("both are single-active"):
                ruler.passes("h3 hears h1 after", frames=300, to_end=True)
        else:
            ruler.passes("h3 hears h1 after", frames=300, to_end=True)
    quiet(ruler, all_active=True)
    assert dark < 5, "dark for %.1f s behind the second commit" % dark
    if mode == "single-active":
        within(10, one_forwarder(tgen, "leaf1"), "both are single-active")
    else:
        within(10, known_unicast_passes(tgen, *BOTH), "both are all-active")


def modes_differ(tgen, driver, name):
    """One leaf says single-active and the other nothing: both ports close and
    both leaves tell it, once. They agree: it is over."""
    other = BOTH[1 - BOTH.index(name)]
    start(tgen, driver)
    told = {leaf: driver.warnings(leaf) for leaf in BOTH}
    driver.set(name, mode="single-active")
    within(10, closed(tgen, *BOTH), "both ports close")
    for leaf in BOTH:
        driver.tells_mismatch(leaf, True)
    # a commit that is no news of the mode
    driver.set(other, preference=150)
    within(10, closed(tgen, *BOTH), "both ports stay closed")
    driver.set(other, mode="single-active")
    within(10, one_forwarder(tgen), "both are single-active")
    for leaf in BOTH:
        driver.tells_mismatch(leaf, False)
        # one line when it begins and one when it is over
        assert driver.warnings(leaf) - told[leaf] == driver.LINES, leaf


def other_mode_at_boot(tgen, driver, boots, mode):
    """A leaf with mode boots beside one with the other mode that serves the
    site. Both can be open until the one has heard the other, no longer."""
    stays = BOTH[1 - BOTH.index(boots)]
    other = "all-active" if mode == "single-active" else "single-active"
    start(tgen, driver)
    driver.event(boots, "ends daemons")
    link(tgen, driver, boots, "down")
    driver.set(stays, mode=other)
    driver.set(boots, mode=mode)
    end_daemons(tgen, boots, DAEMONS)
    # a node that boots has no flood list
    for entry in json.loads(tgen.gears[boots].cmd_raises("bridge -j fdb show")):
        if "dst" in entry:
            vni = entry.get("src_vni")
            tgen.gears[boots].run(
                "bridge fdb del %s dev %s dst %s%s"
                % (
                    entry["mac"],
                    entry["ifname"],
                    entry["dst"],
                    " src_vni %d" % vni if vni else "",
                )
            )
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("the other leaf serves", frames=100)
        began = time.monotonic()
        link(tgen, driver, boots, "up")
        start_daemons(tgen, boots, DAEMONS)
        driver.event(boots, "starts daemons")
        within(60, closed(tgen, *BOTH), "both ports close")
        took = time.monotonic() - began
    check_sound(ruler)
    times = [event["time"] for event in ruler.events()]
    both_open = times[-1] - times[0] if times else 0
    topotest.logger.info(
        "both open for %.2f s, closed %.1f s after the boot", both_open, took
    )
    assert both_open < 5, str(ruler)
    with Ruler(tgen, VLANS) as ruler:
        time.sleep(2)
    quiet(ruler)


def flap_of_a_standby(tgen, driver):
    "The port of the standby goes and returns: nobody notices."
    start(tgen, driver, "single-active")
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        for _ in range(3):
            link(tgen, driver, "leaf2", "down")
            ruler.passes("the forwarder goes on", frames=100, to_end=True)
            link(tgen, driver, "leaf2", "up")
            ruler.passes("the forwarder goes on", frames=500, to_end=True)
    quiet(ruler)
    assert ruler.silence() < 0.5, "silent for %.1f s" % ruler.silence()
    within(10, one_forwarder(tgen, "leaf1"), "the roles are as before")


def flaps_of_the_forwarder(tgen, driver):
    "Its port goes and returns ten times: never open without a word of now."
    start(tgen, driver, "single-active")
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        for number in range(10):
            link(tgen, driver, "leaf1", "down")
            if number % 2:
                ruler.passes("leaf2 takes over", frames=20, to_end=True)
            link(tgen, driver, "leaf1", "up")
        ruler.passes("h3 hears h1 at the end", frames=300, to_end=True)
    quiet(ruler)
    within(15, one_forwarder(tgen, "leaf1"), "the forwarder is back")


def forwarder_leaves(tgen, driver, how):
    """The forwarder goes, by its port to the switch or with all of its links,
    and returns."""
    start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        if how == "node":
            run(leaf1, "ip link set leaf1-eth0 down")
        link(tgen, driver, "leaf1", "down")
        ruler.passes("leaf2 takes over", frames=100, to_end=True)
        if how == "node":
            run(leaf1, "ip link set leaf1-eth0 up")
        link(tgen, driver, "leaf1", "up")
        ruler.passes("leaf1 returns", frames=500, to_end=True)
    quiet(ruler)
    if how == "port":
        assert ruler.silence() < 5, "silent for %.1f s" % ruler.silence()
    within(30, one_forwarder(tgen, "leaf1"), "the forwarder is back")


def new_vlan(tgen, driver):
    "A VLAN that is new on both ports is closed until one of them has the word."
    start(tgen, driver, "single-active")
    vlan = VLANS[-1]
    for name in BOTH:
        run(tgen.gears[name], "bridge vlan del vid %d dev %s" % (vlan, ES_PORT))
    with Ruler(tgen, VLANS) as ruler:
        for name in BOTH:
            run(tgen.gears[name], "bridge vlan add vid %d dev %s" % (vlan, ES_PORT))
        ruler.passes("h3 hears h1 in each VLAN", frames=300, to_end=True)
    quiet(ruler)
    within(10, one_forwarder(tgen, "leaf1"), "the new VLAN has one forwarder")


def entry_moves(tgen, driver):
    """The entry of the forwarder is taken away and comes again while its cable
    is out, as a new attachment: closed until the election."""
    start(tgen, driver, "single-active")
    link(tgen, driver, "leaf1", "down")
    settings = dict(driver.settings["leaf1"])
    driver.delete("leaf1")
    driver.settings["leaf1"] = {}
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("leaf2 serves", frames=100, to_end=True)
        driver.set("leaf1", **settings)
        link(tgen, driver, "leaf1", "up")
        ruler.passes("leaf1 returns", frames=1000, to_end=True)
    quiet(ruler)
    within(10, one_forwarder(tgen, "leaf1"), "leaf1 is the forwarder again")


def admin_state(tgen, driver, mode):
    """disable on the forwarder: its port closes for everything and stays up, its
    routes go, the other leaf serves. enable: as before."""
    start(tgen, driver, mode)
    good = one_forwarder(tgen, "leaf1")
    if mode != "single-active":
        good = known_unicast_passes(tgen, *BOTH)
    driver.set("leaf1", admin_state="enable")
    within(10, good, "enable is the default")
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100, to_end=True)
        driver.set("leaf1", admin_state="disable")
        within(10, closed(tgen, "leaf1"), "the port of leaf1 closes")
        with ruler.phase("leaf2 alone"):
            ruler.passes("leaf2 serves", frames=300, to_end=True)
        driver.withdrawn("leaf1")
        state = tgen.gears["leaf1"].cmd_raises(
            "cat /sys/class/net/%s/operstate" % ES_PORT
        )
        assert state.strip() == "up", state
        driver.set("leaf1", admin_state="enable")
        ruler.passes("leaf1 is back", frames=500, to_end=True)
    quiet(ruler, all_active=mode != "single-active")
    within(10, good, "leaf1 is a member again")


def closed_port_waits_for_bgpd(tgen, driver, settings):
    """A port that settings closed becomes all-active and enabled while bgpd of
    the leaf is away. It opens by a word of the next bgpd and not by time."""
    leaf1 = tgen.gears["leaf1"]
    start(tgen, driver)
    names = BOTH if "mode" in settings else ("leaf1",)
    for name in names:
        driver.set(name, **settings)
    # with the mode leaf1 is the forwarder, and closed for the wait of the election alone
    ready = one_forwarder if "mode" in settings else closed
    within(20, ready(tgen, "leaf1"), "the settings are in")
    end_daemons(tgen, "leaf1", ["bgpd"])
    driver.event("leaf1", "ends bgpd")
    try:
        within(10, closed(tgen, "leaf1"), "the port of leaf1 closes")
        for name in names:
            driver.set(name, **dict.fromkeys(settings))
        began = time.monotonic()
        while time.monotonic() - began < 30:
            assert closed(tgen, "leaf1")() is None, "open without bgpd"
        driver.tells_locked("leaf1", True)
    finally:
        start_daemons(tgen, "leaf1", ["bgpd"])
        driver.event("leaf1", "starts bgpd")
    within(60, known_unicast_passes(tgen, "leaf1"), "bgpd frees the port")
    driver.tells_locked("leaf1", False)


def closed_port_waits_for_bgpd_that_stopped(tgen, driver, graceful):
    """bgpd of the leaf stops as a service manager stops it: its sessions to zebra end
    first, and with graceful restart zebra keeps what it said. The port was locked, and
    becomes all-active and enabled while bgpd is away. The lock is zebra's own: it stays
    until the next bgpd frees it."""
    start(tgen, driver)
    with restarts_gracefully(tgen, "leaf1") if graceful else nullcontext():
        within(60, sessions(tgen, "leaf1"), "the sessions of leaf1")
        driver.set("leaf1", admin_state="disable")
        within(20, closed(tgen, "leaf1"), "the port of leaf1 closes")
        stop_router_daemons(tgen, "leaf1", ["bgpd"])
        driver.event("leaf1", "ends bgpd")
        try:
            driver.set("leaf1", admin_state=None)
            began = time.monotonic()
            while time.monotonic() - began < 15:
                assert closed(tgen, "leaf1")() is None, "open without bgpd"
            driver.tells_locked("leaf1", True)
        finally:
            start_daemons(tgen, "leaf1", ["bgpd"])
            driver.event("leaf1", "starts bgpd")
        within(60, known_unicast_passes(tgen, "leaf1"), "bgpd frees the port")
        driver.tells_locked("leaf1", False)


def closed_port_outlives_zebra(tgen, driver):
    """zebra of a leaf ends with a closed port, and starts with an entry that is
    all-active and enabled, without a bgpd. What it finds at the port is of a
    port that was closed, so it stays closed: also behind the time in which zebra
    leaves what it finds as it is."""
    start(tgen, driver)
    driver.set("leaf1", admin_state="disable")
    within(10, closed(tgen, "leaf1"), "the port of leaf1 closes")
    end_daemons(tgen, "leaf1", ["bgpd", "zebra"])
    driver.event("leaf1", "ends bgpd")
    try:
        driver.set("leaf1", admin_state=None)
        start_daemons(tgen, "leaf1", ["zebra"])
        began = time.monotonic()
        while time.monotonic() - began < 75:
            assert closed(tgen, "leaf1")() is None, "open without bgpd"
        driver.tells_locked("leaf1", True)
    finally:
        start_daemons(tgen, "leaf1", ["bgpd"])
        driver.event("leaf1", "starts bgpd")
    within(60, known_unicast_passes(tgen, "leaf1"), "bgpd frees the port")


def disable_then_delete(tgen, driver):
    "What is left after disable, the cable out and the delete is an ordinary port."
    start(tgen, driver, "single-active")
    driver.set("leaf1", admin_state="disable")
    within(10, closed(tgen, "leaf1"), "the port of leaf1 closes")
    link(tgen, driver, "leaf1", "down")
    driver.delete("leaf1")
    link(tgen, driver, "leaf2", "down")
    link(tgen, driver, "leaf1", "up")
    got = {}

    def ordinary():
        got.update(openings(tgen, ("leaf1",)))
        passes = known_unicast_passes(tgen, "leaf1")()
        return passes or (
            None if "broadcast" in got["leaf1"][VLANS[0]]["out"] else text(got)
        )

    within(15, ordinary, "an ordinary port")


def opened(tgen, name):
    "A check: the port of the leaf passes all frames of each VLAN."

    def check():
        got = openings(tgen, (name,))
        good = all(w["in"] and w["out"] for w in got[name].values())
        return None if good else text(got)

    return check


def start_waits_for_first_routes(tgen, driver, owed):
    """bgpd of leaf1 starts with the cable of leaf2 out. Its VLANs stay closed
    until the first routes are in: a neighbor owes its End-of-RIB, a neighbor
    is away, or there is no session at all."""
    leaf1 = tgen.gears["leaf1"]
    start(tgen, driver, "single-active")
    link(tgen, driver, "leaf2", "down")
    if owed != "End-of-RIB":
        tgen.exabgp.stop()
    if owed == "session":
        run(leaf1, "ip link set leaf1-eth0 down")
    end_daemons(tgen, "leaf1", ["bgpd"])
    driver.event("leaf1", "ends first routes")
    try:
        start_daemons(tgen, "leaf1", ["bgpd"])
        began = time.monotonic()
        if owed == "neighbor":
            within(30, sessions(tgen, "leaf1", LO["leaf2"], LO["leaf3"]), "the others")
        while time.monotonic() - began < (6 if owed == "neighbor" else 15):
            assert closed(tgen, "leaf1")() is None, "open without the first routes"
        if owed == "End-of-RIB":
            within(30, sessions(tgen, "leaf1", PEER), "the session of the peer")
            end_of_rib(tgen, "leaf1")
        elif owed == "session":
            run(leaf1, "ip link set leaf1-eth0 up")
            tgen.exabgp.start()
            within(30, sessions(tgen, "leaf1"), "all sessions")
            end_of_rib(tgen, "leaf1")
        driver.event("leaf1", "starts first routes")
        # the wait of the election, and 10 s for a neighbor that does not come
        within(20, opened(tgen, "leaf1"), "leaf1 opens")
    finally:
        run(leaf1, "ip link set leaf1-eth0 up")
        if tgen.exabgp.running():
            tgen.exabgp.start()
        within(60, sessions(tgen, "leaf1"), "all sessions")
        end_of_rib(tgen, "leaf1")


def start_is_over(leaf):
    """bgpd of the leaf says no more in an OPEN that it has just started itself. It
    does for its restart time, and nobody waits for the End-of-RIB of such a one."""
    ended = "VRF default: Startup timer expired"
    window = {"admin-state": "disable", "graceful-restart": {"restart-time": 5}}
    leaf.vtysh_cmd("debug bgp graceful-restart")
    before = len(log_lines(leaf, ended))
    edit_ok(leaf, "merge", DEFAULT_BGP, {"frr-bgp:bgp": window})
    edit_ok(leaf, "remove", DEFAULT_BGP + "/admin-state")
    within(
        15,
        lambda: None if len(log_lines(leaf, ended)) > before else "not yet",
        "the end of the start of " + leaf.name,
    )
    edit_ok(leaf, "remove", DEFAULT_BGP + "/graceful-restart/restart-time")


@contextmanager
def graceful_restart(tgen, name, settings):
    "bgpd of the leaf has the settings of a graceful restart during the block."
    leaf = tgen.gears[name]
    tree = {"frr-bgp:bgp": {"all-instances": {"graceful-restart": settings}}}
    edit_ok(leaf, "merge", "/frr-bgp:bgp", tree)
    try:
        yield
    finally:
        for key in settings:
            path = "/frr-bgp:bgp/all-instances/graceful-restart/" + key
            edit_ok(leaf, "remove", path)
        within(60, sessions(tgen, name), "the sessions at the end")


def restarts_gracefully(tgen, name, seconds=None):
    """bgpd of the leaf keeps its forwarding state over a restart during the block. Its
    neighbors keep its routes for so many seconds."""
    settings = {"mode": "restarter", "preserve-forwarding-state": True}
    if seconds:
        settings["restart-time"] = seconds
    return graceful_restart(tgen, name, settings)


def forwarder_is_forgotten(tgen, driver, at_once):
    """bgpd of the open node ends with graceful restart and stays away. The other node
    forgets its routes, at once or when the time for the restart is over, and opens. The
    first one is closed by then: what bgpd opened ends with it. It is back, and at no
    moment was a VLAN open at both."""
    leaf1 = tgen.gears["leaf1"]
    start(tgen, driver, "single-active")
    forgets = {"mode": "disable" if at_once else "helper"}
    with restarts_gracefully(tgen, "leaf1", 10), graceful_restart(
        tgen, "leaf2", forgets
    ):
        # the mode resets the sessions
        for name in BOTH:
            within(60, sessions(tgen, name), "the sessions of " + name)
        end_of_rib(tgen, "leaf1")
        within(30, one_forwarder(tgen, "leaf1"), "leaf1 has the higher preference")
        with Ruler(tgen, VLANS) as ruler:
            ruler.passes("h3 hears h1 before")
            end_daemons(tgen, "leaf1", ["bgpd"])
            driver.event("leaf1", "ends bgpd")
            try:
                within(2, closed(tgen, "leaf1"), "leaf1 closes with its bgpd")
                within(40, opened(tgen, "leaf2"), "leaf2 opens")
                began = time.monotonic()
                while time.monotonic() - began < 15:
                    result = one_forwarder(tgen, "leaf2")()
                    assert result is None, "while bgpd is away: %s" % result
            finally:
                start_daemons(tgen, "leaf1", ["bgpd"])
                driver.event("leaf1", "starts bgpd")
            within(60, sessions(tgen, "leaf1", PEER), "the session of the peer")
            end_of_rib(tgen, "leaf1")
            within(60, one_forwarder(tgen, "leaf1"), "leaf1 is back")
            ruler.passes("h3 hears h1 again")
        quiet(ruler)


def graceful_restart_of_the_forwarder(tgen, driver, late):
    """bgpd of the open node restarts gracefully. The VLANs close with it, and the new
    one has not heard who else is open. It waits for the last End-of-RIB, which the
    scripted peer gives late seconds behind its session, and for the election behind it.
    Until then it takes no role and says that it is closed, so the other node serves."""
    leaf1 = tgen.gears["leaf1"]
    start_is_over(tgen.gears["leaf2"])
    start_is_over(tgen.gears["leaf3"])
    start(tgen, driver, "single-active")
    with restarts_gracefully(tgen, "leaf1"):
        # the mode resets the sessions
        within(60, sessions(tgen, "leaf1"), "the sessions of leaf1")
        end_of_rib(tgen, "leaf1")
        within(30, one_forwarder(tgen, "leaf1"), "leaf1 has the higher preference")
        with Ruler(tgen, VLANS) as ruler:
            ruler.passes("h3 hears h1 before")
            began = time.monotonic()
            end_daemons(tgen, "leaf1", ["bgpd"])
            start_daemons(tgen, "leaf1", ["bgpd"])
            started = time.monotonic() - began
            # the End-of-RIB of the peer is the last one: leaf2 gave its own, and
            # has heard that leaf1 is closed
            within(60, sessions(tgen, "leaf1"), "the sessions of leaf1")
            up = time.monotonic() - began
            time.sleep(late)
            end_of_rib(tgen, "leaf1")
            told = time.monotonic() - began
            within(30, opened(tgen, "leaf1"), "leaf1 opens again")
            ruler.passes("h3 hears h1 again")
            by_leaf2 = ruler.first("h3", TRUNK["leaf2"])
    dark = ruler.silence()
    topotest.logger.info(
        "graceful restart of the forwarder, End-of-RIB %d s late: dark for %.1f s;"
        " behind the end of bgpd: started %.1f s, session %.1f s, End-of-RIB %.1f s;"
        " frames by leaf2: %s",
        late,
        dark,
        started,
        up,
        told,
        by_leaf2 or "none",
    )
    quiet(ruler)
    assert by_leaf2, "leaf2 did not open"
    # the start of bgpd and of its sessions, and one handover
    assert dark < up + 3, "dark for %.1f s" % dark


def graceful_restart_waits_for_the_table(tgen, driver, daemons):
    """bgpd of the standby starts again gracefully, alone or with zebra, and leaf3 owes
    its End-of-RIB. With the zebra of before, the table of bgpd waits for it: until then
    bgpd has the ES route of the forwarder and not what it serves. A new zebra kept
    nothing a table could wait for, but the first routes of the neighbors are not in. The
    standby stays closed, and opens when the forwarder goes."""
    leaf2, leaf3 = tgen.gears["leaf2"], tgen.gears["leaf3"]
    want = {"tableWaits": "zebra" not in daemons, "firstRoutesIn": False}

    def waits():
        election = bgp_segment(leaf2).get("election", {})
        got = {key: election.get(key) for key in want}
        return None if got == want else "leaf2 says %s" % got

    for name in ("leaf1", "leaf3"):
        start_is_over(tgen.gears[name])
    # its sessions are new ones
    within(60, sessions(tgen, "leaf1"), "the sessions of leaf1")
    end_of_rib(tgen, "leaf1")
    start(tgen, driver, "single-active")
    with restarts_gracefully(tgen, "leaf2"):
        held = {"graceful-restart": {"send-end-of-rib": False}}
        edit_ok(leaf3, "merge", DEFAULT_BGP, {"frr-bgp:bgp": held})
        try:
            # the mode resets the sessions
            within(60, sessions(tgen, "leaf2"), "the sessions of leaf2")
            within(30, one_forwarder(tgen, "leaf1"), "leaf1 has the higher preference")
            end_daemons(tgen, "leaf2", daemons)
            start_daemons(tgen, "leaf2", daemons)
            within(60, sessions(tgen, "leaf2"), "the sessions of leaf2 again")
            within(10, waits, "leaf2 waits for leaf3")
            began = time.monotonic()
            while time.monotonic() - began < 15:
                result = one_forwarder(tgen, "leaf1")()
                assert result is None, "open before the table: %s" % result
            assert waits() is None, waits()
        finally:
            edit_ok(leaf3, "remove", DEFAULT_BGP + "/graceful-restart/send-end-of-rib")
    link(tgen, driver, "leaf1", "down")
    within(30, opened(tgen, "leaf2"), "leaf2 takes over")
    link(tgen, driver, "leaf1", "up")
    within(30, one_forwarder(tgen, "leaf1"), "leaf1 is back")


def with_other_settings(tgen, driver, change):
    "change() makes another setting at both leaves: each VLAN has one forwarder."
    start(tgen, driver, "single-active")
    change(driver)
    within(20, one_forwarder(tgen), "one forwarder")
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=300)
    quiet(ruler)


def clean_up(tgen):
    "No segment at either leaf, no frame goes round."
    for name in BOTH:
        no_segment(tgen.gears[name])
    end_the_loops(tgen)
