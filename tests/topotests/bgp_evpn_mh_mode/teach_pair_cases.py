# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The pair of devices that zebra makes to reach the switches below its single-active
segments: when a leaf has it, and what somebody else does to it. The picture is in
mode_lab.py.
"""

import json
import signal

from downstream import run
from mode_cases import start_daemons
from mode_lab import VLANS, within, zebra_segment
from per_vni_cases import forwards, start
from teach_cases import knows_all, learned_at, opened, speak

INTO, OUT = "frr-teach", "frr-teach-out"


def devices(leaf):
    "What the kernel has of the two names."
    out = json.loads(leaf.cmd_raises("ip -j -d link show"))
    return {link["ifname"]: link for link in out if link["ifname"] in (INTO, OUT)}


def numbers(leaf):
    return {name: link["ifindex"] for name, link in devices(leaf).items()}


def filters(leaf):
    "The marks with a filter at the far end, and how many drops are behind them."
    out = json.loads(leaf.cmd_raises("tc -j filter show dev %s ingress" % OUT))
    kinds = [row["kind"] for row in out if "options" in row]
    return kinds.count("fw"), kinds.count("matchall")


def told(leaf):
    return zebra_segment(leaf).get("switchBelow")


def is_there(leaf):
    "A check: the pair is whole, up and makes no address, and zebra has no complaint."

    def check():
        have = devices(leaf)
        if set(have) != {INTO, OUT}:
            return "devices %s" % sorted(have)
        for name, link in have.items():
            if "UP" not in link["flags"] or "master" in link:
                return "%s: %s" % (name, link)
            if link.get("inet6_addr_gen_mode") != "none":
                return "%s makes addresses" % name
        word = told(leaf)
        return None if word and "reason" not in word else word or "no word"

    return check


def is_not_there(leaf):
    return lambda: sorted(devices(leaf)) or None


def opens(tgen, name):
    leaf = tgen.gears[name]
    within(25, lambda: None if opened(leaf) else "closed", "%s opens" % name)


def moves(tgen, driver):
    "The VLANs move to leaf2, and the switch has all at its port."
    speak(tgen)
    knows_all(tgen, "leaf2")
    driver.set("leaf2", preference=300)
    opens(tgen, "leaf2")
    learned_at(tgen, "leaf2", 3)


def follows_the_segments(tgen, driver):
    "It is there while a segment is single-active, and no daemon has a route to it."
    leaf = tgen.gears["leaf2"]
    driver.start()
    assert devices(leaf) == {} and told(leaf) is None
    driver.set("leaf2", mode="single-active")
    within(10, is_there(leaf), "the pair comes")
    first = numbers(leaf)
    addresses = json.loads(leaf.cmd_raises("ip -j addr show dev %s" % INTO))
    assert addresses[0]["addr_info"] == [], addresses
    for command in ("show ip route vrf all json", "show ipv6 route vrf all json"):
        assert INTO not in json.dumps(leaf.vtysh_cmd(command, isjson=True)), command
    assert filters(leaf)[1] == 1
    # it stays the same one when bgpd says something else
    driver.set("leaf1", mode="single-active")
    driver.set("leaf2", preference=300)
    opens(tgen, "leaf2")
    assert numbers(leaf) == first
    # with another mode at leaf1 the port stays closed, and the pair with it
    driver.set("leaf2", preference=None, mode=None)
    driver.set("leaf1", mode=None)
    within(20, is_not_there(leaf), "the pair goes")
    driver.set("leaf2", mode="single-active")
    within(10, is_there(leaf), "the pair comes again")
    driver.delete("leaf2")
    within(10, is_not_there(leaf), "the pair goes with the segment")


def kill_zebra(tgen, name):
    leaf = tgen.gears[name]
    assert leaf.signal_locked_pidfile("/var/run/frr/zebra.pid", signal.SIGKILL)
    # vtysh asks each daemon that still answers
    within(
        10,
        lambda: "it runs" if "zebra" in leaf.cmd("vtysh -c 'show daemons'") else None,
        "zebra is gone",
    )


def outlives_zebra(tgen, driver):
    "The next zebra takes over the pair of one that was killed, with filters of its own."
    start(tgen, driver)
    leaf = tgen.gears["leaf2"]
    within(10, is_there(leaf), "the pair")
    first = numbers(leaf)
    run(
        leaf,
        "tc filter add dev %s ingress pref 1 protocol all handle 77 fw action drop"
        % OUT,
    )
    kill_zebra(tgen, "leaf2")
    assert numbers(leaf) == first
    start_daemons(tgen, "leaf2", ["zebra"])
    within(30, is_there(leaf), "the pair is taken over")
    within(
        20,
        lambda: None if filters(leaf) == (0, 1) else filters(leaf),
        "the filters of the zebra before go",
    )
    assert numbers(leaf) == first
    within(60, forwards(tgen, "leaf1"), "leaf1 forwards")
    moves(tgen, driver)
    assert numbers(leaf) == first


def is_removed_by_the_next(tgen, driver):
    "The segment is deleted while no zebra runs: the next one removes the pair."
    start(tgen, driver)
    leaf = tgen.gears["leaf2"]
    within(10, is_there(leaf), "the pair")
    kill_zebra(tgen, "leaf2")
    driver.delete("leaf2")
    assert set(devices(leaf)) == {INTO, OUT}
    start_daemons(tgen, "leaf2", ["zebra"])
    within(90, is_not_there(leaf), "the pair goes")


HOW = {
    "delete": ("ip link del %s" % OUT,),
    "down": ("ip link set %s down" % INTO,),
    "bridge": ("ip link set %s master br0" % INTO,),
    "rename": ("ip link set %s down" % OUT, "ip link set %s name other0" % OUT),
    "namespace": ("ip netns add away", "ip link set %s netns away" % OUT),
    "one mark": ("ip link set dev %s group default" % INTO,),
    "qdisc": ("tc qdisc del dev %s clsact" % OUT,),
}


def comes_back(tgen, driver, how):
    """Somebody deletes it, or changes one end of it: it is made anew. Without its filters
    it is still the same one, and the first VLAN that opens finds that out."""
    start(tgen, driver)
    leaf = tgen.gears["leaf2"]
    within(10, is_there(leaf), "the pair")
    first = numbers(leaf)
    try:
        run(leaf, *HOW[how])
        if how != "qdisc":
            within(
                35,
                lambda: sorted(set(numbers(leaf).values()) & set(first.values()))
                or None,
                "none of the two is left",
            )
            within(5, is_there(leaf), "the pair is whole again")
            assert "other0" not in leaf.cmd_raises("ip -br link show")
        moves(tgen, driver)
        if how == "qdisc":
            assert numbers(leaf) == first
    finally:
        if how == "namespace":
            leaf.run("ip netns del away")


def is_somebody_elses(tgen, driver, what):
    """A device that zebra has not made has the name, or nothing says any more that zebra
    has made them: it is left alone, the VLANs open, and the show says why the switch is
    not told. Once the name is free the switch hears of the VLANs that wait."""
    leaf = tgen.gears["leaf2"]
    if what == "device":
        run(leaf, "ip link add %s type dummy" % INTO, "ip link set %s up" % INTO)
    start(tgen, driver)
    if what == "marks":
        within(10, is_there(leaf), "the pair")
        run(
            leaf,
            "ip link set dev %s group default" % INTO,
            "ip link set dev %s group default" % OUT,
        )
    first = numbers(leaf)
    assert first
    try:
        within(35, lambda: None if "reason" in told(leaf) else "no reason", "the show")
        driver.set("leaf2", preference=300)
        within(25, forwards(tgen, "leaf2"), "leaf2 forwards")
        assert numbers(leaf) == first
        assert "has not made" in told(leaf)["reason"], told(leaf)
        assert told(leaf)["framesSent"] == 0, told(leaf)
        assert told(leaf)["vlansToTeach"] == len(VLANS), told(leaf)
    finally:
        run(leaf, "ip link del %s" % INTO)
    within(35, is_there(leaf), "the pair comes")
    within(
        10,
        lambda: None if told(leaf)["vlansToTeach"] == 0 else told(leaf),
        "the VLANs that waited are taught",
    )
    assert told(leaf)["framesSent"] > 0
