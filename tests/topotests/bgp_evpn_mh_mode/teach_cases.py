# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the switch below two leaves has learned, when a VLAN moves from one leaf to
the other and no link of the switch goes down. The picture is in mode_lab.py.

HOSTS hosts are at h3, one is at the other port of the new forwarder, and each leaf
has the gateway's MAC. h1 is below the switch, and SILENT_BELOW is a host there that
says one word and then nothing.
"""

import json
import os
import shlex
import signal
import time
from contextlib import contextmanager

from downstream import (
    ES_PORT,
    FAR,
    GATEWAY_MAC,
    MAC,
    MANY,
    SENDER,
    SILENT,
    TRUNK,
    run,
)
from leaves import say
from lib.in_memory import InMemory
from mode_lab import CWD, OUT_OF, PROBE, RULER, VLANS, _python, within
from per_vni_cases import fails, returns, start

HOSTS = 1000
SILENT_BELOW = "00:00:5e:00:53:41"
# a VLAN that opened has to be learned anew within so many seconds
LIMIT = 1.0
# the longest time between two looks of a test
LOOK = 0.4
# what forwards() of per_vni_cases.py sends at the other ports of the leaves
PROBES = {PROBE % number for number in OUT_OF.values()}


def rows(tgen):
    "{(MAC, VLAN): port}: what the switch has."
    out = json.loads(tgen.gears["sw"].cmd_raises("bridge -j fdb show br br0"))
    return {(e["mac"], e["vlan"]): e["ifname"] for e in out if e.get("vlan")}


def far_hosts():
    prefix = MANY[: -len("00:00")]
    return {
        (prefix + "%02x:%02x" % divmod(n, 256), VLANS[n % len(VLANS)])
        for n in range(HOSTS)
    }


def of_the_leaves(beside):
    "All that the switch reaches by the leaf that forwards. beside: at its other port."
    gateways = {(GATEWAY_MAC, vlan) for vlan in VLANS}
    return far_hosts() | gateways | {(beside, vlan) for vlan in VLANS}


def missing(tgen, want, name):
    "How many of want the switch does not have at the port to the leaf."
    have = rows(tgen)
    return sum(have.get(key) != TRUNK[name] for key in want)


def below(tgen):
    "What is behind the switch, and has to stay there."
    have = rows(tgen)
    return {
        (mac, vlan): have.get((mac, vlan))
        for mac in (MAC["h1"], SILENT_BELOW)
        for vlan in VLANS
    }


def opened(leaf):
    "The VLANs with a row that lets their frames out to the switch."
    out = leaf.run("tc -j filter show dev %s egress" % ES_PORT)
    found = set()
    for row in json.loads(out or "[]"):
        keys = row.get("options", {}).get("keys", {})
        if "vlan_id" in keys:
            found.add(keys["vlan_id"])
    return found


def speak(tgen, name="leaf1"):
    "Each host says a word, and the leaf that forwards one with the gateway's MAC."
    other = "leaf2" if name == "leaf1" else "leaf1"
    beside = {"leaf1": "o1", "leaf2": "o2"}[other]
    say(tgen, FAR, FAR + "-eth0", 31, MANY, VLANS, macs=HOSTS)
    say(tgen, beside, beside + "-eth0", 32, SILENT["o2"], VLANS)
    say(tgen, "h1", "h1-eth0", 33, SILENT_BELOW, VLANS)
    say(tgen, "h1", "h1-eth0", SENDER["h1"], MAC["h1"], VLANS)
    say(tgen, name, "br0", 34, GATEWAY_MAC, VLANS)


def learned_at(tgen, name, seconds=20):
    want = of_the_leaves(SILENT["o2"])

    def check():
        left = missing(tgen, want, name)
        return "%d of %d are not at %s" % (left, len(want), name) if left else None

    within(seconds, check, "the switch has all at %s" % name)
    assert set(below(tgen).values()) == {"sw-eth2"}, below(tgen)


def knows_all(tgen, name):
    "The leaf that does not forward has each far host by a route."
    leaf = tgen.gears[name]

    def check():
        out = json.loads(leaf.cmd_raises("bridge -j fdb show br br0"))
        have = {e["mac"] for e in out if e.get("ifname", "").startswith("vxlan")}
        left = {mac for mac, _ in far_hosts()} - have
        return "%s misses %d hosts" % (name, len(left)) if left else None

    within(20, check, "%s has the routes" % name)


def begin(tgen, driver):
    "leaf1 forwards, and the switch has all that is behind the leaves at its port."
    start(tgen, driver)
    speak(tgen)
    learned_at(tgen, "leaf1")
    knows_all(tgen, "leaf2")


@contextmanager
def stream(tgen, name, target, first):
    """h1 sends to the one MAC in the first VLAN, every 5 ms. Gives a function: when the
    frames came to the device name of a node, (node, device)."""
    node, dev = name
    files = InMemory(tgen.logdir)
    base = files.path("stream%d-" % first)
    tool = os.path.join(RULER, "numbered_frames.py")
    watch = "watch --dev %s --below %d --events %s --out %s" % (
        dev,
        SENDER["h1"],
        base + "ev",
        base + "seen",
    )
    reader = _python(tgen.gears[node], tool, watch, base + "watch.err")
    within(
        20,
        lambda: None if os.path.exists(base + "seen.live") else "no file",
        "reading at " + node,
    )
    script = os.path.join(CWD, "targeted_frames.py")
    args = (
        "%s %s %d send --dev h1-eth0 --sender %d --mac %s --vlans %d --interval 5 --out %s"
        % (shlex.quote(RULER), target, first, SENDER["h1"], MAC["h1"], VLANS[0], base)
        + "sent"
    )
    sender = _python(tgen.gears["h1"], script, args, base + "send.err")

    def came():
        with open(files.path("stream%d-ev" % first), encoding="utf-8") as events:
            lines = [json.loads(line) for line in events if line.endswith("\n")]
        return [line["time"] for line in lines if line["kind"] == "unknown"]

    try:
        yield came
    finally:
        for proc in (sender, reader):
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=30)
        files.keep()


@contextmanager
def lessons(tgen, *devices):
    """Reads what the leaves teach, at (node, device) pairs. Gives a function: the
    frames as {device, vlan, target, source, length, time}, by time."""
    lessons.runs = getattr(lessons, "runs", 0) + 1
    files = InMemory(tgen.logdir)
    base = files.path("lessons%d-" % lessons.runs)
    tool = os.path.join(CWD, "teach_watch.py")
    readers = {}
    for node, dev in devices:
        out = base + dev
        args = "%s %s" % (shlex.quote(out), dev)
        readers[out] = _python(tgen.gears[node], tool, args, out + ".err")
    for out in readers:
        within(
            20,
            lambda out=out: None if os.path.exists(out + ".live") else "no file",
            "reading",
        )
    names = ("device", "vlan", "target", "source", "length", "time")

    def came():
        got = []
        for out in readers:
            with open(files.path(os.path.basename(out)), encoding="utf-8") as lines:
                got += [
                    dict(zip(names, json.loads(line)))
                    for line in lines
                    if line.endswith("\n")
                ]
        return sorted(got, key=lambda frame: frame["time"])

    try:
        yield came
    finally:
        for proc in readers.values():
            proc.send_signal(signal.SIGTERM)
            assert proc.wait(timeout=30) == 0, "reading failed"
        files.keep()


def moves(tgen, name, change):
    """change() makes the leaf name the forwarder. How long after its first row that opens
    a VLAN the switch had all that is behind the leaves at its port."""
    leaf, want = tgen.gears[name], of_the_leaves(SILENT["o2"])
    assert not opened(leaf), opened(leaf)
    change()
    within(25, lambda: None if opened(leaf) else "none", "%s opens" % name, wait=0.05)
    began = time.monotonic()

    def check():
        left = missing(tgen, want, name)
        return "%d of %d are at another port" % (left, len(want)) if left else None

    took = within(LIMIT + LOOK, check, "the switch has learned anew", wait=0.05)
    assert opened(leaf) == set(VLANS), opened(leaf)
    return began, took


def is_taught(tgen, driver, change, back):
    """The VLANs move to leaf2: what h1 sends to the gateway and to a far host comes
    through at once. Nothing behind the switch is taught, each host sees a few frames
    and not one for each MAC. The same when they move back."""
    begin(tgen, driver)
    try:
        _is_taught(tgen, change)
    finally:
        back()
    within(25, lambda: opened(tgen.gears["leaf2"]) or None, "leaf2 has closed")
    learned_at(tgen, "leaf1", 25)
    none_moved(tgen, [])


def _is_taught(tgen, change):
    far = sorted(mac for mac, vlan in far_hosts() if vlan == VLANS[0])[0]
    with stream(tgen, (FAR, FAR + "-eth0"), far, 100000) as to_far:
        with stream(tgen, ("leaf2", "br0"), GATEWAY_MAC, 200000) as to_gateway:
            with lessons(tgen, ("sw", TRUNK["leaf2"]), ("h1", "h1-eth0")) as came:
                began, _ = moves(tgen, "leaf2", change)
                for what, flow in (("far host", to_far), ("gateway", to_gateway)):
                    within(
                        LIMIT + LOOK,
                        lambda flow=flow: (
                            None if any(t > began for t in flow()) else "nothing came"
                        ),
                        "h1 reaches the " + what,
                        wait=0.05,
                    )
                # the second round is a second behind the first one
                time.sleep(3)
                frames = came()
    rounds(frames)
    none_moved(tgen, frames)
    learned_at(tgen, "leaf2", 1)


def none_moved(tgen, frames):
    "No leaf takes a far host for one below the switch, and none of those was taught."
    for name in TRUNK:
        out = json.loads(tgen.gears[name].cmd_raises("bridge -j fdb show br br0"))
        wrong = {e["mac"] for e in out if e.get("ifname") == ES_PORT}
        wrong &= {mac for mac, _ in far_hosts()} | {GATEWAY_MAC, SILENT["o2"]}
        assert not wrong, "%s has %d of them at the switch" % (name, len(wrong))
    told = {f["source"] for f in frames if f["device"] == TRUNK["leaf2"]}
    assert not told & {MAC["h1"], SILENT_BELOW}, "a host below the switch is taught"


def rounds(frames):
    "The frames of two whole rounds for each VLAN, at the switch and at h1."
    at_switch = [f for f in frames if f["device"] == TRUNK["leaf2"]]
    want = of_the_leaves(SILENT["o2"])
    own = {f["source"] for f in at_switch if f["target"] == "ff:ff:ff:ff:ff:ff"}
    assert len(own) == 1, own
    own = own.pop()
    for vlan in VLANS:
        mine = [f for f in at_switch if f["vlan"] == vlan]
        names = {mac for mac, at in want if at == vlan}
        lead = [n for n, f in enumerate(mine) if f["source"] == own]
        assert len(lead) == 2 and lead[0] == 0, (vlan, lead)
        for one in (mine[: lead[1]], mine[lead[1] :]):
            told = [f["source"] for f in one[1:]]
            assert len(told) == len(set(told)), "VLAN %d: a MAC came twice" % vlan
            wrong = (set(told) - PROBES) ^ names
            assert not wrong, "VLAN %d: %d, %s" % (vlan, len(wrong), sorted(wrong)[:5])
            # 60 bytes with the tag, which the reader has taken off
            assert {f["length"] for f in one} == {56}
            assert told[0] == GATEWAY_MAC, told[:3]
            assert {f["target"] for f in one[1:]} == {own}
        assert mine[lead[1]]["time"] - mine[lead[1] - 1]["time"] > 0.9
        at_host = [f for f in frames if f["device"] == "h1-eth0" and f["vlan"] == vlan]
        assert [f["source"] for f in at_host] == [own, own], at_host[:5]


def follows_the_tag(tgen, driver):
    """The first VLAN loses its tag between leaf2 and the switch while a round is still to
    come: from then on no frame has it, and the switch hears of all MACs once more."""
    vlan, leaf2, switch = VLANS[0], tgen.gears["leaf2"], tgen.gears["sw"]
    ends = ((leaf2, ES_PORT), (switch, TRUNK["leaf2"]))
    begin(tgen, driver)
    try:
        with lessons(tgen, ("sw", TRUNK["leaf2"])) as came:
            fails(tgen, driver, "killed")
            within(
                25,
                lambda: None if any(f["vlan"] == vlan for f in came()) else "no frame",
                "leaf2 teaches",
                wait=0.05,
            )
            for node, port in ends:
                run(node, "bridge vlan add vid %d dev %s pvid untagged" % (vlan, port))
            changed = time.monotonic()
            time.sleep(5)
            # what was on its way may still have the tag
            late = [f for f in came() if f["time"] > changed + 0.3]
        learned_at(tgen, "leaf2", 1)
    finally:
        for node, port in ends:
            run(
                node,
                "bridge vlan del vid %d dev %s" % (vlan, port),
                "bridge vlan add vid %d dev %s" % (vlan, port),
            )
        returns(tgen, driver, "killed")
    tagged = [f for f in late if f["vlan"] == vlan]
    assert not tagged, "%d frames have the tag still" % len(tagged)
    plain = {f["source"] for f in late if f["vlan"] is None}
    left = {mac for mac, at in far_hosts() if at == vlan} - plain
    assert not left, "%d hosts are not taught without the tag" % len(left)


def nothing_is_taught(tgen, driver, **settings):
    "An all-active segment, also when the forwarder changes: the bundle is one port."
    driver.start(**settings)
    with lessons(tgen, *[("sw", port) for port in TRUNK.values()]) as came:
        speak(tgen)
        driver.set("leaf2", preference=300)
        time.sleep(5)
        driver.set("leaf2", preference=None)
        time.sleep(3)
        assert came() == []


def is_taught_untagged(tgen, driver):
    """The bridge of the leaves does not filter. Between it and the switch the first VLAN
    has no tag: one job, not one for each VLAN that passes, and no frame has a tag."""
    vlan = VLANS[0]
    switch, leaf2 = tgen.gears["sw"], tgen.gears["leaf2"]
    ports = ("%s dev %s" % (vlan, port) for port in TRUNK.values())
    run(switch, *["bridge vlan add vid %s pvid untagged" % port for port in ports])
    start(tgen, driver)
    say(tgen, FAR, FAR + "-eth0", 31, MANY, (vlan,), macs=50, tagged=False)
    want = {(MANY[:-2] + "%02x" % n, vlan) for n in range(50)}

    def at(name):
        left = missing(tgen, want, name)
        return "%d are not at %s" % (left, name) if left else None

    def known():
        out = json.loads(leaf2.cmd_raises("bridge -j fdb show br br0"))
        have = {e["mac"] for e in out if e.get("ifname", "").startswith("vxlan")}
        return sorted({mac for mac, _ in want} - have)[:3] or None

    within(20, lambda: at("leaf1"), "the switch has the hosts at leaf1")
    within(20, known, "leaf2 has the routes")
    try:
        with lessons(tgen, ("sw", TRUNK["leaf2"])) as came:
            fails(tgen, driver, "killed")
            within(25, lambda: at("leaf2"), "the switch has the hosts at leaf2")
            time.sleep(3)
            frames = came()
    finally:
        returns(tgen, driver, "killed")
    lead = [f for f in frames if f["target"] == "ff:ff:ff:ff:ff:ff"]
    assert len(lead) == 2, lead
    assert {f["vlan"] for f in frames} == {None}
    told = [f["source"] for f in frames if f not in lead]
    assert {mac for mac, _ in want} <= set(told)
    assert max(told.count(mac) for mac in told) == 2
