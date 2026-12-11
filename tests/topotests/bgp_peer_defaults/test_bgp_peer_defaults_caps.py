#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The capabilities whose default the instance gives (neighbor-defaults
capability: dynamic, link-local-next-hop, software-version,
software-version-latest-encoding): what a peer holds is what r1 sends in
its OPEN, and again after a restart of bgpd. A peer holds its own value,
else its group's, else the instance's.

r1 has twelve neighbors, each another router that observes r1's OPEN:

- static members: r2 (own on) and r3 (unset) of G_ON, the group on,
  r4 and r5 of G_OFF, the group off, r6 and r7 of G_UNSET, the group
  without a setting;
- dynamic members: r8 of DYN_ON, r9 of DYN_OFF, r10 of DYN_UNSET;
- neighbors in no group: r11 on, r12 off, r13 without a setting.

Each case configures r1 anew with the instance's default on or off, for
the dynamic capability, the link-local next hop and the software version
together, then for the latest encoding of the software version. The
encoding only chooses how the capability is sent: in that pass the
instance sends the software version to every neighbor, and each
observer reads the encoding its row holds from the capability's length.
Every observer sees what its row holds, and after a restart of r1's
bgpd again.
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from peer_defaults_lib import (
    R1,
    address,
    bgp_merge,
    bgp_remove,
    loads_ok,
    neighbor,
    running_bgp,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

OBSERVERS = ["r%d" % n for n in range(2, 14)]
R4 = address("r4")
ROUTERS = ["r1"] + OBSERVERS

# the setting of each group: on, off, without one
GROUPS = {
    "G_ON": True,
    "G_OFF": False,
    "G_UNSET": None,
    "DYN_ON": True,
    "DYN_OFF": False,
    "DYN_UNSET": None,
}
DYNAMIC = ("DYN_ON", "DYN_OFF", "DYN_UNSET")

# each observer: its group (None: in no group) and its own setting
PEERS = {
    "r2": ("G_ON", True),
    "r3": ("G_ON", None),
    "r4": ("G_OFF", True),
    "r5": ("G_OFF", None),
    "r6": ("G_UNSET", True),
    "r7": ("G_UNSET", None),
    "r8": ("DYN_ON", None),
    "r9": ("DYN_OFF", None),
    "r10": ("DYN_UNSET", None),
    "r11": (None, True),
    "r12": (None, False),
    "r13": (None, None),
}

# BGP_MAX_SOFT_VERSION, bgpd/bgpd.h
SOFT_VERSION_MAX = 64
# bgp_capability_parse(), bgpd/bgp_open.c, with debug bgp neighbor-events
SOFT_VERSION_LINE = re.compile(
    re.escape(R1) + r" OPEN has Software Version capability \(75\), length (\d+)"
)


def received(router):
    "The capabilities router received from r1."
    return neighbor(router, R1).get("neighborCapabilities", {})


def dynamic_received(router):
    return received(router).get("dynamic") in ("received", "advertisedAndReceived")


def link_local_received(router):
    return received(router).get("linkLocalNextHop", {}).get("received", False)


def soft_version_received(router):
    return "receivedSoftwareVersion" in received(router).get("softwareVersion", {})


# each pass: (the leaf of capability, how an observer sees it); the
# latest encoding is seen in the length of the capability
PASSES = {
    "earlier": [
        ("dynamic", dynamic_received),
        ("link-local-next-hop", link_local_received),
        ("software-version", soft_version_received),
    ],
    "latest": [
        ("software-version-latest-encoding", None),
    ],
}

# what the instance sets for every neighbor in each pass besides the table
BASE = {"earlier": {}, "latest": {"software-version": True}}

# the length byte of the earlier encoding (bgp_open_capability(), bgpd/bgp_open.c)
LENGTH_BYTE = {"earlier": 1, "latest": 0}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ROUTERS)
    yield tgen
    tgen.stop_topology()


def held(default, peer):
    "What peer holds under the instance's default: its own, its group's, the default."
    group, own = PEERS[peer]
    if own is not None:
        return own
    if group is not None and GROUPS[group] is not None:
        return GROUPS[group]
    return default


def capability(value, items):
    "The capability container that gives each leaf of items value."
    return {"capability": {leaf: value for leaf, _ in items}}


def r1_bgp(default, items, base=None):
    "r1's instance of a case, base set for every neighbor besides the table."
    groups = []
    for name, value in GROUPS.items():
        group = {"name": name, "remote-as": "external", "timers": {"connect-retry": 1}}
        if value is not None:
            group.update(capability(value, items))
        groups.append(group)
    ranges = []
    for name in DYNAMIC:
        peer = [p for p, (group, _) in PEERS.items() if group == name][0]
        ranges.append({"prefix": "%s/32" % address(peer), "group": name})
    neighbors = []
    for peer, (group, own) in PEERS.items():
        if group in DYNAMIC:
            continue
        entry = {"address": address(peer)}
        if group is None:
            entry.update({"remote-as": "external", "timers": {"connect-retry": 1}})
        else:
            entry["group"] = group
        if own is not None:
            entry.update(capability(own, items))
        neighbors.append(entry)
    return {
        "autonomous-system": 65001,
        "ebgp-requires-policy": False,
        "neighbor-defaults": {
            "capability": dict(base or {}, **capability(default, items)["capability"])
        },
        "group": groups,
        "dynamic-neighbors": {"range": ranges},
        "neighbor": neighbors,
    }


def r1_anew(r1, bgp):
    "r1's instance removed, if it has one, and made as bgp."
    if running_bgp(r1):
        bgp_remove(r1)
    bgp_merge(r1, bgp)


def connections(tgen):
    "The sessions each observer has had with r1."
    return {
        name: neighbor(tgen.gears[name], R1).get("connectionsEstablished", 0)
        for name in OBSERVERS
    }


def new_session(router, before):
    "A check: router is in a session with r1 newer than its count before."

    def check():
        got = neighbor(router, R1)
        if got.get("bgpState") != "Established":
            return "%s: the session to r1 is %s" % (router.name, got.get("bgpState"))
        if got.get("connectionsEstablished", 0) <= before:
            return "%s is still in its earlier session" % router.name
        return None

    return check


def new_sessions(tgen, before):
    "A check: every observer is in a session with r1 newer than before."

    def check():
        for name in OBSERVERS:
            result = new_session(tgen.gears[name], before[name])()
            if result is not None:
                return result
        return None

    return check


def log_length(router):
    "The length of router's bgpd log, to read what comes after."
    return len(router.run("cat %s/bgpd.log" % router.gearlogdir))


def soft_version_lengths(router, at):
    "The lengths of the software version capabilities router logged from r1 since at."
    text = router.run("cat %s/bgpd.log" % router.gearlogdir)[at:]
    return [
        int(m.group(1)) for m in map(SOFT_VERSION_LINE.search, text.splitlines()) if m
    ]


def observed(tgen, default, items, encoding, marks):
    """Every observer sees what its row holds, a software version in its
    encoding: in the latest pass every observer receives one, in the
    latest encoding where its row holds it, else in the earlier one."""
    for name in OBSERVERS:
        router = tgen.gears[name]
        want = held(default, name)
        if encoding == "latest":
            soft, form = True, "latest" if want else "earlier"
        else:
            soft, form = (
                want and soft_version_received in [s for _, s in items],
                encoding,
            )
        for leaf, seen in items:
            got = seen(router) if seen else soft_version_received(router)
            assert got == (
                want if seen else True
            ), "%s %s: %s holds %s, received %s" % (
                leaf,
                "default on" if default else "default off",
                name,
                want,
                received(router),
            )
        if not soft:
            continue
        version = received(router)["softwareVersion"]["receivedSoftwareVersion"]
        length = min(len(version), SOFT_VERSION_MAX) + LENGTH_BYTE[form]
        got = soft_version_lengths(router, marks[name])
        assert got and set(got) == {length}, "%s: lengths %s, not %s" % (
            name,
            got,
            length,
        )


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen, ROUTERS)


def test_the_observers(tgen):
    "Each observer connects to r1 every second and logs the capabilities it reads."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in OBSERVERS:
        router = tgen.gears[name]
        router.vtysh_cmd("configure terminal\ndebug bgp neighbor-events")
        bgp_merge(
            router,
            {
                "autonomous-system": 65000 + int(name[1:]),
                "ebgp-requires-policy": False,
                "neighbor": [
                    {"address": R1, "remote-as": 65001, "timers": {"connect-retry": 1}}
                ],
            },
        )


@pytest.mark.parametrize("encoding", ["earlier", "latest"])
@pytest.mark.parametrize("default", [False, True], ids=["default-off", "default-on"])
def test_the_table(tgen, encoding, default):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    items = PASSES[encoding]
    before = connections(tgen)
    marks = {name: log_length(tgen.gears[name]) for name in OBSERVERS}
    r1_anew(r1, r1_bgp(default, items, BASE[encoding]))
    wait_for(new_sessions(tgen, before), "the observers found no new session")
    observed(tgen, default, items, encoding, marks)

    before = connections(tgen)
    marks = {name: log_length(tgen.gears[name]) for name in OBSERVERS}
    r1.net.killRouterDaemons(["bgpd"])
    r1.net.startRouterDaemons(["bgpd"])
    loads_ok(tgen, ["r1"])
    wait_for(
        new_sessions(tgen, before), "the observers found no session after the restart"
    )
    observed(tgen, default, items, encoding, marks)


def test_a_member_s_encoding_is_what_it_holds(tgen):
    """r4's group turns the software version on, r4 itself sets the latest
    encoding: each leaf resolves alone, so r4 holds the capability from
    its group and the encoding from itself, and r1 sends the latest
    encoding. An encoding that asks for r4's own setting of the
    capability, which it has not, would send none."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r4 = tgen.gears["r1"], tgen.gears["r4"]
    before = neighbor(r4, R1).get("connectionsEstablished", 0)
    at = log_length(r4)
    r1_anew(
        r1,
        {
            "autonomous-system": 65001,
            "ebgp-requires-policy": False,
            "group": [
                {
                    "name": "G",
                    "remote-as": "external",
                    "timers": {"connect-retry": 1},
                    "capability": {"software-version": True},
                }
            ],
            "neighbor": [
                {
                    "address": R4,
                    "group": "G",
                    "capability": {"software-version-latest-encoding": True},
                }
            ],
        },
    )
    wait_for(new_session(r4, before), "r4 found no new session")
    version = received(r4)["softwareVersion"]["receivedSoftwareVersion"]
    want = min(len(version), SOFT_VERSION_MAX) + LENGTH_BYTE["latest"]
    got = soft_version_lengths(r4, at)
    assert got and set(got) == {want}, "lengths %s, not %s" % (got, want)
