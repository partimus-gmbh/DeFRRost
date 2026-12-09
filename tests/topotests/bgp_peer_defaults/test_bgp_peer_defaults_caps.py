#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The capabilities whose default the instance gives (bgp default
dynamic-capability, link-local-capability, software-version-capability
[latest-encoding]): what a peer holds is what r1 sends in its OPEN and
what the running configuration gives it again after a restart of bgpd.
The table of the cases: bgpd/bgpd.h, peer_default_flag_line().

r1 has twelve neighbors, each another router that observes r1's OPEN:

- static members: r2 (own on) and r3 (unset) of G_ON, the group on,
  r4 and r5 of G_OFF, the group off, r6 and r7 of G_UNSET, the group
  without a setting;
- dynamic members: r8 of DYN_ON, r9 of DYN_OFF, r10 of DYN_UNSET;
- neighbors in no group: r11 on, r12 off, r13 without a setting.

A member cannot be off under its group on: "no neighbor M capability"
is "as its group" (peer_flag_modify()), its row is the row of unset.

Each case configures r1 anew with the instance's default on or off, for
the dynamic capability, the link-local next hop and the software version
in its earlier encoding together, then for the latest encoding of the
software version. Every observer sees what its row holds, r1 prints
what the table says, and after write memory and a restart of r1's bgpd
both again.
"""

import os
import re
import sys

import pytest
from lib.mgmt_edit import config

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from peer_defaults_lib import (
    R1,
    address,
    loads_ok,
    neighbor,
    running_lines,
    start,
    wait_for,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="not converted to the model yet: classic text at run time; caps and enforce_replay check classic running-config text"
    ),
]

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


# each pass: (the instance's line, the neighbor's command, how an observer sees it)
PASSES = {
    "earlier": [
        ("bgp default dynamic-capability", "capability dynamic", dynamic_received),
        (
            "bgp default link-local-capability",
            "capability link-local",
            link_local_received,
        ),
        (
            "bgp default software-version-capability",
            "capability software-version",
            soft_version_received,
        ),
    ],
    "latest": [
        (
            "bgp default software-version-capability latest-encoding",
            "capability software-version latest-encoding",
            soft_version_received,
        ),
    ],
}

# the length byte of the earlier encoding (bgp_open_capability(), bgpd/bgp_open.c)
LENGTH_BYTE = {"earlier": 1, "latest": 0}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ROUTERS)
    yield tgen
    tgen.stop_topology()


def held(default, peer):
    "What peer holds under the instance's default (bgpd.h, peer_default_flag_line())."
    group, own = PEERS[peer]
    if own is not None:
        return own
    if group is not None and GROUPS[group] is not None:
        return GROUPS[group]
    return default


def line(value, name, command):
    "The line that gives name value."
    return "%sneighbor %s %s" % ("" if value else "no ", name, command)


def printed(default, command):
    """The lines of r1 the table says for command: a group and a neighbor in
    no group where its setting differs from the default, a static member
    its own setting."""
    lines = set()
    for name, value in GROUPS.items():
        if value is not None and value != default:
            lines.add(line(value, name, command))
    for peer, (group, own) in PEERS.items():
        if own is None or group in DYNAMIC:
            continue
        if group is not None or own != default:
            lines.add(line(own, address(peer), command))
    return lines


def lines_of(r1, command):
    "r1's running lines of neighbors and groups for command, stripped."
    pattern = re.compile(r"^(no )?neighbor \S+ " + re.escape(command) + "$")
    return {text.strip() for text in running_lines(r1) if pattern.match(text.strip())}


def r1_config(default, items):
    "r1's configuration of a case, in the order a read-back has."
    text = ["configure terminal", "router bgp 65001", " no bgp ebgp-requires-policy"]
    for instance_line, _, _ in items:
        text.append(" %s%s" % ("" if default else "no ", instance_line))
    for name, value in GROUPS.items():
        text.append(" neighbor %s peer-group" % name)
        text.append(" neighbor %s remote-as external" % name)
        text.append(" neighbor %s timers connect 1" % name)
        for _, command, _ in items:
            if value is not None:
                text.append(" " + line(value, name, command))
    for name in DYNAMIC:
        peer = [p for p, (group, _) in PEERS.items() if group == name][0]
        text.append(" bgp listen range %s/32 peer-group %s" % (address(peer), name))
    for peer, (group, own) in PEERS.items():
        if group in DYNAMIC:
            continue
        if group is None:
            text.append(" neighbor %s remote-as external" % address(peer))
            text.append(" neighbor %s timers connect 1" % address(peer))
        else:
            text.append(" neighbor %s peer-group %s" % (address(peer), group))
        for _, command, _ in items:
            if own is not None:
                text.append(" " + line(own, address(peer), command))
    return "\n".join(text) + "\n"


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
    "Every observer sees what its row holds, a software version in its encoding."
    soft = any(seen is soft_version_received for _, _, seen in items)
    for name in OBSERVERS:
        router = tgen.gears[name]
        want = held(default, name)
        for _, command, seen in items:
            assert seen(router) == want, "%s %s: %s holds %s, received %s" % (
                command,
                "default on" if default else "default off",
                name,
                want,
                received(router),
            )
        if not want or not soft:
            continue
        version = received(router)["softwareVersion"]["receivedSoftwareVersion"]
        length = min(len(version), SOFT_VERSION_MAX) + LENGTH_BYTE[encoding]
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
        config(
            tgen.gears[name],
            "configure terminal\n"
            "debug bgp neighbor-events\n"
            "router bgp %d\n"
            " no bgp ebgp-requires-policy\n"
            " neighbor %s remote-as 65001\n"
            " neighbor %s timers connect 1\n" % (65000 + int(name[1:]), R1, R1),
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
    if "router bgp 65001" in running_lines(r1):
        config(r1, "configure terminal\nno router bgp 65001\n")
    config(r1, r1_config(default, items))
    wait_for(new_sessions(tgen, before), "the observers found no new session")
    observed(tgen, default, items, encoding, marks)
    for _, command, _ in items:
        assert lines_of(r1, command) == printed(default, command)

    before = connections(tgen)
    marks = {name: log_length(tgen.gears[name]) for name in OBSERVERS}
    assert "[OK]" in r1.vtysh_cmd("write memory")
    r1.net.killRouterDaemons(["bgpd"])
    r1.net.startRouterDaemons(["bgpd"])
    loads_ok(tgen, ["r1"])
    wait_for(
        new_sessions(tgen, before), "the observers found no session after the restart"
    )
    observed(tgen, default, items, encoding, marks)
    for _, command, _ in items:
        assert lines_of(r1, command) == printed(default, command)


def test_a_member_s_encoding_is_what_it_holds(tgen):
    """r4's group sends the software version in the earlier encoding, r4
    itself sets the latest: r4 holds both, and the earlier one decides
    the encoding (bgp_open_capability()). An encoding that asks for r4's own setting
    of the earlier one, which it has not, would be wrong."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r4 = tgen.gears["r1"], tgen.gears["r4"]
    before = neighbor(r4, R1).get("connectionsEstablished", 0)
    at = log_length(r4)
    if "router bgp 65001" in running_lines(r1):
        config(r1, "configure terminal\nno router bgp 65001\n")
    config(
        r1,
        "configure terminal\nrouter bgp 65001\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor G peer-group\n"
        " neighbor G remote-as external\n"
        " neighbor G timers connect 1\n"
        " neighbor G capability software-version\n"
        " neighbor %s peer-group G\n"
        " neighbor %s capability software-version latest-encoding\n" % (R4, R4),
    )
    wait_for(new_session(r4, before), "r4 found no new session")
    version = received(r4)["softwareVersion"]["receivedSoftwareVersion"]
    want = min(len(version), SOFT_VERSION_MAX) + LENGTH_BYTE["earlier"]
    got = soft_version_lengths(r4, at)
    assert got and set(got) == {want}, "lengths %s, not %s" % (got, want)
