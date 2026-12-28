#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Very many hosts in one of two VLANs that move away: how long it takes until they
ended, and that zebra does not stop for it. The numbers are in the log and in
many-hosts.txt of the log directory.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import json
import re
import time

import hosts_cases as cases
from downstream import ES_PORT, run
from hosts_drivers import BOTH, ByHand, Configured, batch_file
from hosts_lab import hosts, says_to, shown
from lib import topotest
from mode_lab import LO, lab, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


# CPU time in milliseconds: of one turn that ends hosts, and of any one event of zebra's
# main thread, which a walk over all of 100,000 hosts does not keep.
A_TURN = 20
ANY_EVENT = 100


@pytest.fixture(name="quiet")
def fixture_quiet(tgen):
    "A line in the log for each host is most of the time else."
    for name in ("leaf1", "leaf2", "leaf3"):
        for what in (
            "zebra evpn mh es",
            "zebra evpn mh mac",
            "bgp evpn mh route",
            "bgp zebra",
        ):
            tgen.gears[name].vtysh_cmd("no debug " + what)
        run(tgen.gears[name], "ip link set br0 type bridge ageing_time 100000")


def many(count):
    return [
        (10, "00:00:5e:%02x:%02x:%02x" % (3 + (n >> 16), n >> 8 & 255, n & 255))
        for n in range(count)
    ]


def hosts_in_zebra(leaf, vlan):
    out = leaf.vtysh_cmd("show evpn vni %d json" % vlan, isjson=True)
    return out.get("numMacs", 0)


def routes_from(tgen, name):
    out = tgen.gears["leaf3"].vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    return out["peers"][LO[name]]["pfxRcd"]


def rows_at(leaf, vlan):
    out = leaf.cmd_raises(
        "bridge fdb show br br0 brport %s vlan %d | wc -l" % (ES_PORT, vlan)
    )
    return int(out)


def events(leaf):
    "{event: (CPU ms, longest CPU ms, longest ms)} of zebra's main thread."
    found = {}
    pattern = re.compile(r"^ *\d+ +([\d.]+) +\d+ +\d+ +(\d+) +\d+ +(\d+) .* (\S+)$")
    main = False
    for line in leaf.cmd_raises("vtysh -d zebra -c 'show event cpu'").splitlines():
        if line.startswith("Showing statistics for pthread"):
            main = line.endswith(" default")
        match = pattern.match(line)
        if main and match and match[4] != "TOTAL":
            found[match[4]] = (
                float(match[1]),
                int(match[2]) / 1000,
                int(match[3]) / 1000,
            )
    return found


def many_hosts(tgen, driver, count):
    """VLAN 10 moves to leaf2 with count hosts behind leaf1, VLAN 11 stays with its
    few. Returns the events of zebra at leaf1."""
    leaf1 = tgen.gears["leaf1"]
    few = hosts(11)
    cases.start(tgen, driver, "single-active")
    empty, base = rows_at(leaf1, 10), routes_from(tgen, "leaf1")
    says_to(tgen, "leaf1", *few)
    leaf1.cmd_raises("bridge -batch " + batch_file(leaf1, "replace", many(count)))
    within(
        120,
        lambda: None
        if routes_from(tgen, "leaf1") >= base + count + len(few)
        else "not all",
        "leaf3 has the routes",
        wait=1,
    )
    run(leaf1, "vtysh -d zebra -c 'clear event cpu'")
    began = time.monotonic()
    driver.lowest(10)
    took = {"commit": time.monotonic() - began}
    open_ends = {
        "report": lambda: not driver.TELLS or shown(leaf1, 10) == "gone",
        "zebra": lambda: hosts_in_zebra(leaf1, 10) < count / 100,
        "rows": lambda: rows_at(leaf1, 10) <= empty,
        "routes": lambda: routes_from(tgen, "leaf1") <= base + len(few),
    }

    def check():
        for what in list(open_ends):
            if open_ends[what]():
                took[what] = time.monotonic() - began
                del open_ends[what]
        return "still open: %s" % sorted(open_ends) if open_ends else None

    within(60, check, "%d hosts end" % count, wait=0.05)
    ran = events(leaf1)
    longest = max(ran, key=lambda name: ran[name][1])
    text = (
        "%s, %d hosts: %s; CPU %.0f ms, longest event %.1f ms, %.1f with waits (%s), "
        "longest turn %.1f ms"
    ) % (
        type(driver).__name__,
        count,
        json.dumps({k: round(v, 2) for k, v in took.items()}),
        sum(cpu for cpu, _, _ in ran.values()),
        ran[longest][1],
        ran[longest][2],
        longest,
        ran.get("hosts_turn", (0, 0, 0))[1],
    )
    topotest.logger.info(text)
    with open(
        os.path.join(tgen.logdir, "many-hosts.txt"), "a", encoding="utf-8"
    ) as out:
        out.write(text + "\n")
    assert cases.live_at(tgen, "leaf1", few)() is None, "VLAN 11 did not move"
    return ran


def ends(tgen, driver):
    for name in BOTH:
        run(
            tgen.gears[name], "bridge fdb flush dev %s vlan 10 master dynamic" % ES_PORT
        )
    cases.clean_up(tgen, driver)


@pytest.mark.parametrize("count", (10000, 100000))
def test_many_hosts_by_hand(tgen, quiet, count):
    "The rows are deleted one by one, zebra hears of each from the kernel."
    driver = ByHand(tgen)
    try:
        many_hosts(tgen, driver, count)
    finally:
        ends(tgen, driver)


@pytest.mark.parametrize("count", (10000, 100000))
def test_many_hosts(tgen, quiet, count):
    driver = Configured(tgen)
    try:
        ran = many_hosts(tgen, driver, count)
        assert ran["hosts_turn"][1] < A_TURN
        assert max(longest for _, longest, _ in ran.values()) < ANY_EVENT
    finally:
        ends(tgen, driver)
