#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The groups of pe1's segments after its zebra was killed and started again. See
l2_nhg_common.py for the topology.

The kernel still has the groups of the zebra before. The new zebra reads their
numbers and sweeps what is left of them, at once or, with a graceful restart, after
bgpd has told the peers again. pe1's own segments come from its configuration, and
nothing makes that wait until zebra has read the kernel's next hops. zebra reads the
interfaces before them, so it is asked with the few of the topology and with many
more. The log tells whether a segment has an old zebra's number before the sweep.

Each segment has a group of its own with its own peers, also one that comes later,
and keeps it over the sweep. Frames follow it when pe1's own port is down.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config_loads_ok
from lib.topolog import logger

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from l2_nhg_common import (  # noqa: E402
    COUNT,
    H1,
    H2,
    H3,
    LO,
    ROUTERS,
    carrier,
    delete_next_hop,
    expect,
    expect_reached,
    kernel_peers,
    kernel_row,
    kill,
    known_at_both,
    load_classic,
    next_hops,
    number_of,
    rest,
    rests,
    run,
    segment_is,
    speak,
    start,
    start_daemon,
    zebra_peers,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# the seconds after which a graceful restart's sweep runs
GRACE = 30
# interfaces zebra has to read before it reads the next hops
MANY = 2000


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(request.module, "own")
    yield tgen
    tgen.stop_topology()


def log_of(pe1):
    "zebra's log."
    path = os.path.join(pe1.gearlogdir, "zebra.log")
    with open(path, encoding="utf-8", errors="replace") as log:
        return log.read()


def has_peers(pe1, count=60):
    "pe1's zebra has pe2 as the peer of its segments."

    def check():
        known = {s: zebra_peers(pe1, s) for s in ("es1", "es2")}
        if known == {"es1": [LO["pe2"]], "es2": [LO["pe2"]]}:
            return None
        return "pe1 has %s" % known

    expect(check, "the peers of pe1's segments", count)


def groups(pe1, segments):
    "The numbers of the segments' groups and their members in the kernel."
    return {s: (number_of(pe1, s), kernel_peers(pe1, s)) for s in segments}


@pytest.fixture
def pe1(tgen):
    "pe1 with a zebra that found no next hop of a zebra before it."
    rest(tgen)
    router = tgen.gears["pe1"]
    kill(router, "zebra")
    left = [i for i, n in next_hops(router).items() if "fdb" in n or i > COUNT]
    router.cmd("; ".join("ip nexthop del id %d" % i for i in left))
    start_daemon(router, "zebra")
    load_classic(router)
    has_peers(router)

    def whole():
        got = groups(router, ("es1", "es2"))
        return None if [v[1] for v in got.values()] == [[LO["pe2"]]] * 2 else got

    expect(whole, "pe1's groups")
    return router


def restart(pe1, graceful):
    "pe1's zebra is killed and starts. Gives how much of the log is older."
    before = len(log_of(pe1))
    kill(pe1, "zebra")
    start_daemon(pe1, "zebra", "-K%d" % GRACE if graceful else "")
    load_classic(pe1)
    has_peers(pe1)
    return before


@pytest.fixture(params=[0, MANY], ids=["few-interfaces", "many-interfaces"])
def crowd(pe1, request):
    "So many more interfaces of pe1, each with an address."
    path = os.path.join(pe1.gearlogdir, "crowd")
    lines = []
    for i in range(request.param):
        lines.append("link add crowd%d type dummy" % i)
        address = "198.18.%d.%d/32" % (i // 250, i % 250 + 1)
        lines.append("addr add %s dev crowd%d" % (address, i))
    with open(path, "w", encoding="utf-8") as batch:
        batch.write("\n".join(lines) + "\n")
    run(pe1, "ip -batch %s" % path)
    yield request.param
    with open(path, "w", encoding="utf-8") as batch:
        batch.writelines("link del crowd%d\n" % i for i in range(request.param))
    run(pe1, "ip -batch %s" % path)


def test_the_configuration_loads(tgen):
    "Every router takes its configuration."
    for name in ROUTERS:
        config_loads_ok(tgen.gears[name])


@pytest.mark.parametrize("graceful", [False, True], ids=["at-once", "graceful"])
@pytest.mark.usefixtures("crowd")
def test_each_segment_has_its_group(tgen, pe1, graceful):
    "pe1's zebra starts again, then es3 starts at pe3."
    pe3 = tgen.gears["pe3"]
    old = {number_of(pe1, segment) for segment in ("es1", "es2")}
    before = restart(pe1, graceful)
    new = {number_of(pe1, segment) for segment in ("es1", "es2")}
    order = "%s numbers" % ("old" if new & old else "new")
    logger.info("pe1's segments start with %s: %s after %s", order, new, old)

    def own(*segments):
        want = {"es1": [LO["pe2"]], "es2": [LO["pe2"]], "es3": [LO["pe3"]]}

        def check():
            got = groups(pe1, segments)
            right = all(got[s][1] == want[s] for s in segments)
            if right and len({v[0] for v in got.values()}) == len(segments):
                return None
            return "numbers and members of the groups: %s" % got

        return check

    # the rows of both hosts point to the groups
    for segment, mac in (("es1", H1), ("es2", H2)):
        both = known_at_both(pe1, tgen.gears["pe2"], segment)
        expect(both, "%s at pe1 and pe2" % mac)
        carrier(pe1, segment, False)
        what = "%s behind pe2" % mac
        expect_reached(segment_is(pe1, segment, "pe2"), what, pe1, mac, "pe2")

    def swept():
        log = log_of(pe1)[before:]
        return None if "Sweeping the RIB" in log else "it has not run"

    expect(swept, "the sweep", GRACE + 30)
    for mac in (H1, H2):
        what = "the groups after the sweep (%s)" % order
        expect_reached(rests(own("es1", "es2")), what, pe1, mac, "pe2", count=10)

    carrier(pe3, "es3", True)
    try:

        def there():
            speak(pe3, "es3", H3)
            if not zebra_peers(pe1, "es3"):
                return "pe1 has no peer of es3"
            # what H3 says while the port comes up is lost
            return None if kernel_row(pe1, H3) else "pe1 has no row of H3"

        expect(there, "es3 at pe1")
        for mac, name in ((H2, "pe2"), (H1, "pe2"), (H3, "pe3")):
            what = "with es3 (%s)" % order
            all_three = own("es1", "es2", "es3")
            expect_reached(all_three, what, pe1, mac, name, count=10)
    finally:
        carrier(pe3, "es3", False)


def test_another_programs_next_hops_stay(tgen, pe1):
    """Another program has next hops whose numbers have their low bits in common with
    those of the groups of the zebra before. Those groups end behind a graceful start,
    when zebra has new ones already. The next hops that it makes after that leave the
    other program's alone."""
    pe2, pe3 = tgen.gears["pe2"], tgen.gears["pe3"]
    other = "192.0.2.99"
    before = len(log_of(pe1))
    kill(pe1, "zebra")
    there = next_hops(pe1)
    kind = min(i for i, n in there.items() if "fdb" in n and "gateway" in n) & ~COUNT
    numbers = [kind | i for i in range(1, 25) if kind | i not in there]
    run(pe1, *("ip nexthop add id %d via %s fdb" % (i, other) for i in numbers))
    try:
        start_daemon(pe1, "zebra", "-K%d" % GRACE)
        load_classic(pe1)
        has_peers(pe1)

        def swept():
            log = log_of(pe1)[before:]
            return None if "Sweeping the RIB" in log else "it has not run"

        expect(swept, "the sweep", GRACE + 30)
        carrier(pe3, "es3", True)

        def whole(peers):
            def check():
                known = {s: zebra_peers(pe1, s) for s in peers}
                has = {s: kernel_peers(pe1, s) for s in peers if peers[s]}
                want = {s: v for s, v in peers.items() if v}
                if known == peers and has == want:
                    return None
                return "peers %s, in the kernel %s" % (known, has)

            return check

        es3 = {"es3": [LO["pe3"]]}
        expect(whole(es3), "es3 at pe1", 60)
        for segment in ("es1", "es2"):
            carrier(pe2, segment, False)
        expect(whole({"es1": [], "es2": [], **es3}), "pe2 has left", 60)
        for segment in ("es1", "es2"):
            carrier(pe2, segment, True)
        back = {"es1": [LO["pe2"]], "es2": [LO["pe2"]], **es3}
        expect(whole(back), "pe2 is back", 60)
        there = next_hops(pe1)
        lost = [i for i in numbers if there.get(i, {}).get("gateway") != other]
        assert not lost, "the other program has lost %s of %s" % (lost, there)
    finally:
        carrier(pe3, "es3", False)
        for segment in ("es1", "es2"):
            carrier(pe2, segment, True)
        delete_next_hop(pe1, *(i for i in numbers if i in next_hops(pe1)))


def test_a_number_of_the_zebra_before_is_no_place_for_others(tgen, pe1):
    """A limit the manual names. While a graceful start waits for its sweep, another
    program writes at the number of a next hop that the zebra before had: the sweep
    takes it away. A free number of zebra's range and one out of it stay."""
    other, first = "192.0.2.99", 1 << 28
    before = len(log_of(pe1))

    def swept():
        log = log_of(pe1)[before:]
        return None if "Sweeping the RIB" in log else "it has not run"

    there = next_hops(pe1)
    old, free = [first + i for i in range(100, 132) if first + i not in there][:2]
    beside = 4000000000
    kill(pe1, "zebra")
    run(pe1, "ip nexthop add id %d via 10.0.0.2 fdb proto zebra" % old)
    try:
        start_daemon(pe1, "zebra", "-K%d" % GRACE)
        load_classic(pe1)
        # bgpd is asked for its routes behind the read of the kernel's next hops
        has_peers(pe1)
        for number in (old, free, beside):
            run(pe1, "ip nexthop replace id %d via %s fdb" % (number, other))
        there = next_hops(pe1)
        wrote = [there.get(n, {}).get("gateway") for n in (old, free, beside)]
        assert wrote == [other] * 3, "the other program has written: %s" % wrote
        assert swept(), "the sweep was over before the other program wrote"
        expect(swept, "the sweep", GRACE + 30)

        def left():
            there = next_hops(pe1)
            got = [n for n in (old, free, beside) if n in there]
            return None if got == [free, beside] else "of the numbers %s are left" % got

        expect(rests(left), "what the other program has behind the sweep")
    finally:
        delete_next_hop(pe1, *(n for n in (old, free, beside) if n in next_hops(pe1)))
