#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
keepalived beside a group of /vrrp, with VRRP version 2 and 3, IPv6, and IPv4 over IPv6: each
side is the master, gives the role up and gets it back. A host asks all the time: no address
has two holders but for the moment of a handover, and the MAC is the virtual one on both
sides.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../vrrp_group"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.keepalived import Instance, Keepalived, vrrp_mac

from keepalived_group_common import (
    CASES,
    HIGHER,
    KINDS,
    LOWER,
    Speaker,
    begin,
    end,
    families,
    frr,
    keepalived,
    nobody_is_left,
    one_speaks,
    roles,
    targets,
)
from gateway_watch import SenderWatch
from vrrp_group_common import LINKS, device, macvlans, plain_ip

# numbers is a fixture
from vrrp_group_config import (  # pylint: disable=W0611
    HANDOVER,
    configure,
    group,
    is_not_all,
    measured,
    node_of,
    numbers,
    one_holder,
    target,
    until,
    watch,
)

pytestmark = [pytest.mark.vrrpd]


def setup_module(mod):
    begin(mod)


def teardown_module(mod):
    end()


@pytest.fixture(autouse=True)
def nobody():
    "Each case begins and ends without a virtual router."
    yield
    nobody_is_left()


@pytest.mark.parametrize("case", CASES)
def test_frr_is_master(case):
    "keepalived behind it takes over when the group is disabled, and gives the role back."
    interval = max(CASES[case][2], 10)
    keepalived(case, interval, LOWER)
    frr(case, interval)
    roles(case, "master", "BACKUP")
    one_speaks(case, "r1")
    wanted = targets(case)
    r1, r2 = node_of("r1"), node_of("r2")
    macs = [t.mac for t in wanted]
    devs = {r1: device(r1, "plain"), r2: device(r2, "plain")}
    with SenderWatch(devs, macs) as own, watch(KINDS, wanted) as seen:
        frr(case, interval, admin_state="disable")
        for link in KINDS:
            Speaker.one.wait_state(link, "MASTER")
        frr(case, interval)
        roles(case, "master", "BACKUP")
    one_holder(seen, "%s, frr leaves and comes" % case)
    # keepalived's device stays up on a backup, and the kernel reports there up to a second
    # later that the addresses have left their groups
    assert own.senders(macs[0], reports=False) == ["r1", "r2", "r1"]


@pytest.mark.parametrize("case", CASES)
def test_keepalived_is_master(case):
    "FRR behind it takes over when keepalived stops, and gives the role back."
    interval = max(CASES[case][2], 10)
    frr(case, interval)
    keepalived(case, interval, HIGHER)
    roles(case, "backup", "MASTER")
    one_speaks(case, "r2")
    wanted = targets(case)
    with watch(KINDS, wanted) as seen:
        Speaker.one.stop()
        until(is_not_all, node_of("r1"), KINDS, "master", "serving", families(case))
        Speaker.one.start()
        roles(case, "backup", "MASTER")
    one_holder(seen, "%s, keepalived leaves and comes" % case)


@pytest.mark.parametrize("case", CASES)
def test_priorities_change(case):
    "Nobody stops: the priority of keepalived goes over FRR's and below it again."
    interval = max(CASES[case][2], 10)
    frr(case, interval)
    keepalived(case, interval, LOWER)
    roles(case, "master", "BACKUP")
    wanted = targets(case)
    with watch(KINDS, wanted) as seen:
        # FRR is the one that changes: a reload of keepalived is not its election alone
        frr(case, interval, priority=LOWER - 50)
        roles(case, "backup", "MASTER")
        frr(case, interval)
        roles(case, "master", "BACKUP")
    one_holder(seen, "%s, priorities" % case)


def _r1_goes_and_comes(better, step):
    "One goodbye and one way back of r1: (the longest time with two holders, lost) in ms."
    spec = LINKS["plain"]
    vip = plain_ip(spec.vip4)
    ask = target("plain", vip, vrrp_mac(spec.number, 4))
    with watch(("plain",), [ask], step=step) as seen:
        better(False)
        better(True)
    assert seen.macs(vip) == [ask.mac]
    return seen.together_ms(vip), seen.lost_ms(vip)


@pytest.mark.parametrize("other", ["frr", "keepalived"])
@pytest.mark.parametrize("better", ["frr", "keepalived"])
def test_moment_of_a_handover(better, other):
    """The better router comes back while the other one serves. RFC 9568 has it send an
    advertisement and become the active one behind that (6.4.2), and the other one goes when
    it hears it (6.4.3). Nobody waits for the other, so both can answer for the time that
    the other one takes to go. FRR opens its device in front of its first advertisement,
    which adds the time between the two. HANDOVER is the bound for both together."""
    r1, r2, spec = node_of("r1"), node_of("r2"), LINKS["plain"]
    second = Keepalived(r1, "better")

    def keepalived_at(node, priority):
        return Instance(
            name="plain",
            interface=device(node, "plain"),
            vrid=spec.number,
            priority=priority,
            advert_int=0.1,
            vips=[spec.vip4],
            use_vmac="ka0",
        )

    def group_at(node, **leaves):
        configure(node, [group(node, "plain", ipv6=False, **leaves)])

    def r2_serves():
        if other == "frr":
            until(is_not_all, r2, ("plain",), "master", "serving", ("ipv4",))
        else:
            Speaker.one.wait_state("plain", "MASTER")

    def r2_is_behind():
        if other == "frr":
            until(is_not_all, r2, ("plain",), "backup", "held", ("ipv4",))
        else:
            Speaker.one.wait_state("plain", "BACKUP")

    def r1_is(there):
        if better == "frr":
            group_at(r1, admin_state="enable" if there else "disable")
        elif there:
            second.start([keepalived_at(r1, 200)])
        else:
            second.stop()
        if there:
            r2_is_behind()
        else:
            r2_serves()

    try:
        if other == "frr":
            group_at(r2)
        else:
            Speaker.one.start([keepalived_at(r2, 100)])
        r2_serves()
        r1_is(True)
        found = [_r1_goes_and_comes(r1_is, 0.002) for _ in range(5)]
    finally:
        second.stop()
        configure(r2, [])
    measured("handover: %s comes back to %s: %s", better, other, found)
    assert max(both for both, _ in found) <= HANDOVER, found


@pytest.mark.parametrize("case", CASES)
def test_kill_of_keepalived(case):
    """No goodbye: FRR takes over after three intervals and the skew time. The addresses of
    the killed one stay on its devices, so this counts FRR's role and no answers."""
    interval = max(CASES[case][2], 10)
    keepalived(case, interval, HIGHER)
    frr(case, interval)
    roles(case, "backup", "MASTER")
    Speaker.one.kill()
    until(is_not_all, node_of("r1"), KINDS, "master", "serving", families(case))
    for dev in macvlans(node_of("r2")):
        node_of("r2").cmd_raises("ip link del %s" % dev)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
