#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A segment with peers of both address families, which the kernel takes in no group.
See l2_nhg_common.py for the topology. pe3 has an IPv6 VTEP address here, the
others have IPv4 ones.

es1's group keeps those of its members that are still peers. A peer that has left
es1 is in it no more, also when the kernel has refused the change: pe2 stays a peer
of es2, so its next hop stays in the kernel.
"""

import errno
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config_loads_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from l2_nhg_common import (  # noqa: E402
    H1,
    H2,
    LO,
    ROUTERS,
    carrier,
    expect,
    expect_reached,
    kernel_peers,
    reach,
    rest,
    run,
    segment_is,
    start,
    stays,
    zebra_peers,
    zebra_segment,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

PE3 = "2001:db8::3"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(request.module, "own", local={"pe3": PE3})
    run(tgen.gears["pe3"], "ip addr add %s/128 dev lo nodad" % PE3)
    for name in ("leaf", "pe1", "pe2"):
        router = tgen.gears[name]
        device = "%s-eth0" % name
        run(router, "ip route add %s/128 dev %s" % (PE3, device))
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def leaf(tgen):
    "leaf at rest, then pe3 joins es1."
    rest(tgen)
    leaf = tgen.gears["leaf"]
    carrier(tgen.gears["pe3"], "es1", True)
    known(leaf, LO["pe1"], LO["pe2"], PE3)
    return leaf


def known(leaf, *vteps):
    "zebra has these peers of es1."

    def check():
        got = zebra_peers(leaf, "es1")
        return None if got == sorted(vteps) else "zebra has %s" % got

    expect(check, "the peers of es1 at zebra")


def test_the_configuration_loads(tgen):
    "Every router takes its configuration."
    for name in ROUTERS:
        config_loads_ok(tgen.gears[name])


def test_a_peer_of_the_other_family_comes(leaf):
    "pe3 joins es1: the group keeps pe1 and pe2, and frames go to them."

    def check():
        there = kernel_peers(leaf, "es1")
        if there == [LO["pe1"], LO["pe2"]]:
            return None
        return "the kernel's group has %s" % there

    stays(check, "es1's group")
    reach(leaf, H1, "pe1", "pe2")
    expect(segment_is(leaf, "es2", "pe1", "pe2"), "es2 is as it was")


def test_the_refusal_is_shown(leaf):
    """The show of es1 says that the kernel has kept the older members, and why. The
    next hop to pe3 stands, and no group has it."""

    def check():
        state = zebra_segment(leaf, "es1").get("nexthopGroupState", {})
        if (state.get("state"), state.get("errno")) == ("kept", errno.EINVAL):
            return None
        return "zebra shows %s" % state

    expect(check, "the state of es1's group", 15)
    state = zebra_segment(leaf, "es2")["nexthopGroupState"]
    assert state["state"] == "stands" and "errno" not in state, state

    def next_hops_shown():
        shown = {
            nh["vtep"]: (nh["nexthopState"]["state"], nh["installed"], nh["namedBy"])
            for nh in leaf.vtysh_cmd("show evpn l2-nh json", isjson=True)
        }
        want = {
            LO["pe1"]: ("stands", True, 2),
            LO["pe2"]: ("stands", True, 2),
            PE3: ("stands", True, 0),
        }
        return None if shown == want else "zebra shows %s" % shown

    expect(next_hops_shown, "the next hops", 15)


def test_a_peer_goes_from_a_refused_group(tgen, leaf):
    "pe2 leaves es1 and stays in es2: no frame for H1 goes to pe2 any more."
    carrier(tgen.gears["pe2"], "es1", False)
    known(leaf, LO["pe1"], PE3)

    def check():
        there = kernel_peers(leaf, "es1")
        return None if there == [LO["pe1"]] else "the kernel's group has %s" % there

    expect_reached(check, "es1's group has pe1 alone", leaf, H1, "pe1", count=15)
    reach(leaf, H2, "pe1", "pe2")
