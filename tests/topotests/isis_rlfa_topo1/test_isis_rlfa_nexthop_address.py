#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
The label of a backup path and the addresses of the next hop, on the topology
of test_isis_rlfa_topo1.py with one path from rt1 to the PQ node rt8, by rt3.

rt1 protects its route to rt2 by rt3, with the label rt3 has for rt8 and the
label rt8 has for rt2. Whether the next hop is rt3 is something rt1 knows by the
addresses in the LDP messages of rt3, while IS-IS takes the next hop from the
hellos. The one comes before the other when a daemon of rt3 is slow, here one
that is stopped. The backup path has the label as long as the route to rt8 has.
"""

import functools
import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen

from isis_rlfa_topo1.test_isis_rlfa_topo1 import build_topo

pytestmark = [pytest.mark.isisd, pytest.mark.ldpd]

RT2 = "10.0.255.2/32"
RT3 = "10.0.255.3"
RT3_OTHER = "10.0.33.3"
RT8 = "10.0.255.8/32"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), ["zebra", "isisd", "ldpd"]
        )
    tgen.start_router()

    # the way by rt3 is the shorter one
    tgen.gears["rt1"].vtysh_cmd("configure terminal\ninterface eth-rt2\nisis metric 15")
    # the adjacencies outlive the time isisd of rt3 is stopped
    for interface in ("eth-rt1", "eth-rt5"):
        tgen.gears["rt3"].vtysh_cmd(
            "configure terminal\ninterface %s\nisis hello-multiplier 100" % interface
        )
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def paths(tgen):
    """Of rt1: the next hops to rt8 and the backup next hops to rt2, each an
    address and how many labels it has."""
    rt1 = tgen.gears["rt1"]

    def of(prefix, key):
        routes = rt1.vtysh_cmd("show ip route %s json" % prefix, isjson=True)
        route = routes.get(prefix, [{}])[0]
        return [(nh.get("ip"), len(nh.get("labels", []))) for nh in route.get(key, [])]

    return {"rt8": of(RT8, "nexthops"), "backup": of(RT2, "backupNexthops")}


def expect_paths(tgen, rt8, backup, what):
    want = {"rt8": rt8, "backup": backup}
    _, result = topotest.run_and_expect(
        functools.partial(paths, tgen), want, count=60, wait=1
    )
    assert result == want, what


def signal_rt3(tgen, daemon, sig):
    return tgen.gears["rt3"].signal_locked_pidfile("/var/run/frr/%s.pid" % daemon, sig)


def test_backup_path(tgen):
    expect_paths(tgen, [(RT3, 1)], [(RT3, 2)], "no backup path by rt3")


def test_address_behind_the_next_hop(tgen):
    "IS-IS has the new address of rt3 as next hop before LDP says it."
    rt3 = tgen.gears["rt3"]
    # vtysh of rt3 would wait for the stopped daemon
    assert signal_rt3(tgen, "ldpd", signal.SIGSTOP)
    try:
        rt3.cmd_raises("ip addr add %s/32 dev eth-rt1" % RT3_OTHER)
        rt3.cmd_raises("ip addr del %s/32 dev eth-rt1" % RT3)
        expect_paths(tgen, [(RT3_OTHER, 0)], [], "the address is not said yet")
    finally:
        assert signal_rt3(tgen, "ldpd", signal.SIGCONT)
    expect_paths(
        tgen, [(RT3_OTHER, 1)], [(RT3_OTHER, 2)], "no backup path behind the address"
    )


def test_address_withdrawn(tgen):
    "LDP withdraws the address while it is the next hop of IS-IS."
    rt3 = tgen.gears["rt3"]
    assert signal_rt3(tgen, "isisd", signal.SIGSTOP)
    try:
        rt3.cmd_raises("ip addr add %s/32 dev eth-rt1" % RT3)
        rt3.cmd_raises("ip addr del %s/32 dev eth-rt1" % RT3_OTHER)
        expect_paths(
            tgen, [(RT3_OTHER, 0)], [], "the backup path keeps a label of nobody"
        )
        rt3.cmd_raises("ip addr add %s/32 dev eth-rt1" % RT3_OTHER)
        expect_paths(
            tgen,
            [(RT3_OTHER, 1)],
            [(RT3_OTHER, 2)],
            "no backup path when the address is back",
        )
    finally:
        assert signal_rt3(tgen, "isisd", signal.SIGCONT)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
