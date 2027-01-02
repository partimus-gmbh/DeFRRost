#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_evpn_remote_end_tenant_moves.py
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The bridge domain bd100 of pe1 goes from one tenant to another one and back, its
SVI in front of the commit or behind it. In between the SVI is in the VRF of
another tenant and nothing of bd100 is told. pe4 hears each route of bd100 go
once and come once, however many steps pe1 took. The segment of pe1 is the
node's: its Ethernet Segment route does not move, no peer elects anew.
"""

import functools
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from remote_end_common import (
    COMPLETE,
    SVI,
    begin,
    complete,
    expect,
    keeps,
    start,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

TENANT = "/frr-services:services/vpls[name='bd100']/vrf"
# the RD of pe1's bd100, and a route with an update's "withdrawn" or without
RD = "10.0.0.1:100"
UPDATE = re.compile(
    r"10\.0\.0\.1\(pe1\) rcvd (?:UPDATE about )?RD (\S+) (\[\d\]:\S+)(.*)$"
)
# in the route of a host's address
HOST = "]:[32]:[10.10."
ROUNDS = 5


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    yield from start(request.module, svi_of_its_own=True)


@pytest.fixture(scope="module", name="tenants")
def fixture_tenants(tgen):
    "T2 beside T1, and pe4 writes down what it hears"
    begin()
    pe1 = tgen.gears["pe1"]
    pe1.cmd_raises("ip link add t2 type vrf table 1002")
    pe1.cmd_raises("ip link set t2 up")
    edit_ok(
        pe1,
        "merge",
        "/frr-vrf:vrf[name='T2']",
        {"frr-vrf:vrf": [{"name": "T2", "type": "tenant", "linux-vrf": "t2"}]},
    )
    tgen.gears["pe4"].vtysh_cmd("debug bgp updates in")
    return pe1


def heard(pe4, since):
    """{(RD, route): [withdrawals, announcements]} of pe1 in pe4's log behind since. An
    update that says what pe4 has is none of the two, its route is there with it."""
    path = os.path.join(pe4.logdir, pe4.name, "bgpd.log")
    routes = {}
    with open(path, "rb") as log:
        log.seek(since)
        for line in log.read().decode(errors="replace").splitlines():
            found = UPDATE.search(line)
            # bgpd names one that overtakes its withdrawal in a line more
            if found and not line.endswith("flapped quicker than processing"):
                rd, route, rest = found.groups()
                seen = routes.setdefault((rd, route), [0, 0])
                if not rest.endswith("duplicate ignored"):
                    seen[0 if rest.endswith("withdrawn") else 1] += 1
    return routes


def move(pe1, order, vrf):
    def device():
        pe1.cmd_raises("ip link set %s master %s" % (SVI["pe1"], vrf))

    def commit():
        edit_ok(pe1, "replace", TENANT, {"frr-services:vrf": vrf.upper()})

    for step in (device, commit) if order == "device" else (commit, device):
        step()


@pytest.mark.parametrize("order", ["device", "commit"])
def test_peer_hears_one_move(tgen, tenants, order):
    """bd100 goes to T2 and back, five times: at each move pe4 loses each of its
    routes once and gets it once, and hears nothing of the segment's route. A route
    that is back before pe1 has sent its withdrawal is not told, or as a duplicate."""
    pe4 = tgen.gears["pe4"]
    size = functools.partial(
        os.path.getsize, os.path.join(pe4.logdir, pe4.name, "bgpd.log")
    )
    wrong = []
    for look in range(2 * ROUNDS):
        vrf = "t1" if look % 2 else "t2"
        since = size()
        move(tenants, order, vrf)

        def back():
            "What pe4 has lost it has again"
            told = [
                seen
                for (rd, route), seen in heard(pe4, since).items()
                if rd == RD and HOST not in route
            ]
            return bool(told) and all(lost <= got for lost, got in told)

        expect(back, True, "move %d, bd100 of pe1 in %s at pe4" % (look, vrf))
        topotest.sleep(2, "a second end would be heard")
        for (rd, route), seen in heard(pe4, since).items():
            # the address of a host goes with the neighbor, which the host has to bring back
            told = max(seen) <= 1 if HOST in route else seen in ([0, 0], [1, 1])
            if route.startswith("[4]") or (rd == RD and not told):
                wrong.append((look, vrf, rd, route, seen))
    assert not wrong, "(move, VRF, RD, route, [withdrawn, announced]): %s" % wrong
    expect(complete, COMPLETE, "all of pe1's state in T1 again")
    keeps(complete, COMPLETE, "all of pe1's state in T1 again")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
