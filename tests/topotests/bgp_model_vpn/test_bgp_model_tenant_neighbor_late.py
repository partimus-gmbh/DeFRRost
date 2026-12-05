#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A passive neighbor
of a tenant with a TCP MD5 password and a TCP MSS, configured while the
VRF device of the tenant does not exist, comes up with both when the
device appears: the listener that is made then carries every per-peer
socket setting, in a bgpd --model.

r1 runs bgpd --model with the base instance (AS 65001, r2 its neighbor)
and the tenant RED (the base instance's AS) on the VRF red, which the test
makes and deletes: r1-eth1 (192.0.2.1/24) in red toward r3 (classic, AS
65003) at 192.0.2.2, which connects to r1 with the password.

- RED's passive neighbor r3 with password RED1 and TCP MSS 300 before
  red exists: no listener, no session.
- red made: the listener of red, r3's session up, and r3 sees the MSS
  (synced 300: with a TCP-MD5 key Linux sends no timestamp option, so
  nothing comes off the 300 r1 announces; without the MSS on the listener
  r3 would see about 1460).
- red deleted and made again: the same (r3, passive r1's only caller,
  finds the old session gone by its hold timer: lost_with_the_vrf()).
- red deleted, r1's bgpd restarted without it, red made: the same.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config, config_loads_ok
from tenant_lib import (
    UNLINKED,
    backend,
    established,
    instance_is,
    restart_bgpd,
    same_session,
    session,
    wait_for,
)
from tenant_neighbor_lib import (
    CE,
    R1,
    commit_base,
    commit_red,
    delete_red,
    listens,
    lost_with_the_vrf,
    make_red,
    not_established,
    start,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PASSWORD = "RED1"
MSS = 300

# r2's session to the base instance before the tenant
BEFORE = {}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 to r2 on s1, to r3 on s2."
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = start(request, {"s1": ("r1", "r2"), "s2": ("r1", "r3")})
    yield tgen
    tgen.stop_topology()


def up_with_mss(r3):
    "A check: r3's session to r1 is Established and r3 sees MSS 300."

    def check():
        return topotest.router_json_cmp(
            r3,
            "show bgp neighbors %s json" % R1,
            {R1: {"bgpState": "Established", "bgpTcpMssSynced": MSS}},
        )

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_base_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit_base(r1)
    wait_for(established(r2, R1), "r2 never reached r1")
    BEFORE.update(session(r2, R1))


def test_a_passive_neighbor_before_its_vrf(tgen):
    """r3 connects with the password; RED's passive neighbor r3 with the
    password and MSS 300, red not there: RED waits unlinked, no listener
    of red, no session."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    config(
        r3,
        "configure terminal\nrouter bgp 65003\n neighbor %s password %s\n"
        % (R1, PASSWORD),
    )
    commit_red(
        r1,
        neighbor=[
            {
                "address": CE,
                "remote-as": 65003,
                "tcp-md5-password": PASSWORD,
                "transport": {"passive-mode": True, "tcp-mss": MSS},
            }
        ],
    )
    wait_for(instance_is(r1, "red", {"vrfId": UNLINKED}), "RED waits for red")
    wait_for(listens(r1, "red", False), "RED listens without red")
    wait_for(not_established(r3, R1), "r3 reached RED without red")


def test_the_vrf_appears(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    make_red(r1, ("r1-eth1",))
    wait_for(listens(r1, "red"), "red appeared without RED's listener")
    wait_for(up_with_mss(r3), "r3 is not up with RED or sees no MSS 300", count=90)


def test_the_vrf_goes_and_comes_back(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    delete_red(r1)
    lost_with_the_vrf(r3, R1, "r3 kept its session without red")
    wait_for(listens(r1, "red", False), "RED kept its listener without red")
    make_red(r1, ("r1-eth1",))
    wait_for(listens(r1, "red"), "red came back without RED's listener")
    wait_for(up_with_mss(r3), "r3 is not up with RED or sees no MSS 300", count=90)
    wait_for(same_session(r2, R1, BEFORE), "red touched r2's session")


def test_bgpd_starts_without_the_vrf(tgen):
    """red deleted, r1's bgpd restarted: RED comes from mgmtd without its
    VRF; red made: the listener carries the password and the MSS."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    delete_red(r1)
    lost_with_the_vrf(r3, R1, "r3 kept its session without red")
    restart_bgpd(r1, peers=((r2, R1),))
    wait_for(instance_is(r1, "red", {"vrfId": UNLINKED}), "RED waits for red")
    wait_for(listens(r1, "red", False), "RED listens without red")
    make_red(r1, ("r1-eth1",))
    wait_for(listens(r1, "red"), "red appeared without RED's listener")
    wait_for(up_with_mss(r3), "r3 is not up with RED or sees no MSS 300", count=90)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
