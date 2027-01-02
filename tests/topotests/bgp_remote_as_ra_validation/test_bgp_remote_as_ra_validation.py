#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2025 by
# Rajasekar Raja <rajasekarr@nvidia.com>
#

import os
import sys
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_refused, edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bgpd,
]


BGP = vrf_xpath("default", "/frr-bgp:bgp")


def setup_module(mod):
    topodef = {"s1": ("r1",)}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for router in router_list.values():
        router.load_frr_config(daemons=["zebra", ("bgpd", "--model")])

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_peer_group_remote_as_ra_validation():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Verify interface configuration shows BGP RA
    def _check_interface_bgp_ra(expected_value):
        output = r1.vtysh_cmd("show interface r1-eth0 json", isjson=True)
        bgpRAConfigured = output["r1-eth0"]["bgpRAConfigured"]
        return bgpRAConfigured is expected_value

    def _wait_for_bgp_ra(expected_value):
        test_func = functools.partial(_check_interface_bgp_ra, expected_value)
        _, result = topotest.run_and_expect(test_func, True, count=30, wait=1)
        assert result is True, "Interface r1-eth0 should have BGP RA configured: %s" % (
            expected_value
        )

    group = BGP + "/group[name='TEST_PG']"
    member = BGP + "/interface-neighbor[interface='r1-eth0']"
    remote_as = (
        "merge",
        group,
        {"frr-bgp:group": [{"name": "TEST_PG", "remote-as": "external"}]},
    )
    joined = (
        "merge",
        member,
        {"frr-bgp:interface-neighbor": [{"interface": "r1-eth0", "group": "TEST_PG"}]},
    )

    # The remote-as of the group makes the member a neighbor
    edits_ok(r1, [remote_as, joined])
    _wait_for_bgp_ra(True)

    # It stays while the member has none of its own
    edit_refused(
        r1,
        "delete",
        group + "/remote-as",
        None,
        "remote-as: neither the neighbor nor its group TEST_PG sets it",
        BGP,
    )
    _wait_for_bgp_ra(True)

    # Without the member the interface has no BGP RA
    edits_ok(r1, [("delete", member, None), ("delete", group + "/remote-as", None)])
    _wait_for_bgp_ra(False)

    # Both again
    edits_ok(r1, [remote_as, joined])
    _wait_for_bgp_ra(True)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
