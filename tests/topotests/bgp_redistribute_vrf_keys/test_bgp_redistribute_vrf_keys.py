#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The registration of a redistribution with zebra is kept per VRF for
every kind, in a
bgpd. r1 runs zebra, staticd and bgpd with the default instance
and the VRF instances RED and BLUE.

- `redistribute table 100` (zebra's kernel-table-import of table 100 makes
  10.100.0.1/32 a route of the kind table, instance 100, in the default
  VRF): RED registers it first, then the default instance; the default
  instance gets the route that is already there. RED's removal leaves the
  default instance's registration: a route added to table 100 afterwards
  reaches the default instance.
- `redistribute table-direct 2000` in RED and BLUE: each gets
  10.254.254.1/32, removing it in RED leaves BLUE's.
- The device of VRF RED is deleted and made again (another ID) while RED
  redistributes table-direct 2000: RED has the route again, BLUE kept it.

The routes are read in r1's BGP tables, where the redistribution shows.
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import static_model
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

IMPORTED = "10.100.0.1/32"
IMPORTED_LATER = "10.100.0.2/32"
DIRECT = "10.254.254.1/32"
VRF_TABLES = {"RED": 10, "BLUE": 20}


def make_vrf(router, name):
    "The device of VRF name, up."
    router.run("ip link add {} type vrf table {}".format(name, VRF_TABLES[name]))
    router.run("ip link set {} up".format(name))


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen({"s1": ("r1",)}, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    for name in VRF_TABLES:
        make_vrf(r1, name)
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def table(vrf):
    "The show command of the IPv4 unicast table of vrf (None: the default one)."
    if vrf is None:
        return "show bgp ipv4 unicast json"
    return "show bgp vrf {} ipv4 unicast json".format(vrf)


def has(vrf, prefix, present=True, what=None):
    "Waits until r1's BGP table of vrf has prefix (present) or not."
    r1 = get_topogen().gears["r1"]
    expected = {"routes": {prefix: [{}] if present else None}}

    def check():
        return topotest.router_json_cmp(r1, table(vrf), expected)

    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, what or "{}: {} {}".format(
        vrf or "default", prefix, "missing" if present else "still there"
    )


def configure(lines):
    static_model.vtysh_cmd(get_topogen().gears["r1"], "configure terminal\n" + lines)


def redistribute(vrf, kind, table, present=True):
    """Gives (present) or removes r1's `redistribute KIND TABLE` in the IPv4
    unicast family of the instance of vrf (None: the default one). kind is
    table or table-direct."""
    r1 = get_topogen().gears["r1"]
    l3vpn = vrf or "default"
    leaf = "redistribute-" + kind
    if present:
        edit_ok(
            r1,
            "merge",
            "/frr-services:services",
            {
                "frr-services:services": {
                    "l3vpn": [
                        {
                            "name": l3vpn,
                            "frr-bgp:bgp": {
                                "address-family": {
                                    "ipv4-unicast": {leaf: [{"table-id": table}]}
                                }
                            },
                        }
                    ]
                }
            },
        )
    else:
        edit_ok(
            r1,
            "delete",
            "/frr-services:services/l3vpn[name='{}']/frr-bgp:bgp/address-family"
            "/ipv4-unicast/{}[table-id='{}']".format(l3vpn, leaf, table),
        )


def test_routes_in_zebra():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def check():
        return topotest.router_json_cmp(
            r1,
            "show ip route {} json".format(IMPORTED),
            {IMPORTED: [{"protocol": "table"}]},
        )

    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "zebra did not import {} from table 100".format(IMPORTED)


def test_second_registration_of_a_number_gets_the_routes():
    """RED registers table 100 first: the default instance's registration
    of the same number is its own and walks the default VRF's table."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    redistribute("RED", "table", 100)
    redistribute(None, "table", 100)
    has(None, IMPORTED, what="the default instance has not the route of table 100")
    has("RED", IMPORTED, present=False)


def test_removal_in_one_vrf_leaves_the_other():
    """RED's removal takes RED's registration only: a route that comes to
    table 100 afterwards reaches the default instance."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    redistribute("RED", "table", 100, present=False)
    configure("ip route {} lo table 100\n".format(IMPORTED_LATER))
    has(
        None,
        IMPORTED_LATER,
        what="the default instance lost its registration with RED's removal",
    )
    has(None, IMPORTED)

    redistribute(None, "table", 100, present=False)
    has(None, IMPORTED, present=False)
    has(None, IMPORTED_LATER, present=False)


def test_table_direct_in_two_vrfs():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for vrf in ("RED", "BLUE"):
        redistribute(vrf, "table-direct", 2000)
    has("RED", DIRECT)
    has("BLUE", DIRECT)

    redistribute("RED", "table-direct", 2000, present=False)
    has("RED", DIRECT, present=False)
    has("BLUE", DIRECT)


def test_vrf_device_made_again_with_another_id():
    """RED redistributes table-direct 2000 while its device goes and comes
    back with another ID: RED registers again under the new ID."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    redistribute("RED", "table-direct", 2000)
    has("RED", DIRECT)

    def vrf_id():
        "zebra's ID of VRF RED (`show vrf`: vrf RED id N table T), None inactive"
        found = re.search(r"^vrf RED id (\d+)", r1.vtysh_cmd("show vrf"), re.M)
        return int(found.group(1)) if found else None

    before = vrf_id()
    assert before is not None, "RED has no ID in zebra"
    r1.run("ip link del RED")

    def gone():
        return None if vrf_id() is None else "RED is still active"

    # the VRF goes in zebra and bgpd: RED's routes go with it
    _, result = topotest.run_and_expect(gone, None, count=30, wait=1)
    assert result is None, "zebra still has the device of RED"
    has("RED", DIRECT, present=False)

    # a new device gets a new interface index, the VRF's ID
    make_vrf(r1, "RED")

    def back():
        got = vrf_id()
        if got is None:
            return "RED is not active"
        return None if got != before else "RED has its old ID {}".format(got)

    _, result = topotest.run_and_expect(back, None, count=30, wait=1)
    assert result is None, "RED did not come back with another ID"

    has("RED", DIRECT, what="RED did not register table-direct 2000 under its new ID")
    has("BLUE", DIRECT)

    redistribute("RED", "table-direct", 2000, present=False)
    redistribute("BLUE", "table-direct", 2000, present=False)
    has("RED", DIRECT, present=False)
    has("BLUE", DIRECT, present=False)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
