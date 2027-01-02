#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_zebra_inactive_vrf_and_ip_import_tables.py
#
# Copyright (c) 2026 by
# VyOS, Kyrylo Yatsenko
#

"""
test_zebra_inactive_vrf_and_ip_import_tables.py: test crash that happened when
there was inactive VRF and a kernel table import
"""

import os
import sys
import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import static_model
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger


pytestmark = [pytest.mark.staticd]


def build_topo(tgen):
    tgen.add_router("r1")


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_zebra_inactive_vrf_and_ip_import_tables():
    tgen = get_topogen()
    r1 = tgen.gears["r1"]

    logger.info("Wait till the policy is there")

    def policy_is_not_asked():
        out = r1.vtysh_cmd("show route-map foo-map-in json", isjson=True)
        held = out.get("zebra", {}).get("foo-map-in", {})
        asked = [(rule["name"], rule["invoked"]) for rule in held.get("rules", [])]
        return held.get("invoked"), asked

    want = (0, [("10", 0)])
    ok, result = topotest.run_and_expect(policy_is_not_asked, want, count=10, wait=1)
    assert ok, "foo-map-in: %s, not %s" % (result, want)

    # Just in case check that zebra still runs
    r1.vtysh_cmd("show zebra client")
    daemons = r1.vtysh_cmd("show daemons").split()

    assert "zebra" in daemons, "Zebra not in daemons - probably crashed"


def device_comes(r1, name, address, vrf=None):
    r1.cmd_raises("ip link add %s type dummy" % name)
    if vrf:
        r1.cmd_raises("ip link set %s master %s" % (name, vrf))
    r1.cmd_raises("ip link set %s up" % name)
    r1.cmd_raises("ip addr add %s dev %s" % (address, name))


def test_table_of_another_vrf():
    """The default VRF imports kernel table 100, and VRF inside comes with that
    table as its own: its routes are in its table, once, and nowhere else."""
    r1 = get_topogen().gears["r1"]
    r1.cmd_raises("ip link add inside type vrf table 100")
    r1.cmd_raises("ip link set inside up")
    device_comes(r1, "d-inside", "10.79.2.1/24", vrf="inside")
    static_model.lines_ok(r1, ["ip route 203.0.113.0/24 10.79.2.2 vrf inside"])

    def protocols(which):
        "Of which RIB the protocols of the routes of inside, one for each entry"
        out = r1.vtysh_cmd("show ip route %s json" % which, isjson=True)
        return {
            prefix: sorted(entry["protocol"] for entry in out.get(prefix, []))
            for prefix in ("203.0.113.0/24", "10.79.2.0/24")
        }

    want = {"203.0.113.0/24": ["static"], "10.79.2.0/24": ["connected"]}
    _, got = topotest.run_and_expect(
        lambda: protocols("vrf inside"), want, count=20, wait=0.5
    )
    assert got == want
    assert protocols("table 100") == want
    assert protocols("vrf default") == {prefix: [] for prefix in want}


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
