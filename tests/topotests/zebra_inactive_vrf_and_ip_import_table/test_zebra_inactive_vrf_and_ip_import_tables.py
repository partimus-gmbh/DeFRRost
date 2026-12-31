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


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
