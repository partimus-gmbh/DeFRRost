#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A tenant whose VRF gets the name of the
default VRF from zebra after the commit that made its instance is pending
with a shown reason, and recovers when the tenant takes another VRF.

r1 runs bgpd --model and mgmtd with the default VRF called default, zebra
first so too. The tenant CORE on the VRF core is taken (no VRF of that name
is known) and its instance waits unlinked. zebra restarted with
--vrfdefaultname core names the default VRF core: bgpd never links the
tenant's instance to it, keeps it unlinked and says why (show bgp vrfs
json, "pendingReason", bgpd/bgp_model.h). A move of CORE to the VRF other
ends that instance and makes one there, which is not pending.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topogen import Topogen
from tenant_lib import BGP, SERVICES, UNLINKED, backend, l3vpn, vrfs, wait_for

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# BGP_MODEL_TENANT_DEFAULT_VRF_LATE of bgpd/bgp_model.h
PENDING = (
    "zebra gives the default VRF this name, which runs the base instance: the "
    "tenant's instance waits unlinked until the l3vpn takes another VRF or the "
    "default VRF another name"
)


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model; zebra's default VRF name changes during the test."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def tenant_entry(router, vrf):
    """bgpd's instance of the tenant on vrf (show bgp vrfs json, type VRF,
    AS 65010), None where it runs none. Once zebra calls the default VRF
    core, the base instance is listed under that key too: the entry is
    picked by its type, not by its key alone."""
    for name, entry in vrfs(router).items():
        if name == vrf and entry.get("type") == "VRF" and entry.get("as") == 65010:
            return entry
    return None


def instance(router, vrf, vrf_id, pending):
    """A check: bgpd runs the tenant's instance of vrf with vrfId vrf_id,
    pending with PENDING or not."""

    def check():
        got = tenant_entry(router, vrf)
        if got is None:
            return "bgpd shows no tenant instance of %s: %s" % (vrf, vrfs(router))
        reason = got.get("pendingReason")
        want = PENDING if pending else None
        if got.get("vrfId") != vrf_id or reason != want:
            return "%s: vrfId %s, pendingReason %s" % (vrf, got.get("vrfId"), reason)
        return None

    return check


def no_instance(router, vrf):
    "A check: bgpd runs no tenant instance of vrf."

    def check():
        got = tenant_entry(router, vrf)
        return None if got is None else "bgpd runs an instance of %s: %s" % (vrf, got)

    return check


def test_the_tenant_waits_for_its_vrf(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    edit_ok(r1, "merge", BGP, {"frr-bgp:bgp": {"autonomous-system": 65001}})
    edit_ok(r1, "merge", SERVICES, l3vpn("CORE", "core", {"autonomous-system": 65010}))
    wait_for(instance(r1, "core", UNLINKED, False), "CORE does not wait for core")


def test_zebra_names_the_default_vrf_late(tgen):
    """zebra comes back calling the default VRF core: CORE's instance stays
    unlinked and is pending with its reason."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["zebra"])
    r1.net.daemons_options["zebra"] = "-o core"
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "starting zebra: %s" % error
    wait_for(instance(r1, "core", UNLINKED, True), "CORE is not pending", count=120)


def test_the_tenant_takes_another_vrf(tgen):
    """CORE moved to the VRF other: its instance on core ends, the one on
    other waits for its VRF and is not pending."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", SERVICES, l3vpn("CORE", "other"))
    wait_for(no_instance(r1, "core"), "the instance of core did not end")
    wait_for(instance(r1, "other", UNLINKED, False), "CORE does not wait for other")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
