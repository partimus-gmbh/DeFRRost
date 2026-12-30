#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The ids of the BGP Domain Path (RFC 10039) in a commit.

s and t import from each other. s has an L3VNI, t has none. u is alone.

- An id each is taken, from the stored file, swapped in one commit, and gone
  from both in one commit.
- Refused: 0:0, half an id, one id for two tenants, an id for one of two
  tenants that import from each other, whether it is written or made from the
  L3VNI, and an id beside the VPN table.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.mgmt_edit import (
    SERVICES,
    VRF,
    config_loads_ok,
    edits_ok,
    edits_refused,
    vrf_entry,
    vrf_xpath,
)
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

MAKES = SERVICES + "/domain[name='dc']/auto-domain-path-id"
ROOTS = [VRF, SERVICES]

TWICE = "two of them cannot have one id"
ONE_SIDE = "both have a domain-path-id or none has"
NO_VPN = "a tenant with a domain-path-id does not leak with the VPN table"


@pytest.fixture(scope="module", name="r1")
def fixture_r1(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    router = tgen.gears["r1"]
    router.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    config_loads_ok(router)
    yield router
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def alive(r1):
    if r1.tgen.routers_have_failure():
        pytest.skip(r1.tgen.errors)


def id_path(tenant):
    return vrf_xpath(tenant, "/frr-services:l3vpn/domain[name='dc']/domain-path-id")


def write_id(tenant, global_admin, local_admin):
    "The edit that gives tenant an id, a part of None is not written."
    parts = {"global-admin": global_admin, "local-admin": local_admin}
    entry = {
        "name": "dc",
        "domain-path-id": {k: v for k, v in parts.items() if v is not None},
    }
    return (
        "merge",
        vrf_xpath(tenant),
        {
            "frr-vrf:vrf": [
                {
                    "name": tenant,
                    "type": "tenant",
                    "frr-services:l3vpn": {"domain": [entry]},
                }
            ]
        },
    )


def makes(local_admin):
    "The edit that lets the domain make ids."
    return (
        "merge",
        SERVICES,
        {
            "frr-services:services": {
                "domain": [
                    {
                        "name": "dc",
                        "auto-domain-path-id": {
                            "from-l3vni": {"local-admin": local_admin}
                        },
                    }
                ]
            }
        },
    )


def leaks(tenant, switch):
    "The edit that lets tenant leak IPv6 routes with the VPN table."
    family = {"vpn-leaking": {switch: True}}
    if switch == "export-to-vpn":
        family["vpn-leaking"]["export-label"] = "auto"
        family["vpn-leaking"]["export-route-distinguisher"] = {
            "as2": {"administrator": 65000, "assigned-number": 9}
        }
        family["vpn-leaking"]["export-route-target"] = {
            "as2": [{"global-admin": 65000, "local-admin": 9}]
        }
    else:
        family["vpn-leaking"]["import-route-target"] = {
            "as2": [{"global-admin": 65000, "local-admin": 9}]
        }
    return (
        "merge",
        vrf_xpath(tenant),
        {
            "frr-vrf:vrf": [
                {
                    "name": tenant,
                    "type": "tenant",
                    "frr-bgp:bgp": {"address-family": {"ipv6-unicast": family}},
                }
            ]
        },
    )


def ids(router, tenant):
    "The two numbers that tenant has in the running configuration, None without."
    entry = vrf_entry(router, tenant)["frr-services:l3vpn"]["domain"][0]
    found = entry.get("domain-path-id")
    return (found["global-admin"], found["local-admin"]) if found else None


def test_stored_ids_are_taken(r1):
    "The ids of the stored file are in the running configuration."
    assert ids(r1, "s") == (65000, 101)
    assert ids(r1, "t") == (65000, 102)


@pytest.mark.parametrize(
    "edits, message",
    [
        pytest.param(
            [write_id("s", 0, 0)],
            "The domain-path-id 0:0 stands for no domain.",
            id="zero",
        ),
        pytest.param(
            [write_id("u", 65000, None)],
            "A domain-path-id has two parts",
            id="first-half",
        ),
        pytest.param(
            [write_id("u", None, 101)],
            "A domain-path-id has two parts",
            id="second-half",
        ),
        pytest.param([write_id("t", 65000, 101)], TWICE, id="twice-with-a-leak"),
        pytest.param([write_id("u", 65000, 101)], TWICE, id="twice-without-a-leak"),
        pytest.param(
            [("delete", id_path("s"), None), makes(1), write_id("t", 5001, 1)],
            TWICE,
            id="written-as-one-that-is-made",
        ),
        pytest.param([("delete", id_path("t"), None)], ONE_SIDE, id="one-side-written"),
        pytest.param(
            [
                ("delete", id_path("s"), None),
                ("delete", id_path("t"), None),
                makes(1),
            ],
            ONE_SIDE,
            id="one-side-made",
        ),
        pytest.param([leaks("s", "export-to-vpn")], NO_VPN, id="gives-to-vpn"),
        pytest.param([leaks("t", "import-from-vpn")], NO_VPN, id="takes-from-vpn"),
    ],
)
def test_refused(r1, edits, message):
    "The commit is refused with its reason, and the configuration stays."
    edits_refused(r1, edits, message, ROOTS)


def test_taken_in_one_commit(r1):
    "The final tree counts: a swap, a made id beside a written one, none at all."
    edits_ok(r1, [write_id("s", 65000, 102), write_id("t", 65000, 101)])
    assert (ids(r1, "s"), ids(r1, "t")) == ((65000, 102), (65000, 101))

    edits_ok(r1, [("delete", id_path("s"), None), makes(1)])
    assert (ids(r1, "s"), ids(r1, "t")) == (None, (65000, 101))

    edits_ok(r1, [("delete", id_path("t"), None), ("delete", MAKES, None)])
    assert (ids(r1, "s"), ids(r1, "t")) == (None, None)

    # without ids nothing is refused: a tenant leaks with the VPN table
    edits_ok(r1, [leaks("t", "import-from-vpn")])


def test_memory_leak(r1):
    "Run the memory leak test and report results."
    if not r1.tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    r1.tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
