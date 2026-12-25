# -*- coding: utf-8 eval: (blacken-mode 1) -*-
#
# April 7 2026, Christian Hopps <chopps@labn.net>
#
# Copyright (c) 2026, LabN Consulting, L.L.C.
#
#
"""
Test zebra config. Expand as we go.
"""
import ipaddress
import logging
import os
import re
from pathlib import Path

import pytest
from lib import topotest
from lib.common_config import retry, step
from lib.mgmt_edit import datastore, edit_ok
from lib.policy_model import running
from lib.router_model import check_table_imports
from lib.topogen import Topogen, TopoRouter

pytestmark = [pytest.mark.staticd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {"s1": ("r1",)}

    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module")
def r1(tgen):
    return tgen.gears["r1"].net


@pytest.fixture(scope="module")
def confdir():
    return Path(os.environ["PYTEST_TOPOTEST_SCRIPTDIR"]) / "r1"


@pytest.fixture(scope="module")
def router(tgen):
    return tgen.gears["r1"]


def route_maps(router):
    "The names of the route-maps in mgmtd's running data."
    return [
        m["name"] for m in running(router, "frr-route-map:lib").get("route-map", [])
    ]


def import_filter():
    "The data of route-map IMPORT-FILTER, one permit entry."
    return {
        "frr-route-map:lib": {
            "route-map": [
                {
                    "name": "IMPORT-FILTER",
                    "entry": [{"sequence": 10, "action": "permit"}],
                }
            ]
        }
    }


RIB = "/frr-router:router/rib"


def rib(router):
    "frr-router's rib in mgmtd's running datastore."
    return datastore(router, "running", RIB).get("frr-router:rib", {})


@pytest.fixture(autouse=True, scope="function")
def cleanup_config(router):
    yield

    if rib(router):
        edit_ok(router, "delete", RIB)
    edit_ok(router, "remove", "/frr-route-map:lib/route-map[name='IMPORT-FILTER']")
    assert rib(router) == {}
    assert "IMPORT-FILTER" not in route_maps(router)


def expect_table_imports(router, present):
    test_func = lambda: check_table_imports(router, present=present)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result


def test_zebra_import_table_file(r1, router, confdir):
    conf = "import-table-frr.conf"
    step(f"load {conf} file with vtysh -f ")
    output = r1.cmd_nostatus(f"vtysh -f {confdir / conf}")
    print(output)

    expect_table_imports(
        router,
        [("ipv4-unicast", 10, None, None), ("ipv6-multicast", 10, None, None)],
    )
    assert "IMPORT-FILTER" not in route_maps(router)


def test_zebra_import_table_route_map_file(r1, router, confdir):
    step("create route-map IMPORT-FILTER in mgmtd")
    edit_ok(router, "merge", "/frr-route-map:lib", import_filter())

    conf = "import-table-route-map-frr.conf"
    step(f"load {conf} file with vtysh -f ")
    output = r1.cmd_nostatus(f"vtysh -f {confdir / conf}")
    print(output)

    expect_table_imports(
        router,
        [
            ("ipv4-unicast", 11, None, "IMPORT-FILTER"),
            ("ipv6-multicast", 11, None, "IMPORT-FILTER"),
        ],
    )
    assert "IMPORT-FILTER" in route_maps(router)


def test_zebra_mgmt_frontend_smoke(router):
    step("Configure the RIB's work queue, ZAPI packets and dataplane queue limit")
    values = {
        "work-queue-hold-time": 123,
        "zapi-packets": 456,
        "dataplane-queue-limit": 789,
    }
    edit_ok(router, "merge", RIB, {"frr-router:rib": values})

    @retry(retry_timeout=20)
    def held(want):
        got = {leaf: rib(router).get(leaf) for leaf in values}
        return None if got == want else "rib holds %s, not %s" % (got, want)

    assert held(values) is None

    step("Remove them")
    for leaf in values:
        edit_ok(router, "delete", "%s/%s" % (RIB, leaf))
    assert held(dict.fromkeys(values)) is None
