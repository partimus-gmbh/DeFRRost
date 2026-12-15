#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
isisd and zebra as two providers of the operational state under
/frr-interface:lib/interface, read through mgmtd.

r1 and r2 share one link and form a level-2 adjacency over it, authenticated
with the key chain hello. Each has a flex-algo whose definition names the
affinity map blue.

- A query below isisd's augment of the interface state is answered by
  isisd alone and without an error.
- A query of the interface list takes the interfaces and their state from
  zebra and only the IS-IS subtree from isisd: with zebra gone the list
  holds no interface state of lib.
"""

import json
import os

import pytest
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.isisd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

IFACE = "/frr-interface:lib/interface"
# the state leaves of lib's interface (frr-interface.yang, container state)
LIB_STATE = {"if-index", "mtu", "mtu6", "speed", "metric", "phy-address"}
# what mgmtd's XML says when a provider failed to answer
PARTIAL = "some errors occurred gathering results"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % router.name), extra_daemons=["isisd"]
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def get_data(router, xpath, fmt="json"):
    "mgmtd's answer to an operational query at xpath, as text."
    return router.vtysh_cmd("show mgmt get-data %s %s" % (xpath, fmt))


def neighbors(router):
    "isisd's adjacencies: {neighbor host name: state}."
    out = json.loads(router.vtysh_cmd("show isis neighbor json") or "{}")
    have = {}
    for area in out.get("areas", []):
        for circuit in area.get("circuits", []):
            adj = circuit.get("adj")
            if adj:
                have[adj] = circuit.get("state")
    return have


@retry(retry_timeout=60, retry_sleep=1)
def wait_adjacency(router, neighbor, state="Up"):
    have = neighbors(router)
    if have.get(neighbor) != state:
        return "%s: adjacency to %s is %s, want %s (all: %s)" % (
            router.name,
            neighbor,
            have.get(neighbor),
            state,
            have,
        )
    return None


@retry(retry_timeout=30, retry_sleep=1)
def wait_backend(router, daemon):
    "daemon is connected to mgmtd and has its first configuration."
    out = router.vtysh_cmd("show mgmt backend-adapter all json", isjson=True)
    states = {a["name"]: a["initialConfig"] for a in out.get("adapters", [])}
    if states.get(daemon) != "sent":
        return "%s: %s has no first configuration: %s" % (router.name, daemon, states)
    return None


def isis_adjacencies(iface):
    "The system ids of the adjacencies in an interface entry of mgmtd's answer."
    isis = iface.get("state", {}).get("frr-isisd:isis", {})
    return {
        a.get("neighbor-sysid")
        for a in isis.get("adjacencies", {}).get("adjacency", [])
    }


def test_started(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
        assert wait_backend(router, "isisd") is None
    r1 = tgen.gears["r1"]
    assert wait_adjacency(r1, "r2") is None


def test_oper_query_below_the_isis_augment_is_isisd_alone(tgen):
    """The IS-IS state of one interface is isisd's alone: zebra, which
    provides the interfaces, lacks frr-isisd and is not asked."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    xpath = "%s[name='r1-eth0']/state/frr-isisd:isis" % IFACE
    out = get_data(r1, xpath, "xml")
    assert PARTIAL not in out, "%s: an error in the answer:\n%s" % (xpath, out)
    data = json.loads(get_data(r1, xpath) or "{}")
    entries = data.get("frr-interface:lib", {}).get("interface", [])
    sysids = set().union(*(isis_adjacencies(i) for i in entries))
    assert "0000.0000.0002" in sysids, "%s: no adjacency to r2: %s" % (xpath, data)


def test_oper_query_of_the_interfaces_takes_isisd_subtree_only(tgen):
    """The interface list read through mgmtd: zebra's interfaces with their
    state, isisd adds its adjacencies. With zebra gone no entry carries
    lib's interface state: isisd answers its own subtree only."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    data = json.loads(get_data(r1, IFACE) or "{}")
    entries = {
        i["name"]: i for i in data.get("frr-interface:lib", {}).get("interface", [])
    }
    assert "r1-eth0" in entries, "no r1-eth0 in %s" % sorted(entries)
    assert "0000.0000.0002" in isis_adjacencies(entries["r1-eth0"]), (
        "r1-eth0 without the adjacency to r2: %s" % entries["r1-eth0"]
    )
    ifindex = json.loads(r1.vtysh_cmd("show interface r1-eth0 json"))["r1-eth0"][
        "index"
    ]
    have = entries["r1-eth0"].get("state", {}).get("if-index")
    assert have == ifindex, "r1-eth0's if-index %s, zebra's %s" % (have, ifindex)

    r1.net.killRouterDaemons(["zebra"])
    try:
        data = json.loads(get_data(r1, IFACE) or "{}")
        entries = data.get("frr-interface:lib", {}).get("interface", [])
        lib_state = {
            i["name"]: sorted(LIB_STATE & set(i.get("state", {})))
            for i in entries
            if LIB_STATE & set(i.get("state", {}))
        }
        assert not lib_state, (
            "with zebra gone mgmtd answers lib's interface state from another "
            "provider: %s" % lib_state
        )
    finally:
        error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
        assert error == "", error
        assert wait_backend(r1, "zebra") is None
        assert wait_adjacency(r1, "r2") is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
