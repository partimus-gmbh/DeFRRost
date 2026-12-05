#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The families of a model neighbor, seen at the other end.

- A family of neighbor-defaults disabled while a neighbor is up: the
  neighbor leaves it (r2 no longer receives it from r1) and takes the
  family the defaults now enable. After a restart of r1's bgpd r2 sees the
  same families: one tree, one result.
- Labeled unicast from neighbor-defaults for a first neighbor (r3): r1
  allocates labels and r3 receives r2's route with one. A family is
  activated only through peer_activate(), which does what the instance
  does for the first peer of a family.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    R3,
    backend,
    classic_peer,
    commit,
    established,
    loads_ok,
    neighbor,
    restart_bgpd,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROUTE = "10.2.0.0/24"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def families_at(router):
    """The families of router's session with r1 and whether r1 announced
    each (multiprotocolExtensions: received or advertisedAndReceived)."""
    caps = neighbor(router, R1).get("neighborCapabilities", {})
    multi = caps.get("multiprotocolExtensions", {})
    return {
        name
        for name, how in multi.items()
        if how.get("received") or how.get("advertisedAndReceived")
    }


def families_from_r1(router, want):
    "A check: router is up with r1, and r1 announced exactly the families want."

    def check():
        if neighbor(router, R1).get("bgpState") != "Established":
            return "%s is not up with r1" % router.name
        got = families_at(router)
        if got == want:
            return None
        return "%s received from r1 %s, not %s" % (router.name, got, want)

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_a_default_family_disabled_with_a_peer_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic_peer(
        r2,
        65002,
        " no bgp network import-check\n"
        " address-family ipv4 unicast\n"
        "  network %s\n"
        " exit-address-family\n"
        " address-family ipv4 multicast\n"
        "  neighbor %s activate\n"
        " exit-address-family\n" % (ROUTE, R1),
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["neighbor"] = [{"address": R2, "remote-as": 65002}]
    commit(r1, tree)
    wait_for(families_from_r1(r2, {"ipv4Unicast"}), "r2 has not r1's default family")
    commit(
        r1,
        {
            "neighbor-defaults": {
                "address-family": {
                    "ipv4-unicast": {"admin-state": "disable"},
                    "ipv4-multicast": {"admin-state": "enable"},
                }
            }
        },
    )
    wait_for(families_from_r1(r2, {"ipv4Multicast"}), "r2 has not the new families")


def test_the_same_families_after_a_restart_of_bgpd(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    restart_bgpd(r1, peers=((r2, R1),))
    wait_for(
        families_from_r1(r2, {"ipv4Multicast"}),
        "r2 has other families after r1's restart",
    )


def test_labeled_unicast_defaults_give_a_first_peer_labels(tgen):
    """r2 keeps unicast by its own word; the defaults enable labeled
    unicast and r3 is made with it, the first labeled unicast neighbor of
    r1."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    # classic_peer() made the neighbor with bgp default ipv4-unicast on: it
    # leaves ipv4 unicast before it can activate ipv4 labeled-unicast
    classic_peer(
        r3,
        65003,
        " address-family ipv4 unicast\n"
        "  no neighbor %s activate\n"
        " exit-address-family\n"
        " address-family ipv4 labeled-unicast\n"
        "  neighbor %s activate\n"
        " exit-address-family\n" % (R1, R1),
    )
    own = {
        "ipv4-unicast": {"admin-state": "enable"},
        "ipv4-labeled-unicast": {"admin-state": "disable"},
    }
    commit(
        r1,
        {
            "neighbor-defaults": {
                "address-family": {
                    "ipv4-multicast": {"admin-state": "disable"},
                    "ipv4-labeled-unicast": {"admin-state": "enable"},
                }
            },
            "neighbor": [
                {"address": R2, "address-family": own},
                {"address": R3, "remote-as": 65003},
            ],
        },
    )
    wait_for(established(r3, R1), "r3 never reached r1")
    wait_for(
        families_from_r1(r3, {"ipv4LabeledUnicast"}), "r3 is not in labeled unicast"
    )

    def labeled():
        out = r3.vtysh_cmd("show bgp ipv4 labeled-unicast %s json" % ROUTE)
        reply = json.loads(out)
        labels = [path.get("remoteLabels") for path in reply.get("paths", [])]
        if any(labels):
            return None
        return "r3's labels of %s: %s" % (ROUTE, labels)

    wait_for(labeled, "r3 never got r2's route with a label from r1")
