# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The deletion of an instance takes back every redistribution it has, the
numbered ones included (redistribute ospf (1-65535)).

r1 runs OSPF instance 5 with r2, which announces its loopback 10.90.0.1/32.
r1's bgpd is started without configuration; each test makes the default
instance with "redistribute ospf 5" and checks that the OSPF route is in
BGP. A registration that stayed behind from a deleted instance makes the
next one's registration a no-op: zebra is not asked again and sends the
route nobody.

- The instance is deleted and made again: the route is in BGP.
- The instance is deleted, zebra is restarted (bgpd tells a new zebra
  every registration its client still has), and the instance is made
  again: the route is in BGP.
"""

import os
import sys

import pytest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_settings_lib import config_block, vtysh_json, wait_for

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.ospfd,
    pytest.mark.skip(
        reason="not converted to the model yet: classic BGP files and run-time text; most checks pin running-config blocks"
    ),
]

PREFIX = "10.90.0.1/32"
INSTANCE = (
    "configure terminal\nrouter bgp 65001\nbgp router-id 10.0.2.1\n"
    "address-family ipv4 unicast\nredistribute ospf 5\n"
)


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch; bgpd on r1 starts without configuration."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "redistribute", name, "frr.conf"))
    tgen.gears["r1"].enableDaemons(["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def ospf_route_in_zebra(tgen):
    "A check: r1's zebra has r2's loopback from OSPF."

    def check():
        routes = vtysh_json(tgen.gears["r1"], "show ip route %s json" % PREFIX)
        if not any(e.get("protocol") == "ospf" for e in routes.get(PREFIX, [])):
            return "no ospf route of %s in zebra" % PREFIX
        return None

    return check


def route_in_bgp(tgen):
    "A check: r1's BGP table has r2's loopback."

    def check():
        route = vtysh_json(tgen.gears["r1"], "show bgp ipv4 unicast %s json" % PREFIX)
        if not route.get("paths"):
            return "no path of %s in BGP" % PREFIX
        return None

    return check


def make_and_delete(tgen):
    "The instance with its redistribution, its route in BGP, then deleted."
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(INSTANCE)
    wait_for(route_in_bgp(tgen), "the OSPF route redistributed")
    r1.vtysh_cmd("configure terminal\nno router bgp 65001\n")
    assert config_block(r1, "router bgp 65001") is None, "the instance stays"


def test_ospf_converged(tgen):
    "r2's loopback is in r1's zebra from OSPF instance 5."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(ospf_route_in_zebra(tgen), "OSPF", count=90)


def test_instance_made_again(tgen):
    "Deleted and made again, the instance has the OSPF route."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    make_and_delete(tgen)
    tgen.gears["r1"].vtysh_cmd(INSTANCE)
    wait_for(route_in_bgp(tgen), "the OSPF route after the instance was made again")
    tgen.gears["r1"].vtysh_cmd("configure terminal\nno router bgp 65001\n")


def test_instance_made_again_after_zebra_restart(tgen):
    """Deleted, zebra restarted, made again: the instance has the OSPF
    route."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    make_and_delete(tgen)

    r1.killDaemons(["zebra"])
    r1.startDaemons(["zebra"])
    wait_for(ospf_route_in_zebra(tgen), "OSPF after the restart of zebra", count=90)

    # bgpd is connected to the new zebra before the instance is made: the
    # registrations its client still had were told to zebra by then.
    def bgpd_connected():
        clients = r1.vtysh_cmd("show zebra client summary")
        return None if "bgp" in clients else "bgpd is not a client of zebra"

    wait_for(bgpd_connected, "bgpd's connection to the new zebra")

    r1.vtysh_cmd(INSTANCE)
    wait_for(route_in_bgp(tgen), "the OSPF route after zebra's restart")
