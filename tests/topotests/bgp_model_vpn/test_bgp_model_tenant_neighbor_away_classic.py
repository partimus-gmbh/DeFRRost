#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
In a classic
bgpd: show bgp neighbors names the interfaces a neighbor's configuration
names that the VRF of its instance does not have now, the same in both
modes (bgp_show_peer_interfaces_away(), bgpd/bgp_vty.c). Which VRF an
interface is in is kernel state, which no rule on the configuration knows.

r1 alone, a classic bgpd, the VRFs red and blue, the dummy red-src in
blue. The instance of red has the neighbor 192.0.2.9 with update-source
red-src and the interface neighbor r1-eth0, which is in the default VRF.

- Both are shown as not in red: "interfacesNotInVrf" by role in JSON, a
  line in text.
- red-src moved into red: the neighbor shows nothing more; r1-eth0 moved
  into red: the interface neighbor neither.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config, config_loads_ok
from lib.topogen import Topogen
from tenant_lib import make_vrf, wait_for
from tenant_neighbor_lib import away

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: a classic bgpd's tenant neighbor"
    ),
]

PEER = "192.0.2.9"
SOURCE = "red-src"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with a classic bgpd, the VRFs red and blue, red-src in blue."
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    make_vrf(r1, "red", 10, "10.0.1.1")
    make_vrf(r1, "blue", 20, "10.0.2.1")
    r1.cmd_raises("ip link add %s type dummy" % SOURCE)
    r1.cmd_raises("ip link set %s master blue" % SOURCE)
    r1.cmd_raises("ip link set %s up" % SOURCE)
    r1.load_frr_config(extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    config_loads_ok(tgen.gears["r1"])


def test_interfaces_not_in_the_vrf_are_shown(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config(
        r1,
        "configure terminal\n"
        "router bgp 65001 vrf red\n"
        " bgp router-id 10.0.1.1\n"
        " neighbor %s remote-as external\n"
        " neighbor %s update-source %s\n"
        " neighbor r1-eth0 interface remote-as external\n" % (PEER, PEER, SOURCE),
    )
    wait_for(away(r1, PEER, {"sourceInterface": SOURCE}), "red-src is not shown")
    wait_for(away(r1, "r1-eth0", {"interface": "r1-eth0"}), "r1-eth0 is not shown")
    text = r1.vtysh_cmd("show bgp vrf red neighbors %s" % PEER)
    assert "Source interface red-src is not in VRF red" in text, text


def test_interfaces_moved_into_the_vrf_are_not_shown(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link set %s master red" % SOURCE)
    r1.cmd_raises("ip link set %s up" % SOURCE)
    wait_for(away(r1, PEER, {}), "red-src in red is still shown")
    r1.cmd_raises("ip link set r1-eth0 master red")
    r1.cmd_raises("ip link set r1-eth0 up")
    wait_for(away(r1, "r1-eth0", {}), "r1-eth0 in red is still shown")
    text = r1.vtysh_cmd("show bgp vrf red neighbors %s" % PEER)
    assert "BGP neighbor is %s," % PEER in text, text
    assert "is not in VRF" not in text, text


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
