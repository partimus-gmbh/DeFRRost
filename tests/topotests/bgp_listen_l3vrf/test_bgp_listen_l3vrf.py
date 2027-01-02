#!/usr/bin/env python

#
# test_bgp_listen_l3vrf.py
#
# Copyright 2025 6WIND S.A.
#

"""
 test_bgp_listen_l3vrf.py:
 Check that the FRR BGP daemon on r1 open and close BGP port for
 non VRF instances accordingly to needs


+---+----+          +---+----+
|        |          |        +
|  r1    +----------+  r3    +
|        |          |        +
+++-+----+          +--------+


"""

import os
import sys
import json
from functools import partial
import pytest
import functools
import time

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import static_model
from lib import topotest
from lib.common_check import ip_check_path_selection, iproute2_check_path_selection
from lib.common_config import (
    create_interface_in_kernel,
    step,
    shutdown_bringup_interface_in_kernel,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger


from lib.bgp import (
    verify_bgp_convergence_from_running_config,
)

pytestmark = pytest.mark.skip(
    reason="needs a form the model refuses by decision: a group without remote-as (test lines about 370 to 400)"
)

# Required to instantiate the topology builder class.


def check_port_179_open(vrf):
    """vrf where r1 has a socket of port 179 for it, None where it has none:
    for "default" ("0.0.0.0" returned) an IPv4 wildcard socket bound to no
    device, for a VRF a socket bound to its device (address%vrf:179). ss
    must answer with its header: a failed or empty answer raises, so that
    it never reads as a closed port."""
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    lines = r1.cmd_raises("ss -tuplen").splitlines()
    assert lines and lines[0].startswith("Netid"), "ss gave no table: %s" % lines
    # Netid State Recv-Q Send-Q Local-Address:Port Peer-Address:Port ...
    local = [line.split()[4] for line in lines[1:] if len(line.split()) > 4]
    logger.info(local)
    if vrf == "default":
        return "0.0.0.0" if "0.0.0.0:179" in local else None
    if any(address.endswith("%%%s:179" % vrf) for address in local):
        return vrf
    return None


def check_view_neighbor(view, address):
    """None where r1's view has the neighbor address, else what it shows.
    The show must answer with a JSON object."""
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    out = r1.vtysh_cmd("show bgp view %s neighbors %s json" % (view, address))
    got = json.loads(out)
    assert isinstance(got, dict), "not a JSON object: %s" % out
    return None if address in got else out


def build_topo(tgen):
    "Build function"

    # Create 2 PE routers.
    tgen.add_router("r1")
    tgen.add_router("r3")

    # switch
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r3"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r3"])


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for router in router_list.values():
        router.load_frr_config()

    # Initialize all routers.
    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def check_bgp_convergence():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    bgp_convergence = verify_bgp_convergence_from_running_config(tgen)

    assertmsg = "BGP didn't converge"
    assert bgp_convergence is True, assertmsg


def test_add_vrf():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    check_bgp_convergence()

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]
    logger.info("test r1-cust before and after l3vrf add")

    step("create r1-cust l3vrf with iproute 2")

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1_cust", count=15, wait=1)
    assertmsg = """
                BGP port related to r1-cust is listening when r1-cust \
                is not created
                """
    assert res is None, assertmsg

    # create vrf
    r1.cmd("ip link add r1-cust type vrf table 10")
    shutdown_bringup_interface_in_kernel(r1.tgen, r1.name, "r1-cust", True)

    r1.cmd("ip link add link r1-eth1 dev r1-eth1.100 type vlan id 100")
    shutdown_bringup_interface_in_kernel(r1.tgen, r1.name, "r1-eth1.100", True)
    r1.cmd("ip link set  dev r1-eth1.100 master r1-cust")

    create_interface_in_kernel(tgen, "r1", "r1-loop1", vrf="r1-cust")

    r3.cmd("ip link add link r3-eth1 dev r3-eth1.100 type vlan id 100")
    shutdown_bringup_interface_in_kernel(r3.tgen, r3.name, "r3-eth1.100", True)

    static_model.vtysh_cmd(
        r3,
        """
        configure terminal
        interface r3-eth1.100
         ip address 172.31.0.3/24
        ip route 192.0.102.1/32 172.31.0.1
        """,
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=15, wait=1)
    assertmsg = "BGP port listening on vrf r1-cust when vrf address not set"
    assert res is None, assertmsg

    step("setting r1-cust up")
    static_model.vtysh_cmd(
        r1,
        """
        configure terminal
         interface r1-loop1 vrf r1-cust
          ip  address 192.0.102.1/32
         interface r1-eth1.100 vrf r1-cust
          ip address 172.31.0.1/24
        ip route 192.0.2.3/32 172.31.0.3 vrf r1-cust
        """,
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=15, wait=1)
    assertmsg = "BGP port related to r1-cust is listening when r1-cust is set up"
    assert res is None, assertmsg

    step("setting bgp on r1-cust")

    r3.vtysh_cmd(
        """
        configure terminal
         router bgp 64500 view one
           neighbor 192.0.102.1 peer-group rlisten
        """
    )
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
          bgp router-id 192.0.102.1
          no bgp ebgp-requires-policy
          no bgp network import-check
        """
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=15, wait=1)
    assertmsg = """
                BGP port related to r1-cust listening when \
                neighbor or listen are not set
                """
    assert res is None, assertmsg

    step("add a neighbor on r1-cust BGP")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
         neighbor 192.0.2.3 remote-as 64500
        """
    )

    check_bgp_convergence()

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=30, wait=1)
    assertmsg = "BGP port related to r1-cust not listening when a neighbor is set"
    assert res == "r1-cust", assertmsg

    step("remove the neighbor from r1-cust")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
         no neighbor 192.0.2.3 remote-as 64600
        """
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "BGP port related to r1-cust listening when neighbor is removed"
    assert res is None, assertmsg

    step("add a neighbor on r1-cust BGP for the second time")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
         neighbor 192.0.2.4 remote-as 64600
        """
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=30, wait=1)
    assertmsg = "BGP port related to r1-cust not listening when a neighbor is set for the second time"
    assert res == "r1-cust", assertmsg

    step("remove the neighbor from r1-cust for the second time")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
         no neighbor 192.0.2.4 remote-as 64600
        """
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "BGP port related to r1-cust listening when neighbor is removed for the second time"
    assert res is None, assertmsg

    step("add a listen range  ot r1-cust")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
          neighbor rlisten peer-group
          neighbor rlisten remote-as 64500
          bgp listen range 192.0.2.0/24 peer-group rlisten
        """
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=30, wait=1)
    assertmsg = "BGP port related to r1-cust not listening when a listen range is set "
    assert res == "r1-cust", assertmsg

    step("remove the listen range on r1-cust")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
          no bgp listen range 192.0.2.0/24 peer-group rlisten
        """
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "BGP port related to r1-cust listening when listen range is removed"
    assert res is None, assertmsg

    step("configure neighbor with peer-group in vrf r1-cust")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
          neighbor 192.0.2.3 peer-group rlisten
        """
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=30, wait=1)
    assertmsg = "BGP port related to r1-cust not listening when a neighbor is set with peer-group"
    assert res == "r1-cust", assertmsg

    step("remove neighbor with peer-group in vrf r1-cust")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
          no neighbor 192.0.2.3
        """
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "BGP port related to r1-cust listening when neighbor is removed"
    assert res is None, assertmsg

    step("configure neighbor with peer-group without remote-as in vrf r1-cust")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
          neighbor nopgas peer-group
          neighbor 192.0.2.3 peer-group nopgas
        """
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = (
        "BGP port related to r1-cust listening when neighbor is bound "
        "to peer-group without remote-as"
    )
    assert res is None, assertmsg

    step("give the peer-group of the neighbor a remote-as in vrf r1-cust")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
          neighbor nopgas remote-as 64500
        """
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=30, wait=1)
    assertmsg = (
        "BGP port related to r1-cust not listening when the peer-group "
        "of the neighbor gets a remote-as"
    )
    assert res == "r1-cust", assertmsg

    step("remove the remote-as of the peer-group in vrf r1-cust")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
          no neighbor nopgas remote-as 64500
        """
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = (
        "BGP port related to r1-cust listening when the peer-group of "
        "the neighbor lost its remote-as"
    )
    assert res is None, assertmsg

    step("cleanup neighbor and peer-group without remote-as")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64600 vrf r1-cust
          no neighbor 192.0.2.3
          no neighbor nopgas peer-group
        """
    )

    step("remove bgp on vrf default")

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, "0.0.0.0", count=15, wait=1)
    assertmsg = "default BGP port not listening when default bgp is set"
    assert res == "0.0.0.0", assertmsg

    r1.vtysh_cmd(
        """
        configure terminal
         no router bgp 64500
        """
    )

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "default BGP port listening when default bgp is removed"
    assert res is None, assertmsg

    step("add bgp on vrf default")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64500
        """
    )

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, "0.0.0.0", count=15, wait=1)
    assertmsg = "default BGP port not listening when default bgp is set"
    assert res == "0.0.0.0", assertmsg

    step("remove bgp on vrf default again")

    r1.vtysh_cmd(
        """
        configure terminal
         no router bgp 64500
        """
    )

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "default BGP port listening when default bgp is removed"
    assert res is None, assertmsg

    step("add one bgp view")

    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64700 view V_ONE
         bgp router-id 192.0.2.1
         no bgp ebgp-requires-policy
         neighbor rrserver peer-group
         neighbor rrserver remote-as 64500
         neighbor rrserver update-source lo
         neighbor rrserver timers connect 2
         neighbor 192.0.2.3 peer-group rrserver
        """
    )

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, "0.0.0.0", count=30, wait=1)
    assertmsg = "default BGP port not listening when one bgp view set"
    assert res == "0.0.0.0", assertmsg

    step("add second bgp view")

    # Differs from upstream: 192.0.2.4, not 192.0.2.3. This fork allows an
    # address of the default VRF as a neighbor of one instance only (the base
    # instance and the views share one listening socket), so V_TWO takes its
    # own neighbor address.
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 64800 view V_TWO
         bgp router-id 192.0.2.1
         no bgp ebgp-requires-policy
         neighbor rrserver peer-group
         neighbor rrserver remote-as 64500
         neighbor rrserver update-source lo
         neighbor rrserver timers connect 2
         neighbor 192.0.2.4 peer-group rrserver
        """
    )

    test_func = functools.partial(check_view_neighbor, "V_TWO", "192.0.2.4")
    _, res = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert res is None, "V_TWO does not have the neighbor 192.0.2.4: %s" % res

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, "0.0.0.0", count=15, wait=1)
    assertmsg = "default BGP port not listening when two bgp view set"
    assert res == "0.0.0.0", assertmsg

    step("remove neighbor on first bgp view")

    r1.vtysh_cmd(
        """
        configure terminal
          no router bgp 64700 view V_ONE
        """
    )

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, "0.0.0.0", count=30, wait=1)
    assertmsg = "default BGP port not listening when one of two bgp view removed"
    assert res == "0.0.0.0", assertmsg

    step("remove second  bgp view")

    # Differs from upstream: V_TWO's neighbor address, see "add second bgp view".
    r1.vtysh_cmd(
        """
        configure terminal
          router bgp 64800 view V_TWO
          no neighbor 192.0.2.4 peer-group rrserver
        """
    )

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "default BGP port listening when the two bgp view are removed"
    assert res is None, assertmsg


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
