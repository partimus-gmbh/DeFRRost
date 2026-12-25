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
from lib.mgmt_edit import (
    edit_ok,
    edit_refused,
    edits_ok,
    edits_refused,
    typed_merge,
    vrf_xpath,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger


from lib.bgp import (
    verify_bgp_convergence_from_running_config,
)


# Required to instantiate the topology builder class.


CUST_BGP = vrf_xpath("r1-cust", "/frr-bgp:bgp")
VIEW = "/frr-bgp:bgp/view[name='%s']"


def cust_edit(router, bgp):
    "The edit that merges bgp into the BGP instance of vrf r1-cust."
    return typed_merge(router, "r1-cust", {"frr-bgp:bgp": bgp})


def cust_merge(router, bgp):
    edits_ok(router, [cust_edit(router, bgp)])


def view_merge(router, view, bgp):
    "Merge bgp into the BGP view of that name."
    data = {"frr-bgp:bgp": {"view": [dict({"name": view}, **bgp)]}}
    edit_ok(router, "merge", "/frr-bgp:bgp", data)


def view_bgp(neighbor):
    "A view with the group rrserver and neighbor in it."
    group = {
        "name": "rrserver",
        "remote-as": 64500,
        "transport": {"source-interface": "lo"},
        "timers": {"connect-retry": 2},
    }
    return {
        "router-id": "192.0.2.1",
        "ebgp-requires-policy": False,
        "group": [group],
        "neighbor": [{"address": neighbor, "group": "rrserver"}],
    }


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

    view_merge(
        r3, "one", {"neighbor": [{"address": "192.0.102.1", "group": "rlisten"}]}
    )
    cust_merge(
        r1,
        {
            "autonomous-system": 64600,
            "router-id": "192.0.102.1",
            "ebgp-requires-policy": False,
            "network-requires-rib-route": False,
        },
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=15, wait=1)
    assertmsg = """
                BGP port related to r1-cust listening when \
                neighbor or listen are not set
                """
    assert res is None, assertmsg

    step("add a neighbor on r1-cust BGP")

    cust_merge(r1, {"neighbor": [{"address": "192.0.2.3", "remote-as": 64500}]})

    check_bgp_convergence()

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=30, wait=1)
    assertmsg = "BGP port related to r1-cust not listening when a neighbor is set"
    assert res == "r1-cust", assertmsg

    step("remove the neighbor from r1-cust")

    edit_ok(r1, "delete", CUST_BGP + "/neighbor[address='192.0.2.3']")

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "BGP port related to r1-cust listening when neighbor is removed"
    assert res is None, assertmsg

    step("add a neighbor on r1-cust BGP for the second time")

    cust_merge(r1, {"neighbor": [{"address": "192.0.2.4", "remote-as": 64600}]})

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=30, wait=1)
    assertmsg = "BGP port related to r1-cust not listening when a neighbor is set for the second time"
    assert res == "r1-cust", assertmsg

    step("remove the neighbor from r1-cust for the second time")

    edit_ok(r1, "delete", CUST_BGP + "/neighbor[address='192.0.2.4']")

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "BGP port related to r1-cust listening when neighbor is removed for the second time"
    assert res is None, assertmsg

    step("add a listen range  ot r1-cust")

    listen = {"prefix": "192.0.2.0/24", "group": "rlisten"}
    cust_merge(
        r1,
        {
            "group": [{"name": "rlisten", "remote-as": 64500}],
            "dynamic-neighbors": {"range": [listen]},
        },
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=30, wait=1)
    assertmsg = "BGP port related to r1-cust not listening when a listen range is set "
    assert res == "r1-cust", assertmsg

    step("remove the listen range on r1-cust")

    edit_ok(r1, "delete", CUST_BGP + "/dynamic-neighbors/range[prefix='192.0.2.0/24']")

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "BGP port related to r1-cust listening when listen range is removed"
    assert res is None, assertmsg

    step("configure neighbor with peer-group in vrf r1-cust")

    cust_merge(r1, {"neighbor": [{"address": "192.0.2.3", "group": "rlisten"}]})

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=30, wait=1)
    assertmsg = "BGP port related to r1-cust not listening when a neighbor is set with peer-group"
    assert res == "r1-cust", assertmsg

    step("remove neighbor with peer-group in vrf r1-cust")

    edit_ok(r1, "delete", CUST_BGP + "/neighbor[address='192.0.2.3']")

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "BGP port related to r1-cust listening when neighbor is removed"
    assert res is None, assertmsg

    step("configure neighbor with peer-group without remote-as in vrf r1-cust")

    # A neighbor needs a remote-as, its own or its group's: the commit is refused
    cust_merge(r1, {"group": [{"name": "nopgas"}]})
    neighbor = {"address": "192.0.2.3", "group": "nopgas"}
    edits_refused(
        r1,
        [cust_edit(r1, {"neighbor": [neighbor]})],
        "neither the neighbor nor its group nopgas sets it",
        [CUST_BGP],
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = (
        "BGP port related to r1-cust listening when binding a neighbor "
        "to peer-group without remote-as is refused"
    )
    assert res is None, assertmsg

    step("give the peer-group of the neighbor a remote-as in vrf r1-cust")

    cust_merge(
        r1,
        {
            "group": [{"name": "nopgas", "remote-as": 64500}],
            "neighbor": [neighbor],
        },
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=30, wait=1)
    assertmsg = (
        "BGP port related to r1-cust not listening when the peer-group "
        "of the neighbor gets a remote-as"
    )
    assert res == "r1-cust", assertmsg

    step("remove the remote-as of the peer-group in vrf r1-cust")

    # refused as long as the neighbor has no remote-as of its own, the port stays
    edit_refused(
        r1,
        "delete",
        CUST_BGP + "/group[name='nopgas']/remote-as",
        None,
        "neither the neighbor nor its group nopgas sets it",
        CUST_BGP,
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, "r1-cust", count=30, wait=1)
    assertmsg = (
        "BGP port related to r1-cust not listening after a refused change of "
        "the peer-group of the neighbor"
    )
    assert res == "r1-cust", assertmsg

    step("cleanup neighbor and peer-group without remote-as")

    edits_ok(
        r1,
        [
            ("delete", CUST_BGP + "/neighbor[address='192.0.2.3']", None),
            ("delete", CUST_BGP + "/group[name='nopgas']", None),
        ],
    )

    test_func = functools.partial(check_port_179_open, "r1-cust")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "BGP port related to r1-cust listening when neighbor is removed"
    assert res is None, assertmsg

    step("remove bgp on vrf default")

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, "0.0.0.0", count=15, wait=1)
    assertmsg = "default BGP port not listening when default bgp is set"
    assert res == "0.0.0.0", assertmsg

    edit_ok(r1, "delete", vrf_xpath("default", "/frr-bgp:bgp"))

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "default BGP port listening when default bgp is removed"
    assert res is None, assertmsg

    step("add bgp on vrf default")

    base = {"frr-bgp:bgp": {"autonomous-system": 64500}}
    edits_ok(r1, [typed_merge(r1, "default", base)])

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, "0.0.0.0", count=15, wait=1)
    assertmsg = "default BGP port not listening when default bgp is set"
    assert res == "0.0.0.0", assertmsg

    step("remove bgp on vrf default again")

    edit_ok(r1, "delete", vrf_xpath("default", "/frr-bgp:bgp"))

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = "default BGP port listening when default bgp is removed"
    assert res is None, assertmsg

    step("add one bgp view")

    view_merge(r1, "V_ONE", dict(view_bgp("192.0.2.3"), **{"autonomous-system": 64700}))

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, "0.0.0.0", count=30, wait=1)
    assertmsg = "default BGP port not listening when one bgp view set"
    assert res == "0.0.0.0", assertmsg

    step("add second bgp view")

    # Differs from upstream: 192.0.2.4, not 192.0.2.3. This fork allows an
    # address of the default VRF as a neighbor of one instance only (the base
    # instance and the views share one listening socket), so V_TWO takes its
    # own neighbor address.
    view_merge(r1, "V_TWO", dict(view_bgp("192.0.2.4"), **{"autonomous-system": 64800}))

    test_func = functools.partial(check_view_neighbor, "V_TWO", "192.0.2.4")
    _, res = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert res is None, "V_TWO does not have the neighbor 192.0.2.4: %s" % res

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, "0.0.0.0", count=15, wait=1)
    assertmsg = "default BGP port not listening when two bgp view set"
    assert res == "0.0.0.0", assertmsg

    step("remove neighbor on first bgp view")

    edit_ok(r1, "delete", VIEW % "V_ONE")

    test_func = functools.partial(check_port_179_open, "default")
    _, res = topotest.run_and_expect(test_func, "0.0.0.0", count=30, wait=1)
    assertmsg = "default BGP port not listening when one of two bgp view removed"
    assert res == "0.0.0.0", assertmsg

    step("remove second  bgp view")

    # Differs from upstream: V_TWO's neighbor address, see "add second bgp view".
    edit_ok(r1, "delete", VIEW % "V_TWO" + "/neighbor[address='192.0.2.4']")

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
