#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_ospf_multi_instance.py
#
# Copyright (c) 2024 LabN Consulting
# Acee Lindem
#

import json
import os
import sys
from functools import partial
import pytest

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import static_model
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

from lib.common_config import (
    step,
    create_interface_in_kernel,
)


"""
test_ospf_metric_propagation.py: Test OSPF/BGP metric propagation
"""

TOPOLOGY = """

 +---------+             +--------------------+             +---------+
 |   r1    |             |  r2      |   r2    |             |   r3    |
 |         |             | ospf 1   | ospf 2  |             |        |
 | 1.1.1.1 | eth0    eth0| 2.2.2.1  | 2.2.2.2 |eth1     eth0| 3.3.3.1 |
 |         +-------------+          |         +-------------+         |
 |         | 10.1.1.0/24 |          |         | 10.1.2.0/24 |         |
 +---------+             +--------------------+             +---------+


"""

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# Required to instantiate the topology builder class.

pytestmark = [pytest.mark.ospfd, pytest.mark.bgpd]


def build_topo(tgen):
    "Build function"

    # Create 3 routers
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")

    # Interconect router 1, 2 (0)
    switch = tgen.add_switch("s1-1-2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # Interconect router 2, 3 (1)
    switch = tgen.add_switch("s2-2-3")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    # Add more loopbacks to r2
    create_interface_in_kernel(
        tgen, "r2", "lo1", "2.2.2.1", netmask="255.255.255.255", create=True
    )
    create_interface_in_kernel(
        tgen, "r2", "lo2", "2.2.2.2", netmask="255.255.255.255", create=True
    )


def setup_module(mod):
    logger.info("OSPF Multi-Instance:\n {}".format(TOPOLOGY))

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # Starting Routers
    router_list = tgen.routers()

    for router in router_list.values():
        router.load_frr_config()

    # Initialize all routers.
    tgen.start_router()


def teardown_module():
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def test_multi_instance_default_origination():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip("Skipped because of router(s) failure")

    step("Configure a local default route")
    r1 = tgen.gears["r1"]
    static_model.vtysh_cmd(r1, "conf t\nip route 0.0.0.0/0 Null0")

    step("Verify the R1 configuration and install of 'ip route 0.0.0.0/0 Null0'")

    def check_default_route_config():
        return (
            tgen.net["r1"]
            .cmd('vtysh -c "show running" | grep "^ip route 0.0.0.0/0 Null0"')
            .rstrip()
        )

    _, prefix_suppression_cfg = topotest.run_and_expect(
        check_default_route_config, "ip route 0.0.0.0/0 Null0", count=30, wait=1
    )
    assertmsg = "'ip route 0.0.0.0/0 Null0' applied, but not present in configuration"
    assert prefix_suppression_cfg == "ip route 0.0.0.0/0 Null0", assertmsg

    input_dict = {
        "0.0.0.0/0": [
            {
                "prefix": "0.0.0.0/0",
                "prefixLen": 0,
                "protocol": "static",
                "nexthops": [
                    {
                        "blackhole": True,
                    }
                ],
            }
        ]
    }
    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route 0.0.0.0/0 json", input_dict
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = "0.0.0.0/0 not installed on router r1"
    assert result is None, assertmsg

    step(
        "Verify the R1 configuration and advertisement of 'default-information originate'"
    )
    r1.vtysh_cmd("conf t\nrouter ospf\n default-information originate")

    input_dict = {
        "asExternalLinkStates": [
            {
                "lsaType": "AS-external-LSA",
                "linkStateId": "0.0.0.0",
                "advertisingRouter": "1.1.1.1",
                "networkMask": 0,
                "metricType": "E2 (Larger than any link state path)",
                "metric": 10,
                "forwardAddress": "0.0.0.0",
                "externalRouteTag": 0,
            }
        ]
    }
    test_func = partial(
        topotest.router_json_cmp, r1, "show ip ospf database json", input_dict
    )

    r2 = tgen.gears["r2"]
    step("Verify the OSPF instance 1 installation of default route on router 2")
    input_dict = {
        "0.0.0.0/0": [
            {
                "prefix": "0.0.0.0/0",
                "prefixLen": 0,
                "protocol": "ospf",
                "instance": 1,
                "nexthops": [
                    {
                        "ip": "10.1.1.1",
                        "interfaceName": "r2-eth0",
                    }
                ],
            }
        ]
    }
    test_func = partial(
        topotest.router_json_cmp, r2, "show ip route 0.0.0.0/0 json", input_dict
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = "0.0.0.0/0 not installed on router r2"
    assert result is None, assertmsg

    step("Configure OSPF 'default-intformation originate' on router r2 instance 2")
    r2.vtysh_cmd("conf t\nrouter ospf 2\n default-information originate")

    step("Verify r2 instance 2 AS-External default origination")
    input_dict = {
        "ospfInstance": 2,
        "routerId": "2.2.2.2",
        "asExternalLinkStates": [
            {
                "lsaType": "AS-external-LSA",
                "linkStateId": "0.0.0.0",
                "advertisingRouter": "2.2.2.2",
                "networkMask": 0,
                "metricType": "E2 (Larger than any link state path)",
                "tos": 0,
                "metric": 10,
                "forwardAddress": "0.0.0.0",
                "externalRouteTag": 0,
            }
        ],
    }
    test_func = partial(
        topotest.router_json_cmp,
        r2,
        "show ip ospf 2 database external json",
        input_dict,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = "AS-External default not originated by router r2 OSPF instance 2"
    assert result is None, assertmsg

    step("Update the OSPF instance 2 distance so it will be preferred over instance 1")
    r2.vtysh_cmd("conf t\nrouter ospf 2\n distance 15")

    step("Generate a default route from OSPF on r3")
    r3 = tgen.gears["r3"]
    r3.vtysh_cmd("conf t\nrouter ospf\n default-information originate")
    static_model.vtysh_cmd(r3, "conf t\nip route 0.0.0.0/0 Null0")

    step("Verify r3 AS-External default origination on r2")
    input_dict = {
        "ospfInstance": 2,
        "routerId": "2.2.2.2",
        "asExternalLinkStates": [
            {
                "lsaType": "AS-external-LSA",
                "linkStateId": "0.0.0.0",
                "advertisingRouter": "3.3.3.1",
                "length": 36,
                "networkMask": 0,
                "metricType": "E2 (Larger than any link state path)",
                "tos": 0,
                "metric": 10,
                "forwardAddress": "0.0.0.0",
                "externalRouteTag": 0,
            }
        ],
    }
    test_func = partial(
        topotest.router_json_cmp,
        r2,
        "show ip ospf 2 database external json",
        input_dict,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = "AS-External default not originated by router r3 OSPF"
    assert result is None, assertmsg

    step("Verify r3's default installed by OSPF instance 2 is preferred on r2")
    input_dict = {
        "0.0.0.0/0": [
            {
                "prefix": "0.0.0.0/0",
                "prefixLen": 0,
                "protocol": "ospf",
                "instance": 2,
                "distance": 15,
                "nexthops": [
                    {
                        "ip": "10.1.2.3",
                        "interfaceName": "r2-eth1",
                    }
                ],
            }
        ]
    }
    test_func = partial(
        topotest.router_json_cmp, r2, "show ip route 0.0.0.0/0 json", input_dict
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = "0.0.0.0/0 from r3 not installed on router r2"
    assert result is None, assertmsg

    step(
        "Verify that r2's OSPF instance 2 AS-External LSA default is flushed due to default from r3"
    )
    input_dict = {
        "ospfInstance": 2,
        "routerId": "2.2.2.2",
        "asExternalLinkStates": [
            {
                "lsaAge": 3600,
                "lsaType": "AS-external-LSA",
                "linkStateId": "0.0.0.0",
                "advertisingRouter": "2.2.2.2",
                "networkMask": 0,
                "metricType": "E2 (Larger than any link state path)",
                "tos": 0,
                "metric": 10,
                "forwardAddress": "0.0.0.0",
                "externalRouteTag": 0,
            }
        ],
    }
    test_func = partial(
        topotest.router_json_cmp,
        r2,
        "show ip ospf 2 database external json",
        input_dict,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = "AS-External default not flushed by router r2 OSPF instance 2"
    assert result is None, assertmsg

    step("Remove r3's default route and verify that its advertisement is flushed")
    static_model.vtysh_cmd(r3, "conf t\nno ip route 0.0.0.0/0 Null0")
    input_dict = {
        "routerId": "3.3.3.1",
        "asExternalLinkStates": [
            {
                "lsaAge": 3600,
                "lsaType": "AS-external-LSA",
                "linkStateId": "0.0.0.0",
                "advertisingRouter": "3.3.3.1",
                "networkMask": 0,
                "metricType": "E2 (Larger than any link state path)",
                "tos": 0,
                "metric": 10,
                "forwardAddress": "0.0.0.0",
                "externalRouteTag": 0,
            }
        ],
    }
    test_func = partial(
        topotest.router_json_cmp, r3, "show ip ospf database external json", input_dict
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = "AS-External default not flushed by router r3 OSPF"
    assert result is None, assertmsg

    step(
        "Verify that r2's OSPF instance 2 AS-External default is advertised and installed by r3"
    )
    input_dict = {
        "routerId": "3.3.3.1",
        "asExternalLinkStates": [
            {
                "lsaType": "AS-external-LSA",
                "linkStateId": "0.0.0.0",
                "advertisingRouter": "2.2.2.2",
                "networkMask": 0,
                "metricType": "E2 (Larger than any link state path)",
                "tos": 0,
                "metric": 10,
                "forwardAddress": "0.0.0.0",
                "externalRouteTag": 0,
            }
        ],
    }
    test_func = partial(
        topotest.router_json_cmp, r3, "show ip ospf database external json", input_dict
    )
    assertmsg = "AS-External default not originated by r2 OSPF instance 2"
    assert result is None, assertmsg

    step("Verify r2's OSPF instance 2 is AS-External default is installed on r3")
    input_dict = {
        "0.0.0.0/0": [
            {
                "prefix": "0.0.0.0/0",
                "prefixLen": 0,
                "protocol": "ospf",
                "distance": 20,
                "nexthops": [
                    {
                        "ip": "10.1.2.2",
                        "interfaceName": "r3-eth0",
                    }
                ],
            }
        ]
    }
    test_func = partial(
        topotest.router_json_cmp, r3, "show ip route 0.0.0.0/0 json", input_dict
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = "0.0.0.0/0 from router r2 not installed on r3"
    assert result is None, assertmsg


def test_file_load_refused_batch_ends_on_every_instance():
    """A refused vtysh file load ends on every ospfd instance. ospfd sends no Hello between the start and the end of a
    configuration load, for 600 seconds at most. The file holds a static
    route with a table in a VRF other than the default. Static routes are
    mgmtd's, and only the validation of the commit refuses a table outside
    the default VRF: mgmtd refuses the batch at the end of the load, and both
    instances get the start and the end of the load. The load fails, and
    each instance goes on sending Hellos, which shows that its end callback
    ran. The vtysh of the load talks to mgmtd and the two instances only."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip("Skipped because of router(s) failure")

    r2 = tgen.gears["r2"]
    sockdir = "/tmp/vtysh-ospfd"
    path = "/tmp/batch.conf"
    interfaces = {1: "r2-eth0", 2: "r2-eth1"}
    vtysh = "timeout 60 vtysh --vty_socket %s%s "
    bad = "ip route 192.0.2.0/24 blackhole table 5 vrf r2-none"
    good = "ip route 192.0.2.0/24 blackhole table 5"

    def hello_out(instance):
        "Hellos sent by one instance: a vtysh of its own, the show has no instance."
        out = r2.cmd_raises(
            (vtysh % (sockdir, instance)) + "-c 'show ip ospf interface traffic json'"
        )
        return json.loads(out)[interfaces[instance]]["helloOut"]

    def sends_hellos(instance, sent):
        return hello_out(instance) > sent

    def expect_hellos(instance, sent):
        "True when the instance sent a Hello after the count sent."
        return topotest.run_and_expect(
            partial(sends_hellos, instance, sent), True, count=30, wait=1
        )[0]

    def load(name, line):
        r2.cmd_raises("echo '%s' > %s" % (line, path))
        status, out, err = r2.net.cmd_status(
            (vtysh % (sockdir, "")) + "-f " + path, warn=False
        )
        logger.info("%s: %d\n%s%s", name, status, out, err)
        return status, out + err

    try:
        step("Give vtysh mgmtd and the two instances of r2, and each instance alone")
        r2.cmd_raises("mkdir -p %s %s1 %s2" % (sockdir, sockdir, sockdir))
        r2.cmd_raises("ln -sf /var/run/frr/mgmtd.vty %s/" % sockdir)
        for instance in interfaces:
            sock = "/var/run/frr/ospfd-%d.vty" % instance
            r2.cmd_raises("ln -sf %s %s/" % (sock, sockdir))
            r2.cmd_raises("ln -sf %s %s%d/" % (sock, sockdir, instance))

        step("Both instances send Hellos, and take a file load")
        for instance in interfaces:
            assert expect_hellos(instance, hello_out(instance)), instance
        status, out = load("good", good)
        assert status == 0, out
        for instance in interfaces:
            assert expect_hellos(instance, hello_out(instance)), instance

        step("Load a file whose batch mgmtd refuses")
        status, out = load("refused", bad)
        sent = {instance: hello_out(instance) for instance in interfaces}
        assert out.count("table param only available in the default VRF") >= 1, out

        step("Every instance ended the load and sends Hellos, the load failed")
        problems = [
            "instance %d sent no Hello in 30 s after the refused load" % instance
            for instance in interfaces
            if not expect_hellos(instance, sent[instance])
        ]
        # 124 would be the timeout
        if status in (0, 124):
            problems.append("status %d" % status)
        assert not problems, "%s\n%s" % ("\n".join(problems), out)
    finally:
        # a load that works ends the configuration load on both instances
        load("cleanup", "no " + good)
        r2.cmd("rm -rf %s %s1 %s2 %s" % (sockdir, sockdir, sockdir, path))


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
