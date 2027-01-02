#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_evpn_ead_evi_routes.py
#
# Copyright (c) 2024 by
# Nvidia, Inc.
# Rajasekar Raja
#

"""
Test BGP EVPN EAD-EVI route generation with disable-ead-evi-tx knob
"""

import os
import sys
import json
import time
from functools import partial

import subprocess

import pytest

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import shutdown_bringup_interface_in_kernel
from lib.mgmt_edit import config_loads_ok, edit_ok

# The routers run bgpd --model: BGP and EVPN are the YANG section of their
# frr.conf, and a change of a test is a commit of the tree.
MULTIHOMING = "/frr-services:services/domain[name='dc']/evpn/multihoming"


INJ_IP = "10.0.1.3"
INJECTOR = os.path.join(CWD, "../lib/bgp_evpn_inject.py")
INJECTED = {"process": None}
DEFAULT_BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# tor1's second ES, on hostbond2 (made by its test)
ES2_SYS_MAC = "44:38:39:ff:ff:02"
ES2_ESI = "03:44:38:39:ff:ff:02:00:00:02"


def build_topo(tgen):
    """
    Simple topology with 2 TORs and 1 spine for EVPN multihoming
    - Both TORs have same ES configured
    - Each TOR has 3 VNIs (1001, 1002, 1003)
    - This generates EAD-EVI routes that can be tested
    """

    tgen.add_router("tor1")
    tgen.add_router("tor2")
    tgen.add_router("spine")

    # Connect TORs to spine
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["tor1"])
    switch.add_link(tgen.gears["spine"])
    # sends hand-made EVPN routes to tor1 (lib/bgp_evpn_inject.py)
    tgen.add_host("inj", "%s/24" % INJ_IP, "via 10.0.1.1")
    switch.add_link(tgen.gears["inj"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["tor2"])
    switch.add_link(tgen.gears["spine"])


def setup_module(module):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, module.__name__)
    tgen.start_topology()

    # Configure VxLAN and ES on TORs
    for tor_name in ["tor1", "tor2"]:
        tor = tgen.gears[tor_name]
        tor_ip = "1.1.1.1" if tor_name == "tor1" else "2.2.2.2"

        # Create VLAN-aware bridge
        tor.run("ip link add dev bridge type bridge stp_state 0")
        tor.run("ip link set dev bridge type bridge vlan_filtering 1")
        tor.run("ip link set dev bridge type bridge mcast_snooping 0")
        shutdown_bringup_interface_in_kernel(tor.tgen, tor.name, "bridge", True)
        tor.run("/sbin/bridge vlan add vid 1001 dev bridge self")
        tor.run("/sbin/bridge vlan add vid 1002 dev bridge self")
        tor.run("/sbin/bridge vlan add vid 1003 dev bridge self")

        # Create bond interface for ES
        tor.run("ip link add dev hostbond1 type bond mode 802.3ad")
        tor.run("ip link set dev hostbond1 type bond ad_actor_system 44:38:39:ff:ff:01")
        shutdown_bringup_interface_in_kernel(tor.tgen, tor.name, "hostbond1", True)

        # Add bond to bridge with VLANs
        tor.run("ip link set dev hostbond1 master bridge")
        tor.run("/sbin/bridge vlan del vid 1 dev hostbond1")
        tor.run("/sbin/bridge vlan add vid 1001 dev hostbond1")
        tor.run("/sbin/bridge vlan add vid 1002 dev hostbond1")
        tor.run("/sbin/bridge vlan add vid 1003 dev hostbond1")

        # Create VxLAN interfaces for 3 VNIs
        for vni in [1001, 1002, 1003]:
            tor.run(
                f"ip link add dev vx-{vni} type vxlan id {vni} dstport 4789 local {tor_ip} nolearning"
            )
            shutdown_bringup_interface_in_kernel(tor.tgen, tor.name, f"vx-{vni}", True)
            tor.run(f"ip link set dev vx-{vni} master bridge")
            tor.run(f"/sbin/bridge link set dev vx-{vni} neigh_suppress on")
            tor.run(f"/sbin/bridge link set dev vx-{vni} learning off")
            tor.run(f"/sbin/bridge vlan del vid 1 dev vx-{vni}")
            tor.run(f"/sbin/bridge vlan add vid {vni} dev vx-{vni}")
            tor.run(f"/sbin/bridge vlan add vid {vni} untagged pvid dev vx-{vni}")

    router_list = tgen.routers()
    for router in router_list.values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])

    tgen.start_router()


def teardown_module(_mod):
    tgen = get_topogen()
    _stop_injector()
    tgen.stop_topology()


def test_the_configuration_loads():
    "frr.conf, its YANG section with the BGP and EVPN tree included, loaded without a refusal."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for router in tgen.routers().values():
        config_loads_ok(router)


def count_ead_routes_by_type(router):
    """
    Count EAD-ES and EAD-EVI routes
    EAD-ES: [1]:[4294967295]:... (eth-tag = MAX_ET)
    EAD-EVI: [1]:[0]:... or other non-MAX eth-tags

    Note: In the output we're looking at lines like:
    *>  [1]:[0]:[ESI]:[128]:[IP]:[Frag] - EAD-EVI
    *>  [1]:[4294967295]:[ESI]:[128]:[IP]:[Frag] - EAD-ES
    """
    output = router.vtysh_cmd("show bgp l2vpn evpn route type ead")

    ead_es_count = 0
    ead_evi_count = 0

    for line in output.splitlines():
        if "*>" in line and "[1]:[" in line:
            # Extract the eth-tag which is the second field after [1]:
            try:
                idx = line.find("[1]:[")
                if idx >= 0:
                    rest = line[idx + 5 :]
                    eth_tag_str = rest.split("]")[0]
                    eth_tag = int(eth_tag_str)

                    if eth_tag == 4294967295:
                        ead_es_count += 1
                    else:
                        ead_evi_count += 1
            except:
                pass

    return ead_es_count, ead_evi_count


def test_evpn_ead_evi_routes_initial():
    """
    Verify EAD routes are generated with multiple VNIs
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["tor1"]

    def check_bgp_summary():
        output = router.vtysh_cmd("show bgp summary json")
        try:
            data = json.loads(output)
            if "ipv4Unicast" in data:
                peers = data["ipv4Unicast"]["peers"]
                for peer in peers.values():
                    if peer.get("state") != "Established":
                        return False
                return True
        except:
            return False
        return False

    test_fn = partial(check_bgp_summary)
    _, result = topotest.run_and_expect(
        lambda: check_bgp_summary(), True, count=20, wait=3
    )

    ead_es, ead_evi = count_ead_routes_by_type(router)
    assertmsg = "No EAD-EVI routes found, VNI/ES-EVI may not be configured properly. ES: {}, EVI: {}".format(
        ead_es, ead_evi
    )
    assert ead_evi > 0, assertmsg


def test_evpn_disable_ead_evi_tx():
    """
    Test disable-ead-evi-tx knob

    Expected behavior:
    - Initial: EAD-EVI routes present (3 routes for 3 VNIs)
    - After disable-ead-evi-tx: EAD-EVI routes withdrawn (count = 0)
    - After no disable-ead-evi-tx: EAD-EVI routes restored

    Note: EAD-ES routes may not be present since bond has no members
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["tor1"]

    initial_es, initial_evi = count_ead_routes_by_type(router)
    if initial_evi == 0:
        pytest.skip("No EAD-EVI routes, cannot test disable-ead-evi-tx")

    # classic: disable-ead-evi-tx
    edit_ok(
        router,
        "merge",
        "/frr-services:services",
        {
            "frr-services:services": {
                "domain": [
                    {
                        "name": "dc",
                        "evpn": {"multihoming": {"ead-evi-send": "disable"}},
                    }
                ]
            }
        },
    )

    def check_ead_evi_withdrawn():
        _, ead_evi = count_ead_routes_by_type(router)
        return ead_evi == 0

    test_fn = partial(check_ead_evi_withdrawn)
    _, result = topotest.run_and_expect(test_fn, True, count=20, wait=3)
    disabled_es, disabled_evi = count_ead_routes_by_type(router)
    assertmsg = "EAD-EVI routes not withdrawn: had {}, still have {}".format(
        initial_evi, disabled_evi
    )
    assert disabled_evi == 0, assertmsg

    # classic: no disable-ead-evi-tx; unset is enable
    edit_ok(router, "remove", MULTIHOMING + "/ead-evi-send")

    def check_ead_evi_restored():
        _, ead_evi = count_ead_routes_by_type(router)
        return ead_evi == initial_evi

    test_fn = partial(check_ead_evi_restored)
    _, result = topotest.run_and_expect(test_fn, True, count=20, wait=3)
    final_es, final_evi = count_ead_routes_by_type(router)
    assertmsg = "EAD-EVI routes not restored: expected {}, got {}".format(
        initial_evi, final_evi
    )
    assert final_evi == initial_evi, assertmsg


def _es(router, esi):
    "router's show of the ES esi, {} where it has none."
    try:
        out = json.loads(router.vtysh_cmd("show bgp l2vpn evpn es %s json" % esi))
    except ValueError:
        return {}
    if isinstance(out, list):
        out = out[0] if out else {}
    return out if isinstance(out, dict) else {}


def _es_up(router, esi):
    es = _es(router, esi)
    return "local" in es.get("type", []) and "up" in es.get("flags", [])


def _esr_vteps(router, esi):
    "The VTEPs of the ES esi whose ES route router selected."
    return sorted(
        vtep.get("vtep_ip")
        for vtep in _es(router, esi).get("vteps", [])
        if "esr" in vtep.get("flags", [])
    )


def _start_injector(tgen):
    inj = tgen.gears["inj"]
    logfile = os.path.join(inj.logdir, "inj", "bgp_evpn_inject.log")
    os.makedirs(os.path.dirname(logfile), exist_ok=True)
    INJECTED["process"] = inj.popen(
        ["python3", INJECTOR, INJ_IP, "10.0.1.1", "65000"],
        stdin=subprocess.PIPE,
        stdout=open(logfile, "a"),
        stderr=subprocess.STDOUT,
        universal_newlines=True,
    )


def _stop_injector():
    process = INJECTED["process"]
    INJECTED["process"] = None
    if process is not None:
        process.terminate()
        process.wait()


def _inject(line):
    process = INJECTED["process"]
    process.stdin.write(line + "\n")
    process.stdin.flush()


def _injector_established(router):
    out = json.loads(router.vtysh_cmd("show bgp neighbors %s json" % INJ_IP) or "{}")
    return out.get(INJ_IP, {}).get("bgpState") == "Established"


def _expect(func, want, what, count=30):
    _, got = topotest.run_and_expect(func, want, count=count, wait=1)
    assert got == want, "%s: %s" % (what, got)


def test_es_route_of_another_router_after_the_local_es_goes():
    """tor1's ES 2 is up and has its ES route. The injector inj, an iBGP
    neighbor of tor1, sends an ES route of the same ESI and originating
    router with its own next hop: the local path wins in the ES's table.
    The ES goes down: the local path goes, the imported one is selected
    (inj is a VTEP of the ES by its ES route), and its withdrawal later
    is an import like any other: bgpd runs on."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    tor1 = tgen.gears["tor1"]

    tor1.run("ip link add dev hostbond2 type bond mode active-backup")
    tor1.run("ip link add dev es2port type dummy")
    tor1.run("ip link set dev es2port master hostbond2")
    tor1.run("ip link set dev es2port up")
    tor1.run("ip link set dev hostbond2 up")
    tor1.vtysh_multicmd(
        "configure terminal\ninterface hostbond2\nevpn mh es-id 2\n"
        "evpn mh es-sys-mac %s\n" % ES2_SYS_MAC
    )
    _expect(lambda: _es_up(tor1, ES2_ESI), True, "tor1: ES 2 is not up")
    originator = _es(tor1, ES2_ESI).get("originator_ip")
    assert originator, "tor1: ES 2 has no originating router"

    neighbor = {
        "address": INJ_IP,
        "remote-as": 65000,
        "address-family": {"l2vpn-evpn": {"admin-state": "enable"}},
    }
    edit_ok(tor1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": {"neighbor": [neighbor]}})
    _start_injector(tgen)
    _expect(
        lambda: _injector_established(tor1),
        True,
        "tor1: the session to the injector is not up",
        count=60,
    )

    esi = ES2_ESI.replace(":", "")
    _inject("es %s %s" % (esi, originator))
    rd = "%s:9999" % INJ_IP

    def injected():
        out = json.loads(
            tor1.vtysh_cmd("show bgp l2vpn evpn route rd %s json" % rd) or "{}"
        )
        return bool(out.get(rd))

    _expect(injected, True, "tor1: the ES route of the injector did not arrive")
    _expect(
        lambda: _esr_vteps(tor1, ES2_ESI),
        [],
        "tor1: the local ES route lost to the injector's",
        count=5,
    )

    tor1.run("ip link set dev hostbond2 down")
    _expect(lambda: _es_up(tor1, ES2_ESI), False, "tor1: ES 2 stays up")
    _expect(
        lambda: _esr_vteps(tor1, ES2_ESI),
        [INJ_IP],
        "tor1: the injector's ES route was not selected after the local one went",
    )

    _inject("esdel %s %s" % (esi, originator))
    _expect(
        lambda: _esr_vteps(tor1, ES2_ESI),
        [],
        "tor1: the injector's withdrawn ES route stays selected",
    )
    assert not tgen.routers_have_failure(), tgen.errors

    _stop_injector()
    edit_ok(
        tor1,
        "remove",
        DEFAULT_BGP + "/neighbor[address='%s']" % INJ_IP,
    )
    tor1.vtysh_multicmd(
        "configure terminal\ninterface hostbond2\nno evpn mh es-id 2\n"
        "no evpn mh es-sys-mac %s\n" % ES2_SYS_MAC
    )
    tor1.run("ip link del dev hostbond2")
    tor1.run("ip link del dev es2port")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
