#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An IP-VRF of a model bgpd (r1: zebra, mgmtd, bgpd --model) whose L3VNI has
no device at zebra:

- declared by the commit that turns EVPN on, bgpd asks zebra for the
  full replay and nothing of the IP-VRF alone; zebra's replay brings no
  L3VNI of it, bgpd takes that as zebra's answer for the IP-VRF;
- commits that do not touch it ask nothing more: zebra's count of IP-VRF
  replay requests (show zebra client json) grows by the one request of a
  test command sent after them, the marker (zebra takes one session's
  requests in order);
- the device made: zebra sends the L3VNI by itself, the IP-VRF is
  published without another request.

r1 has the VRF BLUE without any device of its L3VNI 4002. r2 is a
VTEP, the session peer.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.evpn import evpn_zebra_replay_ask
from lib.mgmt_edit import edit_ok, edits_ok, vrf_edits, VRF_LIST
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, merge_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}

BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": "10.0.0.1",
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1.2", "remote-as": 65000}],
    }
}

SERVICES = {
    VRF_LIST: [
        {
            "name": "BLUE",
            "type": "tenant",
            "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": {"l3vni": 4002}}]},
        }
    ],
    MODULE: {
        "domain": [
            {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
        ]
    },
}


def connect_retry(seconds):
    "The tree of the base instance's connect-retry timer: a commit unrelated to EVPN."
    return {
        "frr-bgp:bgp": {"neighbor-defaults": {"timers": {"connect-retry": seconds}}}
    }


def add_vrf(router, vrf, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    router.cmd_raises("ip link set %s up" % vrf)


def add_l3vni(router, vni, vrf):
    "The L3VNI vni of vrf: VXLAN device vxlan<vni> in the bridge br<vni>, the SVI."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set vxlan%d up" % vni)


def build_topo(tgen):
    "r1 and r2 on s1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    add_vrf(r1, "BLUE", 20)
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf_absent/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "ipvrf_absent/r2/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


#
# what the routers show
#


def ipvrf_requests(r1):
    """The IP-VRF replay requests zebra took from the asynchronous BGP
    client (show zebra client json). A reply without them fails."""
    out = json.loads(r1.vtysh_cmd("show zebra client json"))
    for client in out.get("bgp", []):
        if client.get("asynchronous"):
            return client["evpn"]["replayRequest"]["ipVrf"]
    raise AssertionError("no asynchronous BGP client at zebra: %s" % out)


def requests_reach(r1, want):
    "A check: zebra took at least want IP-VRF replay requests."

    def check():
        got = ipvrf_requests(r1)
        return None if got >= want else "%d IP-VRF replay requests" % got

    return check


def vrf_l3vni(r1, vrf, want):
    "A check: bgpd runs the instance of vrf with the L3VNI want."

    def check():
        out = json.loads(r1.vtysh_cmd("show bgp vrfs %s json" % vrf))
        assert isinstance(out, dict), "show bgp vrfs %s: %s" % (vrf, out)
        got = out.get(vrf, {}).get("l3vni")
        return None if got == want else "instance of %s: l3vni %s" % (vrf, got)

    return check


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def backends(r1, names):
    "A check: the daemons names are backends of mgmtd."

    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        missing = [n for n in names if n not in out]
        return None if not missing else "backends %s: %s" % (missing, out)

    return check


def bgpd_log(r1):
    return r1.run("cat %s/bgpd.log" % r1.gearlogdir)


#
# the tests
#


def test_absent_ipvrf_asked_once(tgen):
    """BLUE declared without a device of its L3VNI, in the commit that turns
    EVPN on: bgpd asks for the full replay only, which ends BLUE's wait
    without the L3VNI."""
    r1 = tgen.gears["r1"]
    expect(backends(r1, ["bgpd", "zebra"]), "bgpd or zebra is no backend")
    merge_base(r1, BASE)
    expect(lambda: check_session(tgen), "no session")
    edits_ok(r1, vrf_edits("merge", SERVICES))
    expect(
        lambda: None
        if "IP-VRF VNI 4002 done, zebra has no device of it" in bgpd_log(r1)
        else "BLUE still waits for zebra's answer",
        "bgpd did not take zebra's replay as BLUE's answer",
    )
    expect(vrf_l3vni(r1, "BLUE", 0), "BLUE published without a device")
    got = ipvrf_requests(r1)
    assert got == 0, "bgpd asked %d IP-VRF replays beside the full one" % got


def test_unrelated_commits_ask_nothing(tgen):
    """Two commits of the base instance's connect-retry, then the marker
    (a test command's IP-VRF replay request): zebra took exactly the
    marker's request since."""
    r1 = tgen.gears["r1"]
    before = ipvrf_requests(r1)
    edit_ok(r1, "merge", BGP, connect_retry(2))
    edit_ok(r1, "merge", BGP, connect_retry(1))
    evpn_zebra_replay_ask(r1, "vrf MARKER")
    expect(requests_reach(r1, before + 1), "zebra did not take the marker")
    got = ipvrf_requests(r1)
    assert got == before + 1, "unrelated commits asked %d IP-VRF replays" % (
        got - before - 1
    )


def test_device_made_publishes_without_a_request(tgen):
    """BLUE's L3VNI device made: zebra sends the L3VNI by itself, BLUE is
    published, bgpd asked for nothing."""
    r1 = tgen.gears["r1"]
    before = ipvrf_requests(r1)
    add_l3vni(r1, 4002, "BLUE")
    expect(vrf_l3vni(r1, "BLUE", 4002), "BLUE not published with its device")
    assert ipvrf_requests(r1) == before, "bgpd asked for BLUE's replay"


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
