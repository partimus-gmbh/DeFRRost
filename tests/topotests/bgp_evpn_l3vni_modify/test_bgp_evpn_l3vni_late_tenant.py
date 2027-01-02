#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A tenant's BGP instance that comes after zebra sent the tenant's subnet
prefixes: the bridge domain's subnet is a type 5 route at the peer once the
L3VNI is up, whichever daemon applied the commit first.

- PE1: vrf-red has a bridge domain and neither BGP nor an L3VNI. One commit
  gives it the L3VNI and the bridge domain the subnet's announcement, while
  the L3VNI's SVI is down. Which daemon applies first is not chosen here.
  Nothing asks zebra for a replay by hand.
- PE2: vrf-red's BGP instance is there and its L3VNI is down. The replay of
  the bridge domain, asked for by hand, brings its subnet once: bgpd's log
  has it between the ends of two such replays. No commit makes a bgpd that
  lost the prefix beside a zebra that did not change, so the message itself
  is what is looked for.
- PE2: vrf-red gets another Linux VRF, then a third one after the kernel
  renamed the second: its L3VNI is up there, the same instance, and its
  subnet is a type 5 route at PE1.
- PE1: the L3VNI's SVI goes down, then the tenant's VRF goes, each while
  bgpd is down: bgpd comes back and PE2 has no type 5 route, and has it
  again once the device is back.

The topology and the routers' frr.conf are those of
test_bgp_evpn_l3vni_modify.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.evpn import evpn_zebra_replay_ask
from lib.mgmt_edit import config_loads_ok, edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.ospfd, pytest.mark.mgmtd]

SERVICES = "/frr-services:services"
L3VNI = 3210
L3_SVI = "vlan61"
# the bridge domain's subnet at each PE
SUBNETS = {"PE1": "10.110.1.0/24", "PE2": "10.110.2.0/24"}
GATEWAYS = {"PE1": "10.110.1.1/24", "PE2": "10.110.2.1/24"}
LOOPBACKS = {"PE1": "10.10.10.10", "PE2": "10.30.30.30"}
# ids of the replays asked for by hand, of the range bgpd itself never uses
REPLAY_IDS = (0xF0000001, 0xF0000002)


def make_devices(router):
    """vrf-red with a bridge domain of VNI 110, up, and the devices of the
    L3VNI, whose SVI stays down."""
    local = LOOPBACKS[router.name]
    commands = ["ip link add vrf-red type vrf table 1001", "ip link set vrf-red up"]
    for vni, vid in ((110, 110), (L3VNI, 61)):
        commands += [
            f"ip link add br{vni} type bridge stp_state 0 vlan_filtering 1",
            f"ip link set br{vni} up",
            f"ip link add vxlan{vni} type vxlan id {vni} dstport 4789 local {local} nolearning",
            f"ip link set vxlan{vni} master br{vni}",
            f"bridge vlan add vid {vid} dev br{vni} self",
            f"bridge vlan del vid 1 dev vxlan{vni}",
            f"bridge vlan add vid {vid} dev vxlan{vni} pvid untagged",
            f"ip link set vxlan{vni} up",
            f"ip link add link br{vni} name vlan{vid} type vlan id {vid}",
            f"ip link set vlan{vid} master vrf-red",
        ]
    commands += [
        f"ip address add {GATEWAYS[router.name]} dev vlan110",
        "ip link set vlan110 up",
    ]
    for command in commands:
        router.cmd_raises(command)


def red_entry(l3vni=None):
    entry = {"name": "vrf-red", "type": "tenant"}
    if l3vni:
        entry["frr-services:l3vpn"] = {
            "domain": [{"name": "dc", "evpn": {"l3vni": l3vni}}]
        }
    return ("merge", vrf_xpath("vrf-red"), {"frr-vrf:vrf": [entry]})


def bridge_domain(subnet=None):
    evpn = {"vni": 110}
    if subnet:
        evpn["advertise-subnet-prefix-route"] = subnet
    vpls = {"name": "bd110", "vrf": "vrf-red", "domain": [{"name": "dc", "evpn": evpn}]}
    return ("merge", SERVICES, {"frr-services:services": {"vpls": [vpls]}})


def expect(check, what):
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, f"{what}: {result}"


def vni_state(router, vni, **want):
    "show evpn vni N json has the values of want"

    def check():
        got = router.vtysh_cmd(f"show evpn vni {vni} json", isjson=True) or {}
        return topotest.json_cmp(got, want)

    return check


def red_instance(router):
    "bgpd has an instance of vrf-red"

    def check():
        got = router.vtysh_cmd("show bgp vrfs json", isjson=True) or {}
        return None if "vrf-red" in got.get("vrfs", {}) else "not yet"

    return check


def subnet_at(peer, subnet):
    "the subnet is a type 5 route at the peer"
    address, length = subnet.split("/")
    route = f"[5]:[0]:[{length}]:[{address}]"

    def check():
        got = peer.vtysh_cmd("show bgp l2vpn evpn route type prefix json", isjson=True)
        for entry in (got or {}).values():
            if isinstance(entry, dict) and route in entry:
                return None
        return f"no {route}"

    return check


def replay_of_the_bridge_domain(router, ident):
    """Ask zebra for the replay of bd110 with the id ident, wait for its end in
    bgpd's log, return the log's lines up to it."""
    evpn_zebra_replay_ask(router, f"vni 110 id {ident}")
    end = f"EVPN replay {ident} of "
    lines = []

    def check():
        lines[:] = router.run(f"cat {router.gearlogdir}/bgpd.log").splitlines()
        return None if any(end in line for line in lines) else f"no '{end}'"

    expect(check, "the end of the replay in bgpd's log")
    return lines[: next(i for i, line in enumerate(lines) if end in line)]


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")

    tgen = Topogen({"s1": ("PE1", "P1"), "s2": ("P1", "PE2")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    for name in SUBNETS:
        make_devices(tgen.gears[name])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip("skipped because of previous test failure")


def test_the_configuration_loads(tgen):
    for router in tgen.routers().values():
        config_loads_ok(router)


def test_tenant_and_announcement_in_one_commit(tgen):
    "PE1: the L3VNI, the BGP instance it makes and the announcement come together"
    pe1, pe2 = tgen.gears["PE1"], tgen.gears["PE2"]

    edits_ok(pe1, [red_entry(), bridge_domain()])
    expect(vni_state(pe1, 110, tenantVrf="vrf-red"), "the bridge domain is in vrf-red")
    edits_ok(pe1, [red_entry(l3vni=L3VNI), bridge_domain("enable")])
    expect(vni_state(pe1, L3VNI, state="Down"), "the L3VNI is down")
    expect(red_instance(pe1), "bgpd's instance")

    pe1.cmd_raises(f"ip link set {L3_SVI} up")
    expect(vni_state(pe1, L3VNI, state="Up"), "the L3VNI is up")
    expect(subnet_at(pe2, SUBNETS["PE1"]), "PE1's subnet at PE2")


def test_replay_while_the_l3vni_is_down(tgen):
    "PE2: the replay of the bridge domain brings its subnet, the L3VNI is down"
    pe1, pe2 = tgen.gears["PE1"], tgen.gears["PE2"]

    edits_ok(pe2, [red_entry(l3vni=L3VNI), bridge_domain("enable")])
    expect(vni_state(pe2, 110, tenantVrf="vrf-red"), "the bridge domain is in vrf-red")
    expect(vni_state(pe2, L3VNI, state="Down"), "the L3VNI is down")
    expect(red_instance(pe2), "bgpd's instance")

    # the first replay's end is behind everything zebra sent for the commit
    pe2.vtysh_cmd("debug bgp zebra")
    before = replay_of_the_bridge_domain(pe2, REPLAY_IDS[0])
    after = replay_of_the_bridge_domain(pe2, REPLAY_IDS[1])
    pe2.vtysh_cmd("no debug bgp zebra")
    prefix = f"Recv prefix {SUBNETS['PE2']} ADD on vrf vrf-red"
    got = [line for line in after[len(before) :] if prefix in line]
    assert len(got) == 1, f"'{prefix}' came {len(got)} times with the replay, not once"
    expect(vni_state(pe2, L3VNI, state="Down"), "the L3VNI is still down")

    pe2.cmd_raises(f"ip link set {L3_SVI} up")
    expect(vni_state(pe2, L3VNI, state="Up"), "the L3VNI is up")
    expect(subnet_at(pe1, SUBNETS["PE2"]), "PE2's subnet at PE1")


def subnet_gone(peer, subnet):
    "the peer has no type 5 route of the subnet"
    there = subnet_at(peer, subnet)

    def check():
        return None if there() else f"{subnet} is still there"

    return check


def red_instance_id(router):
    "zebra's L3 instance of vrf-red, None without one"
    dom = router.vtysh_cmd("show evpn domain json", isjson=True) or {}
    for inst in dom.get("instances", []):
        if inst.get("kind") == "L3" and inst.get("entry") == "vrf-red":
            return inst.get("incarnation")
    return None


def session_up(router, neighbor):
    "bgpd's session with the neighbor is up"

    def check():
        got = router.vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True) or {}
        want = {"peers": {neighbor: {"state": "Established"}}}
        return topotest.json_cmp(got, want)

    return check


def set_linux_vrf(router, name):
    "vrf-red's Linux VRF is name, its SVIs move there"
    entry = {"name": "vrf-red", "type": "tenant", "linux-vrf": name}
    edit_ok(router, "merge", vrf_xpath("vrf-red"), {"frr-vrf:vrf": [entry]})
    for svi in ("vlan110", L3_SVI):
        router.cmd_raises(f"ip link set {svi} master {name}")


def test_tenant_gets_another_linux_vrf(tgen):
    "PE2: vrf-red's Linux VRF is vrf-b, then vrf-c after the kernel renamed vrf-b"
    pe1, pe2 = tgen.gears["PE1"], tgen.gears["PE2"]

    before = red_instance_id(pe2)
    assert before is not None, "PE2: zebra has no L3 instance of vrf-red"
    for name, table in (("vrf-b", 1002), ("vrf-c", 1003)):
        pe2.cmd_raises(f"ip link add {name} type vrf table {table}")
        pe2.cmd_raises(f"ip link set {name} up")
    set_linux_vrf(pe2, "vrf-b")
    expect(
        vni_state(pe2, L3VNI, state="Up", tenantVrf="vrf-b"), "the L3VNI is up in vrf-b"
    )
    expect(subnet_at(pe1, SUBNETS["PE2"]), "PE2's subnet at PE1 from vrf-b")
    assert red_instance_id(pe2) == before, "PE2: vrf-red has another L3 instance"

    pe2.cmd_raises("ip link set vrf-b down")
    pe2.cmd_raises("ip link set vrf-b name vrf-b2")
    pe2.cmd_raises("ip link set vrf-b2 up")
    set_linux_vrf(pe2, "vrf-c")
    expect(
        vni_state(pe2, L3VNI, state="Up", tenantVrf="vrf-c"), "the L3VNI is up in vrf-c"
    )
    expect(subnet_at(pe1, SUBNETS["PE2"]), "PE2's subnet at PE1 from vrf-c")
    assert red_instance_id(pe2) == before, "PE2: vrf-red has another L3 instance"


def test_l3vni_down_while_bgpd_is_away(tgen):
    "PE1: the SVI down, then the VRF gone while bgpd is down"
    pe1, pe2 = tgen.gears["PE1"], tgen.gears["PE2"]

    expect(subnet_at(pe2, SUBNETS["PE1"]), "PE1's subnet at PE2")
    kill_router_daemons(tgen, "PE1", ["bgpd"])
    pe1.cmd_raises(f"ip link set {L3_SVI} down")
    expect(vni_state(pe1, L3VNI, state="Down"), "the SVI down, the L3VNI is down")
    start_router_daemons(tgen, "PE1", ["bgpd"])
    expect(session_up(pe2, LOOPBACKS["PE1"]), "the session with the new bgpd")
    expect(subnet_gone(pe2, SUBNETS["PE1"]), "no subnet of a tenant that is down")
    pe1.cmd_raises(f"ip link set {L3_SVI} up")
    expect(subnet_at(pe2, SUBNETS["PE1"]), "the SVI up, PE1's subnet at PE2")

    kill_router_daemons(tgen, "PE1", ["bgpd"])
    pe1.cmd_raises("ip link del vrf-red")
    expect(vni_state(pe1, L3VNI, state="Down"), "the VRF gone, the L3VNI is down")
    start_router_daemons(tgen, "PE1", ["bgpd"])
    expect(session_up(pe2, LOOPBACKS["PE1"]), "the session with the second new bgpd")
    expect(subnet_gone(pe2, SUBNETS["PE1"]), "no subnet of a tenant without its VRF")
    for command in (
        "ip link add vrf-red type vrf table 1001",
        "ip link set vrf-red up",
        "ip link set vlan110 master vrf-red",
        f"ip link set {L3_SVI} master vrf-red",
    ):
        pe1.cmd_raises(command)
    expect(vni_state(pe1, L3VNI, state="Up"), "the VRF back, the L3VNI is up")
    expect(subnet_at(pe2, SUBNETS["PE1"]), "the VRF back, PE1's subnet at PE2")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
