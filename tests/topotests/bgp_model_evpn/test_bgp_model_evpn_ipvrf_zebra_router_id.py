#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The automatic RDs of a model bgpd (r1: zebra, mgmtd, bgpd --model) whose
base instance writes no router-id: they take the router ID zebra gives
bgpd, 10.0.0.1 (r1's loopback), and 10.0.0.5 once the loopback has that
address too. The commit rules read the tree alone: a configured ipv4 RD
that is an automatic RD of zebra's router ID is accepted, and bgpd keeps
it apart at runtime. The automatic RD holds the index, the configured
one's IP-VRF originates nothing and shows the conflict on its L3VNI
(`show bgp l2vpn evpn vni 4002 json`: modelReason, rdConflict with the RD
and its holder). With a router-id written in the tree the same RD is
refused at the commit.

zebra's router ID then moves onto a configured RD, and bgpd is started
again twice, once with zebra reaching it before mgmtd's configuration and
once after: it takes the whole tree both times, with the same IP-VRF in
conflict. A static EVPN route under BLUE's configured RD is refused,
and one at RED's route under RED's automatic RD leaves RED's path alone.

r1 has the VRFs RED (L3VNI 4001, the subnet 10.10.1.0/24 on red1) and BLUE
(L3VNI 4002, 10.10.2.0/24 on blue1). r2 is a VTEP with both L3VNIs,
the observer.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import backend_init_held, edit_ok, edit_refused
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
RED_NET = "10.10.1.0"
BLUE_NET = "10.10.2.0"
# what the commit rules answer to an RD of BLUE that is RED's automatic RD
TAKEN = (
    "rd ipv4 %s of the IP-VRF of l3vpn BLUE is the automatic RD of the"
    " IP-VRF of l3vpn RED: the router-id of l3vpn default and the index make"
    " this RD: write another RD or index"
)
# the VRFs zebra announces: the default VRF, RED and BLUE
ZEBRA_VRFS = 3

# the base instance without a router-id: bgpd takes zebra's
BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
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

# the tenant's BGP: its connected subnets as routes of the VRF
REDISTRIBUTE = {
    "address-family": {"ipv4-unicast": {"redistribute": [{"protocol": "connected"}]}}
}


def tenant(name, l3vni, rd=None):
    "The l3vpn name on the VRF name: its IP-VRF in dc advertising, with rd."
    ipvrf = {"l3vni": l3vni, "ip-prefix-routes": {"ipv4": {"advertise": "enable"}}}
    if rd:
        ipvrf["rd"] = rd
    return {
        "name": name,
        "domain": [{"name": "dc", "evpn": ipvrf}],
        "frr-bgp:bgp": REDISTRIBUTE,
    }


def ipv4_rd(address, number):
    return {"ipv4": {"administrator": address, "assigned-number": number}}


def services(blue_rd=None, red_rd=None):
    "The domain dc, RED with red_rd and BLUE with blue_rd (None: automatic)."
    return {
        MODULE: {
            "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
            "l3vpn": [tenant("RED", 4001, red_rd), tenant("BLUE", 4002, blue_rd)],
        }
    }


def add_vrf(router, vrf, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    router.cmd_raises("ip link set %s up" % vrf)


def add_l3vni(router, vni, vrf):
    "The L3VNI vni of vrf: VXLAN device vxlan<vni> in the bridge br<vni>, the SVI."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_subnet(router, name, vrf, address):
    "A dummy device name in vrf with address: a connected subnet of the VRF."
    router.cmd_raises("ip link add %s type dummy" % name)
    router.cmd_raises("ip link set %s master %s" % (name, vrf))
    router.cmd_raises("ip addr add %s dev %s" % (address, name))
    router.cmd_raises("ip link set %s up" % name)


def build_topo(tgen):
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
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        add_vrf(router, "RED", 10)
        add_vrf(router, "BLUE", 20)
        add_l3vni(router, 4001, "RED")
        add_l3vni(router, 4002, "BLUE")
    r1 = tgen.gears["r1"]
    add_subnet(r1, "red1", "RED", "10.10.1.1/24")
    add_subnet(r1, "blue1", "BLUE", "10.10.2.1/24")
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf_zebra_router_id/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "ipvrf_zebra_router_id/r2/frr.conf"),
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


def vtysh_json(router, cmd):
    """The JSON object of cmd at router; None where the reply is no JSON
    object: no answer is no empty table, a check that reads None fails."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def rt5_rds(tgen, net):
    """The RDs under which r2's EVPN table has r1's RT-5 of net, sorted; None
    where r2's bgpd did not answer (its answer counts its prefixes,
    numPrefix)."""
    out = vtysh_json(tgen.gears["r2"], "show bgp l2vpn evpn route type prefix json")
    if out is None or "numPrefix" not in out:
        return None
    key = "[5]:[0]:[24]:[%s]" % net
    return sorted(
        rd
        for rd, entry in out.items()
        if isinstance(entry, dict)
        and not rd.startswith(LO["r2"] + ":")
        and key in entry
    )


def routes_are(tgen, red, blue):
    "A check: RED's subnet is at r2 under exactly red, BLUE's under blue."

    def check():
        got = (rt5_rds(tgen, RED_NET), rt5_rds(tgen, BLUE_NET))
        want = (sorted(red), sorted(blue))
        return None if got == want else "RED's and BLUE's RDs at r2: %s" % (got,)

    return check


def check_session(tgen):
    out = vtysh_json(tgen.gears["r2"], "show bgp neighbors 192.168.1.1 json") or {}
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def backend(r1, present=True):
    "A check: bgpd is (present) or is not a backend of r1's mgmtd."

    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        if ("bgpd" in out) == present:
            return None
        return "bgpd %s a backend of mgmtd: %s" % (
            "is not" if present else "is still",
            out,
        )

    return check


def l3vni_has(r1, l3vni, **fields):
    "A check: r1's bgpd shows the L3VNI l3vni with fields (json_cmp())."

    def check():
        out = vtysh_json(r1, "show bgp l2vpn evpn vni %d json" % l3vni)
        if out is None:
            return "no answer of r1's bgpd for L3VNI %d" % l3vni
        return topotest.json_cmp(out, fields)

    return check


def published(r1, l3vni, l3vpn):
    "A check: the IP-VRF of l3vpn (L3VNI l3vni) is published, in no conflict."
    return l3vni_has(r1, l3vni, modelL3vpn=l3vpn, modelReason="none", rdConflict=None)


def in_conflict(r1, l3vni, l3vpn, rd, holder):
    """A check: the IP-VRF of l3vpn (L3VNI l3vni) is in RD conflict on rd,
    which the IP-VRF of l3vpn holder holds."""
    return l3vni_has(
        r1,
        l3vni,
        modelL3vpn=l3vpn,
        modelReason="RD conflict",
        rdConflict={"rd": rd, "heldBy": "the IP-VRF of l3vpn %s" % holder},
    )


def base_instance(r1):
    """bgpd's base instance as `show bgp vrfs json` shows it, None where
    bgpd does not answer with JSON or runs no base instance."""
    out = vtysh_json(r1, "show bgp vrfs json")
    if out is None:
        return None
    vrfs = out.get("vrfs")
    return vrfs.get("default") if isinstance(vrfs, dict) else None


def base_has(r1, **fields):
    "A check: r1's base instance has the values of fields."

    def check():
        got = base_instance(r1)
        if got is None:
            return "r1's bgpd runs no base instance"
        differ = {key: got.get(key) for key in fields if got.get(key) != fields[key]}
        return (
            "the base instance: %s where %s was due" % (differ, fields)
            if differ
            else None
        )

    return check


def holds_the_tree(r1):
    """A check: r1's bgpd runs the base instance with its AS and neighbor
    and the instances of both tenants (show bgp vrfs json)."""

    def check():
        out = vtysh_json(r1, "show bgp vrfs json")
        vrfs = out.get("vrfs") if out else None
        if not isinstance(vrfs, dict):
            return "r1's bgpd does not answer with its instances: %s" % out
        base = vrfs.get("default") or {}
        if base.get("as") != 65000 or base.get("numConfiguredPeers") != 1:
            return "the base instance: %s" % base
        missing = [vrf for vrf in ("RED", "BLUE") if vrf not in vrfs]
        return "bgpd runs no instance of %s" % missing if missing else None

    return check


def bgpd_vrfs(r1):
    """How many VRFs r1's bgpd holds (its memory statistics, the libfrr
    group): the default VRF and every VRF zebra announced or the
    configuration named."""
    memory = vtysh_json(r1, "show memory bgpd json") or {}
    groups = memory.get("bgpd", {})
    for memtype in groups.get("libfrr", []) if isinstance(groups, dict) else []:
        if memtype.get("name") == "VRF":
            return memtype.get("currentAllocations")
    return None


def holds_vrfs(r1, count):
    "A check: r1's bgpd holds count VRFs and runs no instance."

    def check():
        got = bgpd_vrfs(r1)
        if got != count:
            return "bgpd holds %s VRFs where %d were due" % (got, count)
        if base_instance(r1) is not None:
            return "bgpd runs the base instance before its configuration"
        return None

    return check


def start(r1, names):
    "Start the daemons names of r1: they take only what mgmtd sends them."
    error = r1.net.startRouterDaemons(names, replay_config=False)
    assert error == "", "r1: starting %s: %s" % (names, error)


def r2_session(r2, up):
    "r2 brings its session to r1 down or up again."
    leaf = BGP + "/neighbor[address='192.168.1.1']/admin-state"
    if up:
        edit_ok(r2, "remove", leaf)
    else:
        edit_ok(
            r2,
            "merge",
            BGP,
            {
                "frr-bgp:bgp": {
                    "neighbor": [{"address": "192.168.1.1", "admin-state": "disable"}]
                }
            },
        )


#
# the tests
#


def test_automatic_rds_of_zebras_router_id(tgen):
    "No router-id in the tree: RED and BLUE under 10.0.0.1:<L3VNI> at r2."
    r1 = tgen.gears["r1"]
    expect(backend(r1), "bgpd is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    edit_ok(r1, "replace", ROOT, with_base(services(), BASE))
    expect(lambda: check_session(tgen), "no session", count=90)
    expect(
        routes_are(tgen, ["10.0.0.1:4001"], ["10.0.0.1:4002"]), "the subnets", count=90
    )
    expect(published(r1, 4001, "RED"), "RED's state")
    expect(published(r1, 4002, "BLUE"), "BLUE's state")


def test_rd_of_an_automatic_rd_in_conflict(tgen):
    """BLUE's RD 10.0.0.1:4001, RED's automatic RD with zebra's router ID:
    accepted, BLUE in conflict on it and its subnet gone at r2, RED's as
    before. Another RD of zebra's router ID is no automatic RD: BLUE
    publishes under it."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "replace", ROOT, with_base(services(ipv4_rd("10.0.0.1", 4001)), BASE))
    expect(
        in_conflict(r1, 4002, "BLUE", "10.0.0.1:4001", "RED"),
        "BLUE's L3VNI does not show its conflict",
    )
    expect(published(r1, 4001, "RED"), "RED lost its RD to BLUE")
    expect(
        routes_are(tgen, ["10.0.0.1:4001"], []),
        "BLUE's subnet stays at r2 without its RD",
    )
    edit_ok(r1, "replace", ROOT, with_base(services(ipv4_rd("10.0.0.1", 4042)), BASE))
    expect(published(r1, 4002, "BLUE"), "BLUE still in conflict")
    expect(routes_are(tgen, ["10.0.0.1:4001"], ["10.0.0.1:4042"]), "BLUE's own RD")


def test_an_automatic_rd_takes_its_index_from_a_configured_rd(tgen):
    """BLUE publishes under 10.0.0.1:4042. RED's rd auto-index 4042 makes
    the same RD automatic: RED holds it, BLUE is in conflict, as it would be
    had RED's come first. Both automatic again afterwards."""
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "replace",
        ROOT,
        with_base(services(ipv4_rd("10.0.0.1", 4042), {"auto-index": 4042}), BASE),
    )
    expect(
        in_conflict(r1, 4002, "BLUE", "10.0.0.1:4042", "RED"),
        "BLUE kept the index of RED's automatic RD",
    )
    expect(published(r1, 4001, "RED"), "RED does not hold its automatic RD")
    expect(routes_are(tgen, ["10.0.0.1:4042"], []), "RED under its automatic RD")
    edit_ok(r1, "replace", ROOT, with_base(services(), BASE))
    expect(published(r1, 4002, "BLUE"), "BLUE still in conflict")
    expect(
        routes_are(tgen, ["10.0.0.1:4001"], ["10.0.0.1:4002"]),
        "both automatic again",
    )


def test_router_id_of_the_tree_rules(tgen):
    """The router-id 10.0.0.5 in the tree: RED's automatic RD is
    10.0.0.5:4001, so BLUE's RD 10.0.0.5:4001 is refused at the commit and
    10.0.0.1:4001 is accepted; the router-id removed again with BLUE's RD
    in one commit."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, {"frr-bgp:bgp": {"router-id": "10.0.0.5"}})
    # the BGP of l3vpn default as it is now, for the trees of the services
    base = {"frr-bgp:bgp": dict(BASE["frr-bgp:bgp"], **{"router-id": "10.0.0.5"})}
    expect(
        routes_are(tgen, ["10.0.0.5:4001"], ["10.0.0.5:4002"]),
        "the automatic RDs of the tree's router ID",
    )

    def unchanged():
        expect(
            routes_are(tgen, ["10.0.0.5:4001"], ["10.0.0.5:4002"]),
            "the subnets after the refused commit",
        )

    edit_refused(
        r1,
        "replace",
        ROOT,
        with_base(services(ipv4_rd("10.0.0.5", 4001)), base),
        TAKEN % "10.0.0.5:4001",
        ROOT,
        unchanged,
    )
    edit_ok(r1, "replace", ROOT, with_base(services(ipv4_rd("10.0.0.1", 4001)), base))
    expect(
        routes_are(tgen, ["10.0.0.5:4001"], ["10.0.0.1:4001"]),
        "RED under the tree's router ID, BLUE under its RD",
    )
    edit_ok(r1, "replace", ROOT, with_base(services(), base))
    edit_ok(r1, "remove", BGP + "/router-id")
    expect(
        routes_are(tgen, ["10.0.0.1:4001"], ["10.0.0.1:4002"]),
        "zebra's router ID again",
    )


def test_router_id_of_zebra_moves_onto_a_configured_rd(tgen):
    """BLUE's RD 10.0.0.5:4001 is no automatic RD under zebra's router ID
    10.0.0.1: accepted, both publish. r1's loopback gets 10.0.0.5, zebra's
    router ID moves to it (taken while r1 has no established peer): RED's
    automatic RD is 10.0.0.5:4001, RED keeps it and BLUE is in conflict."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    edit_ok(r1, "replace", ROOT, with_base(services(ipv4_rd("10.0.0.5", 4001)), BASE))
    expect(
        routes_are(tgen, ["10.0.0.1:4001"], ["10.0.0.5:4001"]),
        "BLUE under its RD, RED under zebra's router ID",
    )
    r2_session(r2, up=False)
    expect(base_has(r1, numEstablishedPeers=0), "r1's session stays up")
    r1.cmd_raises("ip addr add 10.0.0.5/32 dev lo")
    expect(base_has(r1, routerId="10.0.0.5"), "zebra's router ID did not move")
    r2_session(r2, up=True)
    expect(lambda: check_session(tgen), "no session", count=90)
    expect(
        in_conflict(r1, 4002, "BLUE", "10.0.0.5:4001", "RED"),
        "BLUE's L3VNI does not show its conflict",
    )
    expect(published(r1, 4001, "RED"), "RED lost its RD")
    expect(
        routes_are(tgen, ["10.0.0.5:4001"], []),
        "RED under the new router ID, BLUE's subnet gone",
        count=90,
    )


def test_an_edit_after_the_router_id_moved(tgen):
    """A commit that changes something else is taken while BLUE is in
    conflict: a neighbor made and removed again."""
    r1 = tgen.gears["r1"]
    other = {"address": "192.168.1.3", "remote-as": 65000}
    edit_ok(r1, "merge", BGP, {"frr-bgp:bgp": {"neighbor": [other]}})
    expect(base_has(r1, numConfiguredPeers=2), "the neighbor is not made")
    edit_ok(r1, "remove", BGP + "/neighbor[address='192.168.1.3']")
    expect(base_has(r1, numConfiguredPeers=1), "the neighbor did not go")
    expect(
        in_conflict(r1, 4002, "BLUE", "10.0.0.5:4001", "RED"),
        "BLUE's conflict changed",
    )


def held_as_before(tgen, what):
    """bgpd runs the whole tree, its session is up, RED publishes under
    10.0.0.5:4001 and BLUE is in conflict on it."""
    r1 = tgen.gears["r1"]
    expect(backend(r1), "bgpd is no backend of mgmtd " + what)
    expect(holds_the_tree(r1), "bgpd does not hold its configuration " + what)
    expect(lambda: check_session(tgen), "no session " + what, count=90)
    expect(
        in_conflict(r1, 4002, "BLUE", "10.0.0.5:4001", "RED"),
        "BLUE is not the IP-VRF in conflict " + what,
        count=90,
    )
    expect(published(r1, 4001, "RED"), "RED is not published " + what)
    expect(
        routes_are(tgen, ["10.0.0.5:4001"], []),
        "the subnets at r2 " + what,
        count=90,
    )


def test_zebra_reaches_the_new_bgpd_first(tgen):
    """A new bgpd hears zebra's router ID before mgmtd sends the tree: the
    init of the backend is held until bgpd holds every VRF of zebra and a
    VRF made after them. bgpd asks zebra for the router ID right after the
    interfaces and VRFs, at the connect (lib/zclient.c, then
    bgp_zebra_connected()), and zebra answers its client in order, so the
    answer for the later VRF comes after the router ID."""
    r1 = tgen.gears["r1"]
    with backend_init_held(r1):
        r1.net.killRouterDaemons(["bgpd"])
        expect(backend(r1, present=False), "bgpd did not stop")
        start(r1, ["bgpd"])
        expect(holds_vrfs(r1, ZEBRA_VRFS), "bgpd does not hold zebra's VRFs")
        add_vrf(r1, "PROBE", 30)
        expect(holds_vrfs(r1, ZEBRA_VRFS + 1), "bgpd did not hear of the VRF PROBE")
    held_as_before(tgen, "after zebra came first")


def test_mgmtd_reaches_the_new_bgpd_first(tgen):
    """A new bgpd takes the tree while no zebra runs (router ID 0), then
    zebra starts and gives it 10.0.0.5."""
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd", "zebra"])
    expect(backend(r1, present=False), "bgpd did not stop")
    start(r1, ["bgpd"])
    expect(backend(r1), "bgpd did not take the configuration")
    expect(
        base_has(r1, routerId="0.0.0.0", **{"as": 65000}),
        "bgpd does not run the tree without zebra",
    )
    start(r1, ["zebra"])
    held_as_before(tgen, "after mgmtd came first")


# a static EVPN route at the key of RED's route under its automatic RD
STATIC_PATH = (
    "/address-family/l2vpn-evpn/network/rd-ipv4[administrator='10.0.0.5']"
    "[assigned-number='4001'][ethernet-tag='0'][prefix='%s/24']" % RED_NET
)
STATIC = {
    "frr-bgp:bgp": {
        "address-family": {
            "l2vpn-evpn": {
                "network": {
                    "rd-ipv4": [
                        {
                            "administrator": "10.0.0.5",
                            "assigned-number": 4001,
                            "ethernet-tag": 0,
                            "prefix": RED_NET + "/24",
                            "label": 10,
                        }
                    ]
                }
            }
        }
    }
}
# the VNI fields of the two paths: the static route's label 10 (bottom of
# stack set, as the EVPN show reads it) and RED's L3VNI
STATIC_VNI = str(10 << 4 | 1)


def local_vnis_are(r1, want):
    """A check: r1's own paths of RED's route under 10.0.0.5:4001 have the
    VNI fields want, sorted."""

    def check():
        out = vtysh_json(r1, "show bgp l2vpn evpn route rd 10.0.0.5:4001 json")
        if out is None:
            return "r1 did not answer"
        entry = out.get("10.0.0.5:4001", {}).get("[5]:[0]:[24]:[%s]" % RED_NET, {})
        got = []
        for path in entry.get("paths", []):
            for one in path if isinstance(path, list) else [path]:
                if one.get("local"):
                    got.append(one.get("vni"))
        got.sort()
        return None if got == sorted(want) else "r1's own paths: %s" % got

    return check


def test_a_static_route_beside_the_ip_vrfs_route(tgen):
    """A static EVPN route under 10.0.0.5:4001 at the prefix of RED's
    route: refused while BLUE configures that RD. With BLUE's RD automatic
    again it is RED's automatic RD of zebra's router ID, which the commit
    rules cannot see: both paths stay, each its producer's. The static
    route removed, RED's route stays at r1 and at r2."""
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        BGP,
        STATIC,
        "rd ipv4 10.0.0.5:4001 is the RD of the IP-VRF of l3vpn BLUE",
        ROOT,
        routes_are(tgen, ["10.0.0.5:4001"], []),
    )
    edit_ok(r1, "replace", ROOT, with_base(services(), BASE))
    expect(
        routes_are(tgen, ["10.0.0.5:4001"], ["10.0.0.5:4002"]),
        "RED and BLUE under zebra's router ID",
        count=90,
    )
    edit_ok(r1, "merge", BGP, STATIC)
    expect(local_vnis_are(r1, [STATIC_VNI, "4001"]), "the two paths at r1")
    edit_ok(r1, "remove", BGP + STATIC_PATH)
    expect(local_vnis_are(r1, ["4001"]), "RED's path alone at r1")
    expect(
        routes_are(tgen, ["10.0.0.5:4001"], ["10.0.0.5:4002"]),
        "RED's route at r2",
        count=90,
    )


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
