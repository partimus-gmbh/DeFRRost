#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The VPN leaking of
bgpd, each case observed where it shows.

r1 is a PE in IPv4 VPN, with r2 (AS 65002) as its eBGP peer and
r3 as its route-reflector client. r2 is eBGP, with mpls bgp forwarding on
r1-eth0, so that an import of its routes is valid: from an iBGP peer
without a labelled path to its next hop, BLUE had r2's route in its table
but never in zebra nor at r4. r2
sends 10.99.1.0/24 (RD 65002:1, route-target 65001:301) and 10.99.9.0/24
(RD 65002:9, 65001:999, which nobody imports); r3 is downstream and sees
what r1 keeps of the VPN. On r1, GREEN exports 10.30.1.0/24 with the
route-target 65001:500 to its named importer GOLD (`import vrf GREEN`)
only: no `export vpn`. BLUE imports from the VPN 65001:301 and 65001:500
and has the CE r4. RED exports to the VPN: its networks are the barriers
at r2. SVRF, with the kernel devices of an L3VNI 1000, is the subject of
the skipped case of a BGP instance EVPN makes by itself.

The tests run in this order and each builds on the state the one before
left:

- BLUE takes GREEN's route nowhere, although BLUE
  imports 65001:500: not into its table, not into zebra, not to its CE r4,
  and the route does not leave r1 (r3). GOLD has it. The same when GOLD's
  import goes and comes back live (the source becomes a named-only export
  while BLUE imports).
- `no bgp retain
  route-target all` asks no peer (r2 receives no ROUTE-REFRESH) and the
  prune alone removes 10.99.9.0/24 from r1 and from r3 (r1 keeps no routes
  of r2 inbound: nothing else could take it); retain-all again asks r2 and
  the route returns to r1 and r3. Then, without retain-all, a route-target
  staged where nothing imports (RED, no `import vpn`) asks r2 for nothing.
  Asking r2 in both cases would reset a peer without route refresh.
- One definition of the interest in a VPN route,
  of the route as stored. r2's routes pass an inbound route-map of r1 that
  removes their route-targets. With retain-all, r1 keeps 10.99.1.0/24 and
  BLUE does not import it (it carries no route-target now); without
  retain-all, the route goes, and stays away after a new session (the
  connection count advances): receipt asks after the inbound route-map,
  as the prune does.
- The base imports 65001:301, then 65001:999: the
  first route goes from the base and zebra; r2's withdrawal and its route
  again; `no import vpn`, then r2's withdrawal and its route again: the
  base has what it imports and nothing else.
- IMP imports SVRF, a BGP instance EVPN made; IMP
  ends: SVRF exports to no VRF any more. Shown once SVRF is configured
  (`router bgp 65001 vrf SVRF`), as an automatic instance has no show of its
  own.
"""

import os

import pytest
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok

os.sys.path.append(os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from leaking_lib import (
    bgp_merge,
    bgp_remove,
    import_rts,
    leaking,
    leaking_remove,
    retain_all,
    rts,
)
from lib import bgp_copies

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

R2 = "10.0.12.2"
R3 = "10.0.13.3"
R4 = "10.0.14.4"
REMOTE_RD = "65002:1"
REMOTE_NET = "10.99.1.0/24"
NOBODY_RD = "65002:9"
NOBODY_NET = "10.99.9.0/24"
GREEN_NET = "10.30.1.0/24"
RED_RD = "65001:1"


def build_topo(tgen):
    "r1-eth0 towards r2 (s1), r1-eth1 towards r3 (s2), r1-eth2 towards r4 (s3)"
    for name in ["r1", "r2", "r3", "r4"]:
        tgen.add_router(name)
    for switch, peer in [("s1", "r2"), ("s2", "r3"), ("s3", "r4")]:
        tgen.add_switch(switch).add_link(tgen.gears["r1"])
        tgen.gears[switch].add_link(tgen.gears[peer])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    for vrf, table in [
        ("RED", 10),
        ("BLUE", 20),
        ("GREEN", 30),
        ("GOLD", 40),
        ("IMP", 50),
        ("SVRF", 60),
    ]:
        r1.run("ip link add {} type vrf table {}".format(vrf, table))
        r1.run("ip link set {} up".format(vrf))
    r1.run("ip link add green0 type dummy")
    r1.run("ip link set green0 master GREEN")
    r1.run("ip link set green0 up")
    r1.run("ip address add 10.30.1.1/24 dev green0")
    # the L3VNI 1000 of SVRF: its bridge (the SVI) in the VRF, the VXLAN device in the bridge
    r1.run("ip link add br1000 type bridge")
    r1.run("ip link set br1000 master SVRF addrgenmode none")
    r1.run("ip link set br1000 addr aa:bb:cc:00:10:00")
    r1.run(
        "ip link add vxlan1000 type vxlan id 1000 dstport 4789 local 10.0.12.1 nolearning"
    )
    r1.run("ip link set vxlan1000 master br1000 addrgenmode none")
    r1.run("ip link set vxlan1000 type bridge_slave neigh_suppress on learning off")
    r1.run("ip link set vxlan1000 up")
    r1.run("ip link set br1000 up")

    for rname in ["r1", "r2", "r3", "r4"]:
        tgen.gears[rname].load_frr_config(
            os.path.join(CWD, "{}/leaking_frr.conf".format(rname))
        )
    tgen.start_router()

    # BLUE's CE link, after the start (a start removes the addresses it did not give)
    r1.run("ip link set r1-eth2 master BLUE")
    r1.run("ip link set r1-eth2 up")
    r1.run("ip address replace 10.0.14.1/24 dev r1-eth2")


def teardown_module(mod):
    get_topogen().stop_topology()


def expect(func, what, count=60):
    "Wait for func to answer None, else fail with what."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def routers():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return [tgen.gears[name] for name in ["r1", "r2", "r3", "r4"]]


def vpn_paths(router, rd, prefix):
    """The paths of prefix under rd in the VPN table of router ([] when
    none), None where bgpd did not answer (TopoRouter.vtysh_json())."""
    output = router.vtysh_json("show bgp ipv4 vpn rd {} {} json".format(rd, prefix))
    if output is None:
        return None
    return output.get(rd, {}).get("paths", [])


def vpn_has(router, rd, prefix, present=True):
    "A check: router's VPN table has prefix under rd, or has it not."

    def check():
        paths = vpn_paths(router, rd, prefix)
        if paths is None:
            return "{}: no answer about {} {}".format(router.name, rd, prefix)
        if bool(paths) == present:
            return None
        return "{} {} {} {}".format(
            router.name, "lacks" if present else "has", rd, prefix
        )

    return check


def vpn_prefix_nowhere(router, prefix):
    """A check: no RD of router's VPN table has prefix. bgpd prints {} for
    a VPN table without RDs, else the tables by RD under routes."""

    def check():
        output = router.vtysh_json("show bgp ipv4 vpn json")
        if output is None:
            return "{}: no answer about its VPN table".format(router.name)
        if output == {}:
            return None
        tables = output.get("routes", {}).get("routeDistinguishers")
        if tables is None:
            return "{}: no VPN table in {}".format(router.name, output)
        for rd, table in tables.items():
            if prefix in table:
                return "{} has {} under {}".format(router.name, prefix, rd)
        return None

    return check


def table_has(router, command, prefix, present):
    """None where the BGP table command prints has prefix (present) or has
    it not, else what differs. A show that printed no table fails both."""
    output = router.vtysh_json(command)
    if output is None or "routes" not in output:
        return "{}: no table from {}".format(router.name, command)
    if (prefix in output["routes"]) == present:
        return None
    return "{}: {} {} {}".format(
        router.name, command, "lacks" if present else "has", prefix
    )


def vrf_has(router, vrf, prefix, present=True):
    "A check: the BGP table of vrf at router has prefix, or has it not."

    def check():
        command = "show bgp vrf {} ipv4 unicast json".format(vrf)
        return table_has(router, command, prefix, present)

    return check


def zebra_has(router, vrf, prefix, present=True):
    "A check: zebra's table of vrf at router has prefix, or has it not."

    def check():
        output = router.vtysh_json("show ip route vrf {} {} json".format(vrf, prefix))
        if output is None:
            return "zebra of {}: no answer about vrf {}".format(router.name, vrf)
        if (prefix in output) == present:
            return None
        return "zebra of {} vrf {} {} {}".format(
            router.name, vrf, "lacks" if present else "has", prefix
        )

    return check


def ce_has(r4, prefix, present=True):
    "A check: the CE r4 has prefix, or has it not."

    def check():
        return table_has(r4, "show bgp ipv4 unicast json", prefix, present)

    return check


def all_of(*checks):
    def check():
        for one in checks:
            result = one()
            if result:
                return result
        return None

    return check


def neighbor(router, address):
    """bgpd's answer about the neighbor address, None where the show failed
    or did not show it."""
    output = router.vtysh_json("show bgp neighbors {} json".format(address))
    if output is None:
        return None
    return output.get(address)


def established(router, address):
    def check():
        state = (neighbor(router, address) or {}).get("bgpState")
        return None if state == "Established" else "{}: {}".format(address, state)

    return check


def refreshes_at_r2(r2):
    "The ROUTE-REFRESH messages r2 received from r1, None where r2 did not show r1."
    peer = neighbor(r2, "10.0.12.1")
    if peer is None:
        return None
    return peer.get("messageStats", {}).get("routeRefreshRecv")


def connections(r1):
    "The sessions r1 established with r2 so far, None where r1 did not show r2."
    peer = neighbor(r1, R2)
    if peer is None:
        return None
    return peer.get("connectionsEstablished")


# the networks of RED, one more for each barrier
BARRIER = [0]


def barrier(r1, r2):
    """Everything r1 sent r2 before this is at r2: a new network of RED, and
    r2 has it (one session, in order)."""
    BARRIER[0] += 1
    prefix = "10.10.{}.0/24".format(BARRIER[0])
    bgp_merge(
        r1,
        "RED",
        {"address-family": {"ipv4-unicast": {"network": [{"prefix": prefix}]}}},
    )
    expect(vpn_has(r2, RED_RD, prefix), "the barrier {} at r2".format(prefix))


def retain(r1, on):
    retain_all(r1, on)


def test_start():
    "The sessions; r2's route in BLUE and at r4; GREEN's route in GOLD."
    r1, r2, r3, r4 = routers()
    expect(established(r1, R2), "r1 to r2")
    expect(established(r1, R3), "r1 to r3")
    expect(established(r4, "10.0.14.1"), "r4 to BLUE", 90)
    expect(vrf_has(r1, "BLUE", REMOTE_NET), "r2's route in BLUE")
    expect(ce_has(r4, REMOTE_NET), "r2's route at r4")
    expect(vrf_has(r1, "GOLD", GREEN_NET), "GREEN's route in GOLD")
    expect(vpn_has(r3, NOBODY_RD, NOBODY_NET), "r2's other route at r3")
    bgp_copies.check("test_start")


def green_only_named(r1, r3, r4):
    "A check: GREEN's route in GOLD, and nowhere BLUE leads it."
    return all_of(
        vrf_has(r1, "GOLD", GREEN_NET),
        vrf_has(r1, "BLUE", GREEN_NET, False),
        zebra_has(r1, "BLUE", GREEN_NET, False),
        ce_has(r4, GREEN_NET, False),
        vpn_prefix_nowhere(r3, GREEN_NET),
    )


def test_named_only_export_stays_named():
    """
    GREEN exports to GOLD only, with 65001:500, which
    BLUE imports from the VPN: BLUE, its zebra table and its CE have
    nothing of GREEN, nor has r3. r2's route at r4 shows that BLUE
    advertises to r4. Live: GOLD's import goes (GREEN exports to nobody)
    and comes back while BLUE imports 65001:500: the same.
    """
    r1, r2, r3, r4 = routers()
    expect(ce_has(r4, REMOTE_NET), "r2's route at r4")
    expect(green_only_named(r1, r3, r4), "GREEN's route at the start")

    leaking_remove(r1, "GOLD", "import-from-instance[instance='GREEN']")
    expect(vrf_has(r1, "GOLD", GREEN_NET, False), "GREEN's route left GOLD")
    leaking(r1, "GOLD", {"import-from-instance": [{"instance": "GREEN"}]})
    expect(green_only_named(r1, r3, r4), "GREEN's route after GOLD's import again")
    # r4 is a step behind BLUE: a route BLUE took would reach it by now
    barrier(r1, r2)
    expect(ce_has(r4, REMOTE_NET), "r2's route still at r4")
    assert green_only_named(r1, r3, r4)() is None
    bgp_copies.check("test_named_only_export_stays_named")


def test_retain_off_asks_no_peer():
    """
    Retain-all off asks r2 for nothing; the prune
    removes r2's route that nobody imports, at r1 and downstream at r3.
    retain-all on again asks r2, and the route returns to r1 and r3.
    """
    r1, r2, r3, _ = routers()
    expect(vpn_has(r1, NOBODY_RD, NOBODY_NET), "r2's other route at r1")
    before = refreshes_at_r2(r2)
    assert before is not None, "r2 did not show r1"
    retain(r1, False)
    expect(vpn_has(r1, NOBODY_RD, NOBODY_NET, False), "the prune at r1")
    expect(vpn_has(r3, NOBODY_RD, NOBODY_NET, False), "the prune at r3")
    barrier(r1, r2)
    assert refreshes_at_r2(r2) == before, "retain-all off asked r2"
    # what BLUE imports stays
    assert vpn_has(r1, REMOTE_RD, REMOTE_NET)() is None
    assert vrf_has(r1, "BLUE", REMOTE_NET)() is None

    retain(r1, True)
    expect(vpn_has(r1, NOBODY_RD, NOBODY_NET), "retain-all on again at r1")
    expect(vpn_has(r3, NOBODY_RD, NOBODY_NET), "retain-all on again at r3")
    assert refreshes_at_r2(r2) > before, "retain-all on did not ask r2"
    bgp_copies.check("test_retain_off_asks_no_peer")


def test_staged_import_asks_no_peer():
    """
    Without retain-all, a route-target staged in
    RED, which imports nothing, and its removal ask r2 for nothing, and
    the session stays.
    """
    r1, r2, _, _ = routers()
    retain(r1, False)
    expect(vpn_has(r1, NOBODY_RD, NOBODY_NET, False), "the prune at r1")
    barrier(r1, r2)
    before = refreshes_at_r2(r2)
    sessions = connections(r1)
    assert None not in (before, sessions), "r1 and r2 did not show each other"
    leaking(r1, "RED", {"import-route-target": rts(["65001:888"])})
    barrier(r1, r2)
    leaking_remove(r1, "RED", "import-route-target")
    barrier(r1, r2)
    assert refreshes_at_r2(r2) == before, "a staged route-target asked r2"
    assert connections(r1) == sessions, "a staged route-target reset r2's session"
    retain(r1, True)
    expect(vpn_has(r1, NOBODY_RD, NOBODY_NET), "retain-all on again")
    bgp_copies.check("test_staged_import_asks_no_peer")


def r2_policy(r1, data):
    "Merge data into the IPv4 VPN settings of r1's neighbor r2."
    bgp_merge(
        r1,
        "default",
        {"neighbor": [{"address": R2, "address-family": {"ipv4-vpn": data}}]},
    )


def fresh_session(r1):
    "A new session to r2: the connection count advances, r2's routes come anew."
    before = connections(r1)
    assert before is not None, "r1 did not show r2"
    r1.vtysh_cmd("clear bgp {}".format(R2))

    def new_one():
        now = connections(r1)
        if now is None or now <= before:
            return "no new session to r2"
        return established(r1, R2)()

    expect(new_one, "r1's new session to r2")

    def received():
        output = r1.vtysh_cmd(
            "show bgp ipv4 vpn neighbors {} received-routes json".format(R2)
        )
        return None if REMOTE_NET in output else "r2 has not sent its route again"

    expect(received, "r2's route received again")


def test_retain_decided_as_stored():
    """
    r1 stores r2's routes after an inbound route-map
    that removes their route-targets. With retain-all r1 keeps
    10.99.1.0/24, BLUE takes none of it; without retain-all it goes, from r1
    and r3, and a new session does not bring it back: a route whose
    route-target matched as sent and does not as stored is not kept.
    """
    r1, r2, r3, _ = routers()
    edit_ok(
        r1,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "STRIP",
                        "entry": [
                            {
                                "sequence": 10,
                                "action": "permit",
                                "set-action": [
                                    {
                                        "action": "frr-bgp-route-map:set-extcommunity-none",
                                        "rmap-set-action": {
                                            "frr-bgp-route-map:extcommunity-none": True
                                        },
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        },
    )
    r2_policy(r1, {"keep-pre-policy-routes": True, "import-route-map": "STRIP"})
    expect(vrf_has(r1, "BLUE", REMOTE_NET, False), "BLUE without r2's route-target")
    expect(vpn_has(r1, REMOTE_RD, REMOTE_NET), "r1 keeps the route with retain-all")

    retain(r1, False)
    expect(vpn_has(r1, REMOTE_RD, REMOTE_NET, False), "the route at r1, no retain")
    expect(vpn_has(r3, REMOTE_RD, REMOTE_NET, False), "the route at r3, no retain")
    fresh_session(r1)
    barrier(r1, r2)
    assert vpn_has(r1, REMOTE_RD, REMOTE_NET, False)() is None, "a new session kept it"
    assert vpn_has(r3, REMOTE_RD, REMOTE_NET, False)() is None, "r3 has it again"

    retain(r1, True)
    expect(vpn_has(r1, REMOTE_RD, REMOTE_NET), "the route with retain-all again")
    bgp_remove(
        r1,
        "default",
        "/neighbor[address='{}']/address-family/ipv4-vpn/import-route-map".format(R2),
    )
    r2_policy(r1, {"keep-pre-policy-routes": False})
    expect(vrf_has(r1, "BLUE", REMOTE_NET), "r2's route back in BLUE")
    bgp_copies.check("test_retain_decided_as_stored")


def r2_network(r2, prefix, rd, label, rmap, present):
    "r2's VPN network prefix: configured, or removed (a withdrawal at r1)."
    admin, number = rd.split(":")
    if not present:
        bgp_remove(
            r2,
            "default",
            "/address-family/ipv4-vpn/network/rd-as2[administrator='{}']"
            "[assigned-number='{}'][prefix='{}']".format(admin, number, prefix),
        )
        return
    route = {
        "administrator": int(admin),
        "assigned-number": int(number),
        "prefix": prefix,
        "label": label,
        "route-map": rmap,
    }
    bgp_merge(
        r2,
        "default",
        {"address-family": {"ipv4-vpn": {"network": {"rd-as2": [route]}}}},
    )


def base_has(r1, prefix, present=True):
    "A check: the base's BGP table and zebra's default table have prefix, or not."
    return all_of(
        vrf_has(r1, "default", prefix, present),
        zebra_has(r1, "default", prefix, present),
    )


def test_base_import_route_target_changed():
    """
    The base imports 65001:301, then 65001:999
    instead: r2's first route goes from the base and zebra, the other comes.
    r2 withdraws it and sends it again: gone and back. `no import vpn`:
    gone; r2 withdraws and sends it again: still gone.
    """
    r1, r2, _, _ = routers()
    leaking(
        r1,
        "default",
        {"import-route-target": rts(["65001:301"]), "import-from-vpn": True},
    )
    expect(base_has(r1, REMOTE_NET), "the base imports 65001:301")

    import_rts(r1, "default", ["65001:999"])
    expect(base_has(r1, NOBODY_NET), "the base imports 65001:999")
    expect(base_has(r1, REMOTE_NET, False), "the base kept 65001:301's route")

    r2_network(r2, NOBODY_NET, NOBODY_RD, 1009, "RT999", False)
    expect(base_has(r1, NOBODY_NET, False), "r2's withdrawal left in the base")
    r2_network(r2, NOBODY_NET, NOBODY_RD, 1009, "RT999", True)
    expect(base_has(r1, NOBODY_NET), "r2's route again in the base")

    leaking_remove(r1, "default", "import-from-vpn")
    expect(base_has(r1, NOBODY_NET, False), "the base after no import vpn")
    r2_network(r2, NOBODY_NET, NOBODY_RD, 1009, "RT999", False)
    expect(vpn_has(r1, NOBODY_RD, NOBODY_NET, False), "r2's withdrawal at r1")
    r2_network(r2, NOBODY_NET, NOBODY_RD, 1009, "RT999", True)
    expect(vpn_has(r1, NOBODY_RD, NOBODY_NET), "r2's route again at r1")
    assert base_has(r1, NOBODY_NET, False)() is None, "the base took it again"
    leaking_remove(r1, "default", "import-route-target")
    bgp_copies.check("test_base_import_route_target_changed")


def route_leak(r1, name):
    return (
        r1.vtysh_json("show bgp vrf {} ipv4 unicast route-leak json".format(name)) or {}
    )


@pytest.mark.skip(
    reason="its subject is a BGP instance EVPN makes by itself; a model bgpd "
    "makes instances from model data only"
)
def test_automatic_source_left_by_its_importer():
    """
    IMP imports SVRF, an instance EVPN made (its
    import route-targets are SVRF's, so the import found it); IMP ends;
    SVRF, configured then, exports to no VRF, as after a cold start without
    IMP.
    """
    r1, _, _, _ = routers()
    leaking(r1, "IMP", {"import-from-instance": [{"instance": "SVRF"}]})

    def imports_svrf():
        leak = route_leak(r1, "IMP")
        if leak.get("importFromVrfs") != ["SVRF"]:
            return "IMP imports from {}".format(leak.get("importFromVrfs"))
        if leak.get("importRts") in (None, "none"):
            return "IMP found no SVRF to import"
        return None

    expect(imports_svrf, "IMP's import of the automatic SVRF", 90)

    r1.vtysh_cmd("configure terminal\nno router bgp 65001 vrf IMP")
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001 vrf SVRF\n bgp router-id 192.0.2.1"
    )

    def exports_to_none():
        leak = route_leak(r1, "SVRF")
        if leak.get("exportToVrfs") != "none":
            return "SVRF still exports to {}".format(leak.get("exportToVrfs"))
        return None

    expect(exports_to_none, "SVRF after the end of IMP")
    bgp_copies.check("test_automatic_source_left_by_its_importer")


if __name__ == "__main__":
    args = ["-s"] + os.sys.argv[1:]
    os.sys.exit(pytest.main(args))
