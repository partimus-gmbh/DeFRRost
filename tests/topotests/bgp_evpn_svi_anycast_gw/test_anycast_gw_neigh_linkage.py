#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_anycast_gw_neigh_linkage.py
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
test_anycast_gw_neigh_linkage.py:

Test of zebra's EVPN neigh-MAC linkage when a local IRB
address takes over a remote neighbor.

Two VTEPs share a subnet address, each with its own SVI MAC (no macvlan,
no EVPN-MH). leaf1 carries the address on its SVIs and announces it from
the start as the unique IRB address of a frr-services bridge domain. leaf2
starts without the address, so it installs leaf1's MAC+IP route as an
ordinary remote neighbor. The same address with a different MAC on each
node is not a supported gateway layout (that would be RFC 9135 option 2,
MAC aliasing); here it only drives the takeover.

1. leaf1 announces its MAC+IP routes for the address, which leaf2
   installs as ordinary remote neighbors.

2. leaf2 gains the address on its SVIs and then configures it as its own
   unique IRB address while the remote neighbors are installed. zebra's
   zebra_evpn_neigh_irb_set reuses the existing neighbor entry and rebinds
   it to leaf2's MAC.

3. leaf1 removes the IRB addresses of its bridge domains and so
   withdraws the routes. leaf2 processes the remote MACIP delete for
   leaf1's MAC.

zebra used to rewrite n->emac in step 2 without re-parenting the
neighbor onto the new MAC, so step 3 freed the neighbor while the old
MAC's neigh_list still pointed at it. This results in a
heap-use-after-free in remote_neigh_count, which under ASAN will make
zebra abort while processing the withdrawal.

The test runs the sequence twice and checks that leaf2 processes the
withdrawal and stays alive.

Both leaves run bgpd --model: BGP and EVPN are the YANG section of their
frr.conf. The bridge domains bd100 and bd200 are there from the start, as
they put the VNIs in EVPN; the tests add and remove their IRB addresses.
"""

import json
import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.evpn import evpn_verify_vni_remote_vteps
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import config_loads_ok, edit_ok, edits_ok
from lib.common_config import (
    create_address_on_interface,
    shutdown_bringup_interface_in_kernel,
)
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

VNIS = [100, 200]
GW_IPS = {100: "10.0.100.1", 200: "10.0.200.1"}
GW_PLEN = 24
LEAF_LO = {"leaf1": "10.10.10.10", "leaf2": "10.30.30.30"}
LEAF_MACS = {
    "leaf1": "00:be:ef:00:00:01",
    "leaf2": "00:be:ef:00:00:02",
}


def build_topo(tgen):
    "Two leaves back to back over the underlay, no hosts needed."
    tgen.add_router("leaf1")
    tgen.add_router("leaf2")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["leaf1"])
    switch.add_link(tgen.gears["leaf2"])


def config_leaf_dataplane(leaf, name, svi_mac, with_gw_addrs):
    """
    Set up the VTEP dataplane on one leaf: vlan-aware bridge, a single
    vxlan device carrying every VNI, and one SVI per vlan. With
    with_gw_addrs the SVI carries the anycast gateway address directly.
    svi_mac is used for the bridge and every SVI of this leaf, so each
    leaf owns the shared gateway IPs with its own MAC.

    The vlan to VNI mapping lives on the single vxlan device as per-vlan
    tunnel_info, so vlan N carries VNI N.
    """
    lo_ip = LEAF_LO[name]

    leaf.run("ip link add t10 type vrf table 10")
    leaf.run("ip link set t10 up")
    leaf.run("ip link add dev bridge type bridge stp_state 0")
    leaf.run("ip link set dev bridge type bridge vlan_filtering 1")
    leaf.run("ip link set dev bridge type bridge mcast_snooping 0")
    leaf.run("ip link set dev bridge address %s" % svi_mac)
    shutdown_bringup_interface_in_kernel(leaf.tgen, leaf.name, "bridge", True)

    leaf.run(
        "ip link add dev vxlan0 type vxlan dstport 4789 local %s nolearning external"
        % lo_ip
    )
    leaf.run("ip link set dev vxlan0 master bridge")
    leaf.run("/sbin/bridge link set dev vxlan0 vlan_tunnel on")
    leaf.run("/sbin/bridge link set dev vxlan0 neigh_suppress on")
    leaf.run("/sbin/bridge link set dev vxlan0 learning off")
    leaf.run("/sbin/bridge vlan del vid 1 dev vxlan0")
    shutdown_bringup_interface_in_kernel(leaf.tgen, leaf.name, "vxlan0", True)

    for vni in VNIS:
        leaf.run("/sbin/bridge vlan add vid %d dev vxlan0" % vni)
        leaf.run(
            "/sbin/bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vni, vni)
        )

        leaf.run("/sbin/bridge vlan add vid %d dev bridge self" % vni)
        svi = "vlan%d" % vni
        leaf.run(
            "ip link add link bridge name %s type vlan id %d protocol 802.1q"
            % (svi, vni)
        )
        leaf.run("ip link set dev %s address %s" % (svi, svi_mac))
        leaf.run("ip link set dev %s master t10" % svi)
        if with_gw_addrs:
            create_address_on_interface(
                leaf.tgen, leaf.name, svi, "%s/%d" % (GW_IPS[vni], GW_PLEN)
            )
        shutdown_bringup_interface_in_kernel(leaf.tgen, leaf.name, svi, True)

    leaf.run("/sbin/sysctl -w net.ipv4.ip_forward=1")


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # only leaf1 owns the anycast addresses from the start; leaf2 gains
    # them at runtime right before it advertises (see module docstring)
    config_leaf_dataplane(tgen.gears["leaf1"], "leaf1", LEAF_MACS["leaf1"], True)
    config_leaf_dataplane(tgen.gears["leaf2"], "leaf2", LEAF_MACS["leaf2"], False)

    for rname, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()

    # only leaf1 announces the address from the start; see module docstring
    set_irb_address(tgen.gears["leaf1"], True)


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


def set_irb_address(leaf, enable):
    """Announce the subnet address as the unique IRB address of one
    frr-services bridge domain per VNI, or remove the IRB of those bridge
    domains. The bridge domains stay: they put the VNIs in EVPN."""
    if enable:
        data = {
            "frr-services:services": {
                "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
                "l3vpn": [
                    {
                        "name": "T10",
                        "vrf": "t10",
                        "vpls": [
                            {
                                "name": "bd%d" % vni,
                                "domain": [{"name": "dc", "evpn": {"vni": vni}}],
                                "irb": {
                                    "unique": {
                                        "ipv4": {
                                            "address": [
                                                "%s/%d" % (GW_IPS[vni], GW_PLEN)
                                            ]
                                        }
                                    }
                                },
                            }
                            for vni in VNIS
                        ],
                    }
                ],
            }
        }
        edit_ok(leaf, "merge", "/frr-services:services", data)
    else:
        edits_ok(
            leaf,
            [
                (
                    "remove",
                    "/frr-services:services/l3vpn[name='T10']/vpls[name='bd%d']/irb"
                    % vni,
                    None,
                )
                for vni in VNIS
            ],
        )


def set_gw_addrs(leaf, present):
    "add or remove the anycast gateway addresses on the leaf's SVIs"
    op = "add" if present else "del"
    for vni in VNIS:
        leaf.run("ip addr %s %s/%d dev vlan%d" % (op, GW_IPS[vni], GW_PLEN, vni))


def check_zebra_gw_addrs(leaf, expect_present):
    """
    run_and_expect-compatible: zebra's view of every SVI does (not)
    carry the anycast gateway address. The tests order address changes
    against advertisement changes, so they must wait until zebra has
    processed the netlink address event.
    """
    for vni in VNIS:
        out = leaf.vtysh_cmd("show interface vrf t10 json", isjson=True)
        info = out.get("vlan%d" % vni, {})
        addrs = [c.get("address") for c in info.get("ipAddresses", [])]
        present = "%s/%d" % (GW_IPS[vni], GW_PLEN) in addrs
        if present != expect_present:
            return "vni %d: %s" % (vni, json.dumps(addrs))
    return None


def _tgen_or_skip():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# EVPN / BGP state helpers
#


def get_vni_rd(leaf, vni):
    out = leaf.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni, isjson=True)
    return out["rd"]


def bgp_macip_route(dut, rd, mac, ip=None):
    """
    Look up a type-2 route in the global EVPN table under the origin's RD.
    Returns the parsed JSON dict, or None when the route is absent.
    Imported routes are not visible in the per-VNI table, hence the
    RD-based lookup.
    """
    cmd = "show bgp l2vpn evpn route rd %s mac %s" % (rd, mac)
    if ip:
        cmd += " ip %s" % ip
    out = dut.vtysh_cmd(cmd + " json")
    try:
        parsed = json.loads(out)
    except ValueError:
        # "% Network not in table" and friends
        return None
    return parsed or None


def check_bgp_macip(dut, origin, vni, mac, ip, expect_present):
    """
    run_and_expect-compatible: None on success, offending output otherwise.
    """
    try:
        rd = get_vni_rd(origin, vni)
    except (KeyError, ValueError):
        return "no rd for vni %d on %s" % (vni, origin.name)
    route = bgp_macip_route(dut, rd, mac, ip)
    present = route is not None
    if present == expect_present:
        return None
    return "rd %s mac %s ip %s: %s" % (rd, mac, ip, json.dumps(route))


def zebra_mac_entry(leaf, vni, mac):
    "zebra's view of one EVPN MAC entry, or None when absent"
    out = leaf.vtysh_cmd("show evpn mac vni %d mac %s json" % (vni, mac))
    try:
        parsed = json.loads(out)
    except ValueError:
        return None
    return parsed or None


def check_zebra_mac(leaf, vni, mac, expect_present, expect_type=None):
    """
    run_and_expect-compatible: None on success, offending output otherwise.
    """
    entry = zebra_mac_entry(leaf, vni, mac)
    present = entry is not None
    if present != expect_present:
        return "vni %d mac %s: %s" % (vni, mac, json.dumps(entry))
    if present and expect_type:
        # entry may be keyed by the MAC or flat
        info = entry.get(mac, entry)
        if info.get("type") != expect_type:
            return "vni %d mac %s type %s != %s" % (
                vni,
                mac,
                info.get("type"),
                expect_type,
            )
    return None


def zebra_neigh_entry(leaf, vni, ip):
    "zebra's view of one EVPN neighbor entry, or None when absent"
    out = leaf.vtysh_cmd("show evpn arp-cache vni %d ip %s json" % (vni, ip))
    try:
        parsed = json.loads(out)
    except ValueError:
        # the command prints nothing at all when the entry is absent
        return None
    return parsed or None


def check_gw_neigh_binding(leaf, mac, neigh_type):
    """
    run_and_expect-compatible: the neighbor entry for the anycast
    gateway IP of every VNI is bound to `mac` and has type
    `neigh_type`.
    """
    for vni in VNIS:
        entry = zebra_neigh_entry(leaf, vni, GW_IPS[vni])
        if entry is None:
            return "vni %d ip %s: no neighbor entry" % (vni, GW_IPS[vni])
        if entry.get("mac") != mac or entry.get("type") != neigh_type:
            return "vni %d ip %s: %s/%s != %s/%s" % (
                vni,
                GW_IPS[vni],
                entry.get("type"),
                entry.get("mac"),
                neigh_type,
                mac,
            )
    return None


def check_own_gw_mac(leaf, expect_present):
    """
    run_and_expect-compatible: the leaf's own gateway MAC is (not) a
    local MAC of every VNI. zebra creates that MAC entry as part of the
    gateway MACIP add, in the same event that rebinds the anycast
    neighbors, and unlike the neighbors it stays put.
    """
    mac = LEAF_MACS[leaf.name]
    for vni in VNIS:
        result = check_zebra_mac(
            leaf, vni, mac, expect_present, "local" if expect_present else None
        )
        if result is not None:
            return result
    return None


def check_vni_remote_vteps(tgen):
    """
    run_and_expect-compatible convergence check: each leaf sees exactly
    the other leaf as remote VTEP on every VNI, in zebra and in the
    bridge FDB. The single vxlan device makes the HREP entries carry a
    src_vni, which is what the library helper matches on.
    """
    for lname, peer in (("leaf1", "leaf2"), ("leaf2", "leaf1")):
        result = evpn_verify_vni_remote_vteps(tgen.gears[lname], VNIS, [LEAF_LO[peer]])
        if result is not None:
            return "%s: %s" % (lname, result)
    return None


def check_leaf1_gw_bindings_on_leaf2(tgen, expect_present):
    """
    run_and_expect-compatible: leaf1's gateway MAC is (not) a remote
    MAC in leaf2's zebra and its MAC+IP route is (not) in leaf2's BGP
    table, for every VNI.
    """
    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    mac = LEAF_MACS["leaf1"]

    for vni in VNIS:
        result = check_zebra_mac(
            leaf2, vni, mac, expect_present, "remote" if expect_present else None
        )
        if result is not None:
            return "zebra: %s" % result
        result = check_bgp_macip(leaf2, leaf1, vni, mac, GW_IPS[vni], expect_present)
        if result is not None:
            return "bgp: %s" % result
    return None


#
# Tests
#


def test_the_configuration_loads():
    "frr.conf, its YANG section with the BGP and EVPN tree included, loaded without a refusal."
    tgen = _tgen_or_skip()
    for router in tgen.routers().values():
        config_loads_ok(router)


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both VNIs"
    tgen = _tgen_or_skip()
    test_fn = partial(check_vni_remote_vteps, tgen)
    _, result = topotest.run_and_expect(test_fn, None, count=60, wait=1)
    assert result is None, "EVPN did not converge: %s" % result


def test_gw_bindings_installed_on_peer():
    """
    leaf1 advertises its SVI MAC + the shared IP per VNI as an IRB
    type-2 route and leaf2 installs the binding: leaf1's MAC is a remote
    MAC in leaf2's zebra. This is the remote neighbor state the takeover
    in the next test builds on.
    """
    tgen = _tgen_or_skip()
    test_fn = partial(check_leaf1_gw_bindings_on_leaf2, tgen, True)
    _, result = topotest.run_and_expect(test_fn, None, count=30, wait=1)
    assert result is None, "leaf1 gateway bindings missing on leaf2: %s" % result


def test_gw_withdraw_after_local_takeover():
    """
    leaf2 gains the shared addresses and configures them as its IRB
    addresses while leaf1's binding for the IP is installed as a remote
    neighbor, then leaf1 withdraws its bindings. leaf2 must process the
    withdrawal and stay alive. zebra must not free the taken-over
    neighbor while it is still linked on the old MAC's neigh_list, which
    would abort leaf2's zebra under ASAN right here. The addresses
    arrive only now so that the remote neighbor install above happens:
    a local IRB set that owns an address leaves it alone against a
    peer's route.
    """
    tgen = _tgen_or_skip()
    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]

    for cycle in (1, 2):
        logger.info("takeover/withdraw cycle %d", cycle)

        # leaf1's gateway bindings are installed on leaf2
        test_fn = partial(check_leaf1_gw_bindings_on_leaf2, tgen, True)
        _, result = topotest.run_and_expect(test_fn, None, count=30, wait=1)
        assert (
            result is None
        ), "cycle %d: leaf1 gateway bindings missing on leaf2: %s" % (cycle, result)

        # the shared anycast IPs are remote neighbors bound to leaf1's
        # gateway MAC. These are the entries the gateway MACIP add on
        # leaf2 reuses.
        test_fn = partial(check_gw_neigh_binding, leaf2, LEAF_MACS["leaf1"], "remote")
        _, result = topotest.run_and_expect(test_fn, None, count=30, wait=1)
        assert (
            result is None
        ), "cycle %d: anycast IPs are not remote neighbors of leaf1: %s" % (
            cycle,
            result,
        )

        # leaf2 has not run a gateway MACIP add yet, so its own gateway
        # MAC is not in the VNIs
        test_fn = partial(check_own_gw_mac, leaf2, False)
        _, result = topotest.run_and_expect(test_fn, None, count=30, wait=1)
        assert result is None, "cycle %d: leaf2 gateway MAC already present: %s" % (
            cycle,
            result,
        )

        # leaf2 now gains the anycast addresses. The advertisement knob
        # is still off, so nothing is advertised yet and the remote
        # neighbors stay put.
        set_gw_addrs(leaf2, True)
        test_fn = partial(check_zebra_gw_addrs, leaf2, True)
        _, result = topotest.run_and_expect(test_fn, None, count=30, wait=1)
        assert result is None, "cycle %d: zebra did not pick up the addresses: %s" % (
            cycle,
            result,
        )

        # Configuring the address as leaf2's IRB address rebinds those
        # neighbors to leaf2's own MAC. Poll for leaf2's own MAC, which the
        # same reconcile creates as a local IRB MAC of the VNIs.
        set_irb_address(leaf2, True)

        test_fn = partial(check_own_gw_mac, leaf2, True)
        _, result = topotest.run_and_expect(test_fn, None, count=30, wait=1)
        assert (
            result is None
        ), "cycle %d: leaf2 did not process the gateway MACIP add: %s" % (
            cycle,
            result,
        )

        # leaf1 withdraws; leaf2 processes the remote MACIP delete for
        # leaf1's MAC. This step is where a use-after-free would show.
        set_irb_address(leaf1, False)

        test_fn = partial(check_leaf1_gw_bindings_on_leaf2, tgen, False)
        _, result = topotest.run_and_expect(test_fn, None, count=30, wait=1)
        assert result is None, (
            "cycle %d: leaf1 gateway bindings still on leaf2 after "
            "withdrawal: %s" % (cycle, result)
        )

        assert (
            not tgen.routers_have_failure()
        ), "cycle %d: a daemon died processing the withdrawal: %s" % (
            cycle,
            tgen.errors,
        )

        # Restore the initial single-advertiser state for the next
        # cycle. leaf1 must only re-advertise after leaf2 has dropped its
        # IRB address: a route that arrives while leaf2's IRB set owns
        # the address leaves the local entry alone and never becomes the
        # remote neighbor the next cycle builds on.
        set_irb_address(leaf2, False)
        test_fn = partial(check_own_gw_mac, leaf2, False)
        _, result = topotest.run_and_expect(test_fn, None, count=30, wait=1)
        assert result is None, "cycle %d: leaf2 kept its IRB MAC: %s" % (cycle, result)
        set_gw_addrs(leaf2, False)
        test_fn = partial(check_zebra_gw_addrs, leaf2, False)
        _, result = topotest.run_and_expect(test_fn, None, count=30, wait=1)
        assert result is None, "cycle %d: zebra kept the removed addresses: %s" % (
            cycle,
            result,
        )
        set_irb_address(leaf1, True)

    # leaf2's zebra is still fully responsive
    test_fn = partial(check_vni_remote_vteps, tgen)
    _, result = topotest.run_and_expect(test_fn, None, count=30, wait=1)
    assert result is None, "EVPN state gone after the churn: %s" % result


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
