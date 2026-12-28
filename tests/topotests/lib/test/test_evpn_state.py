#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The EVPN inventory reader of lib/evpn_state.py on recorded shows: the VNI
mapped to the intent key, each flag to its owner, and a show that is
missing or does not parse failing the read. No topology: a stand-in router
answers from lib/test/evpn_state_data/.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import evpn_state, evpn_state_zebra
from lib.evpn_state_bgpd import COPIES, COPY
from lib.evpn_state import KERNEL, BGPD, MAC, MACIP, NH, RMAC, VTEP, ZEBRA
from lib.test.evpn_state_fake import Router

BD = ("dc", "vpls", "bd100")
TENANT = ("dc", "vrf", "vrf-blue")
DOMAIN = ("dc", "domain", "dc")
EDGE_DOMAIN = DOMAIN
G_MAC = "1a:2b:3c:4d:5e:05"
G_IP = "10.20.0.5"
R2 = "10.100.0.2"
R2_RMAC = "52:54:00:00:02:ba"
SERVICES = "show mgmt datastore-contents running xpath /frr-services:services json"


def _read(name="irb_r3"):
    return evpn_state.read(Router(name))


def test_each_vni_maps_to_its_intent_key():
    "VNI 100 is the bridge domain bd100 of domain dc, L3VNI 2234 vrf-blue."
    state = _read()
    assert set(state[ZEBRA]["instances"]) == {BD, TENANT}
    assert set(state[BGPD]["instances"]) == {BD, TENANT, DOMAIN}
    assert set(state[KERNEL]["instances"]) == {BD, TENANT}
    assert state[KERNEL]["instances"][BD]["vxlan"] == "vxlan100"
    assert state[KERNEL]["instances"][TENANT]["vxlan"] == "vxlan2234"
    for name in (ZEBRA, KERNEL):
        entries = state[name]["entries"]
        assert (BD, MAC, G_MAC) in entries, name
        assert (BD, MACIP, G_IP) in entries, name
        assert (BD, VTEP, R2) in entries, name
        assert (TENANT, RMAC, R2_RMAC) in entries, name
        assert (TENANT, NH, R2) in entries, name


def test_remote_entries_are_owned_by_bgpd_with_their_vtep():
    "r2's MAC, MAC/IP binding and VTEP on r3: bgpd owns them, at r2's VTEP."
    entries = _read()[ZEBRA]["entries"]
    assert entries[(BD, MAC, G_MAC)]["owners"] == ("bgpd vtep " + R2,)
    assert entries[(BD, MACIP, G_IP)]["owners"] == ("bgpd vtep " + R2,)
    assert entries[(BD, VTEP, R2)]["owners"] == ("bgpd",)
    assert entries[(BD, VTEP, R2)]["value"] == {"flood": "HER"}
    assert entries[(BD, MACIP, G_IP)]["value"]["mac"] == G_MAC


def test_router_macs_and_next_hops_have_unknown_owners():
    "No show lists the hosts of a router MAC or a next-hop neighbor."
    entries = _read()[ZEBRA]["entries"]
    assert entries[(TENANT, RMAC, R2_RMAC)] == {
        "owners": ("unknown",),
        "value": {"vtepIp": R2},
    }
    assert entries[(TENANT, NH, R2)] == {
        "owners": ("unknown",),
        "value": {"routerMac": R2_RMAC},
    }


def test_kernel_rows_are_owned_by_their_writer():
    "zebra's rows carry extern_learn, the flood rows and device MACs are static."
    entries = _read()[KERNEL]["entries"]
    assert entries[(BD, MAC, G_MAC)]["owners"] == ("zebra",)
    assert entries[(BD, MACIP, G_IP)]["owners"] == ("zebra",)
    assert entries[(TENANT, NH, R2)]["owners"] == ("zebra",)
    assert entries[(TENANT, RMAC, R2_RMAC)]["owners"] == ("zebra",)
    assert entries[(BD, VTEP, R2)]["owners"] == ("static",)
    rows = entries[(BD, MAC, G_MAC)]["value"]["rows"]
    assert {"ifname": "vxlan100", "dst": R2} in [
        {k: row[k] for k in ("ifname", "dst") if k in row} for row in rows
    ]


def test_mh_flags_map_to_local_sync_and_es_owners():
    """On a member of an Ethernet segment: a local MAC an ES peer also has,
    a MAC behind a remote segment, a binding seen only by the ES peer, and
    the segments themselves."""
    state = _read("mh_torm11")
    entries = state[ZEBRA]["entries"]
    bd = ("dc", "vpls", "bd1000")
    assert entries[(bd, MAC, "00:00:00:00:00:11")]["owners"] == (
        "local",
        "sync active",
    )
    assert entries[(bd, MAC, "00:00:00:00:00:21")]["owners"] == (
        "bgpd es 03:44:38:39:ff:ff:02:00:00:01",
    )
    assert entries[(bd, MACIP, "45.0.0.11")]["owners"] == ("local inactive",)
    segment = entries[
        (("dc", "domain", "dc"), "Ethernet segment", "03:44:38:39:ff:ff:01:00:00:01")
    ]
    assert segment["owners"] == ("local", "remote")
    assert "nexthopGroup" not in segment["value"]


@pytest.mark.parametrize(
    "entry, owners, kept",
    [
        ({"type": "local", "intf": "p1"}, ["local"], {"intf": "p1"}),
        ({"type": "local", "stickyMac": True}, ["local static"], {}),
        (
            {"type": "local", "localInactive": True, "peerActive": True},
            ["local inactive", "sync active"],
            {},
        ),
        ({"type": "remote", "remoteVtep": "V"}, ["bgpd vtep V"], {}),
        (
            {"type": "remote", "remoteVtep": "V", "stickyMac": True},
            ["bgpd vtep V sticky"],
            {},
        ),
        (
            {"type": "remote", "remoteVtep": "V", "remoteGatewayMac": True},
            ["bgpd vtep V default-gateway"],
            {},
        ),
        ({"type": "remote", "remoteEs": "E", "esi": "E"}, ["bgpd es E"], {"esi": "E"}),
        ({"type": "auto", "neighbors": "none"}, ["auto"], {"neighbors": "none"}),
        (
            {"irb": True, "irbAnycast": True, "macOnly": True},
            ["intent irb anycast"],
            {"macOnly": True},
        ),
        ({"type": "local", "irb": True}, ["local", "intent irb"], {}),
        ({"peerProxy": True, "peerActive": True}, ["sync active", "sync proxy"], {}),
    ],
)
def test_each_flag_maps_to_its_owner(entry, owners, kept):
    "Each flag zebra shows becomes an owner, the other fields stay."
    entry = dict(entry)
    assert sorted(evpn_state_zebra.owners(entry)) == sorted(owners)
    assert entry == kept


def test_an_unknown_entry_type_fails():
    "A type the reader does not know is no owner it can guess."
    with pytest.raises(evpn_state.InventoryError, match="unknown entry type"):
        evpn_state_zebra.owners({"type": "elsewhere"})


def test_ignored_fields_are_dropped_and_nothing_else():
    "Timers, counters and kernel numbers go, every other field stays."
    entries = _read()[ZEBRA]["entries"]
    value = entries[(BD, MAC, G_MAC)]["value"]
    assert "uptime" not in value and "detectionCount" not in value
    assert value["remoteSequence"] == 0 and value["isDuplicate"] is False
    instance = _read()[ZEBRA]["instances"][BD]
    assert "vxlanIfindex" not in instance and "sviIfindex" not in instance
    assert instance["vxlanInterface"] == "vxlan100"


def _copy(vrf, prefix, peer, **place):
    "A copy of peer's EVPN route of prefix in vrf, as bgpd shows it."
    source = {"vrf": "VRF default", "table": "l2VpnEvpn", "rd": "10.0.0.2:3"}
    return {
        "copy": dict(place, vrf="VRF " + vrf, prefix=prefix),
        "kind": "evpnImport",
        "source": dict(source, prefix="[5]:[0]:[24]:[10.1.0.0]"),
        "sourcePeer": peer,
    }


def test_a_copy_belongs_to_the_instance_of_its_vrf():
    "Two copies of one prefix are one entry with two sources, in any order."
    here = {"table": "ipv4Unicast"}
    rows = [_copy("vrf-blue", "10.1.0.0/24", R2, **here)]
    rows.append(_copy("vrf-blue", "10.1.0.0/24", "10.100.0.9", **here))
    rows.append(_copy("other", "10.1.0.0/24", R2, **here))
    states = []
    for copies in (rows, rows[::-1]):
        router = Router("irb_r3")
        router.outputs[COPIES] = json.dumps({"copies": copies})
        entries = evpn_state.read(router)[BGPD]["entries"]
        states.append({k: v for k, v in entries.items() if k[1] == COPY})
    assert states[0] == states[1]
    source = "evpnImport of VRF default l2VpnEvpn 10.0.0.2:3 [5]:[0]:[24]:[10.1.0.0]"
    both = states[0].pop((TENANT, COPY, "ipv4Unicast 10.1.0.0/24"))
    assert both["owners"] == ("peer " + R2, "peer 10.100.0.9")
    assert both["value"]["sources"] == [
        "%s by %s" % (source, peer) for peer in (R2, "10.100.0.9")
    ]
    assert list(states[0]) == [(("", "vrf", "other"), COPY, "ipv4Unicast 10.1.0.0/24")]


def test_a_copy_without_a_source_fails():
    "A source that was freed while a copy held it is no state."
    row = _copy("vrf-blue", "10.1.0.0/24", R2, table="ipv4Unicast")
    del row["source"]
    router = Router("irb_r3")
    router.outputs[COPIES] = json.dumps({"copies": [row]})
    with pytest.raises(evpn_state.InventoryError, match="without a source"):
        evpn_state.read(router)


def _commands():
    "Every command read() asks, the datastore reads apart."
    router = Router("irb_r3")
    evpn_state.read(router)
    return [cmd for cmd in router.asked if not cmd.startswith("show mgmt")]


@pytest.mark.parametrize("cmd", _commands())
def test_a_missing_show_fails(cmd):
    "A show that prints nothing, or a refusal, fails the read and names itself."
    for output in ("", "% Unknown command: " + cmd):
        router = Router("irb_r3")
        router.outputs[cmd] = output
        with pytest.raises(evpn_state.InventoryError, match=cmd.split()[0]) as err:
            evpn_state.read(router)
        assert cmd in str(err.value)


@pytest.mark.parametrize("cmd", _commands())
def test_a_malformed_show_fails(cmd):
    "A show cut in the middle fails the read and names itself."
    router = Router("irb_r3")
    text = router.output(cmd)
    router.outputs[cmd] = text[: len(text) // 2]
    with pytest.raises(evpn_state.InventoryError, match="does not parse") as err:
        evpn_state.read(router)
    assert cmd in str(err.value)


def test_a_malformed_configuration_fails():
    "The running configuration that does not parse fails the read."
    router = Router("irb_r3")
    router.outputs[SERVICES] = '{"frr-services:services": {'
    with pytest.raises(evpn_state.InventoryError, match="does not parse"):
        evpn_state.read(router)


def test_a_vni_no_configuration_declares_fails():
    "zebra's VNI 100 without the bridge domain that declares it fails."

    def drop_vpls(doc):
        del doc["frr-services:services"]["vpls"]
        return doc

    router = Router("irb_r3")
    router.edit(SERVICES, drop_vpls)
    with pytest.raises(evpn_state.InventoryError, match="VNI 100 is declared by no"):
        evpn_state.read(router)


def _services(*vpls):
    return {
        "frr-services:services": {
            "domain": [{"name": "dc"}, {"name": "dc2"}],
            "vpls": list(vpls),
        }
    }


def _vpls(name, *domains):
    return {
        "name": name,
        "domain": [{"name": d, "evpn": {"vni": vni}} for d, vni in domains],
    }


def test_two_vnis_of_one_bridge_domain_fail():
    "A bridge domain with VNIs in two domains: the shows could not tell them apart."
    with pytest.raises(evpn_state.InventoryError, match="more than one domain"):
        evpn_state.Intent(_services(_vpls("bd", ("dc", 100), ("dc2", 200))), {})


def test_one_vni_of_two_bridge_domains_fails():
    "One VNI declared by two bridge domains, or by one and a vrf, fails."
    with pytest.raises(evpn_state.InventoryError, match="VNI 100 names"):
        evpn_state.Intent(
            _services(_vpls("a", ("dc", 100)), _vpls("b", ("dc", 100))), {}
        )
    vrfs = {
        "frr-vrf:vrf": [
            {
                "name": "t",
                "frr-services:l3vpn": {
                    "domain": [{"name": "dc", "evpn": {"l3vni": 100}}]
                },
            }
        ]
    }
    with pytest.raises(evpn_state.InventoryError, match="VNI 100 names"):
        evpn_state.Intent(_services(_vpls("a", ("dc", 100))), vrfs)


def test_the_intent_names_each_instance_and_tenant():
    "Each declared VNI names its instance, a bridge domain its tenant."
    vrfs = {
        "frr-vrf:vrf": [
            {"name": "default"},
            {
                "name": "t",
                "frr-services:l3vpn": {
                    "domain": [{"name": "dc", "evpn": {"l3vni": 9}}]
                },
            },
        ]
    }
    services = _services(
        _vpls("a", ("dc", 100)), dict(_vpls("b", ("dc", 200)), vrf="t")
    )
    services["frr-services:services"]["domain"] = [
        {"name": "dc", "underlay-vrf": "default"}
    ]
    intent = evpn_state.Intent(services, vrfs)
    assert intent.instance(100) == ("dc", "vpls", "a")
    assert intent.instance("9") == ("dc", "vrf", "t")
    assert intent.tenant == {("dc", "vpls", "a"): "", ("dc", "vpls", "b"): "t"}
    assert intent.vrf_instance("default") == ("dc", "domain", "dc")
    assert intent.vrf_instance("t") == ("dc", "vrf", "t")
    assert intent.vrf_instance("other") is None


# leaf1 of bgp_evpn_irb_edge: one VXLAN device in external mode, vxlan0, for
# VNI 100 on VLAN 100, VNI 200 on VLAN 200 and L3VNI 4000 on VLAN 4000
EDGE = "edge_leaf1"
EDGE_BD100 = ("dc", "vpls", "bd100")
EDGE_BD200 = ("dc", "vpls", "bd200")
EDGE_T10 = ("dc", "vrf", "T10")
LEAF2 = "10.30.30.30"
LEAF2_RMAC = "02:be:ef:00:02:a0"
# leaf2's own MAC in VNI 100, a remote sticky MAC on leaf1
LEAF2_MAC100 = "02:be:ef:00:02:64"
TUNNELS = "bridge -j vlan tunnelshow"
LINKS = "ip -j -d link show"


def test_a_single_vxlan_device_has_one_instance_per_vni():
    "The VLAN to VNI map of vxlan0 names each instance, its VLAN and its SVI."
    state = _read(EDGE)
    instances = state[KERNEL]["instances"]
    assert set(instances) == {EDGE_BD100, EDGE_BD200, EDGE_T10}
    for key, vni, svi in (
        (EDGE_BD100, 100, "vlan100"),
        (EDGE_BD200, 200, "vlan200"),
        (EDGE_T10, 4000, "vlan4000"),
    ):
        assert instances[key]["vxlan"] == "vxlan0"
        assert instances[key]["vni"] == vni
        assert instances[key]["vlan"] == vni
        assert instances[key]["svi"] == svi
        assert instances[key]["vrf"] == "t10"
        assert instances[key]["bridge"] == "bridge"
    assert set(state[ZEBRA]["instances"]) == set(instances)


def test_rows_of_a_single_vxlan_device_go_to_the_instance_of_their_vni():
    """A row of vxlan0 to a VTEP carries its VNI (src_vni), a row of the
    bridge its VLAN: each lands in the instance the VNI or VLAN names."""
    state = _read(EDGE)
    instances = state[KERNEL]["instances"]
    entries = state[KERNEL]["entries"]
    seen = set()
    for (key, kind, _), entry in entries.items():
        if kind not in (MAC, RMAC, VTEP):
            continue
        rows = entry["value"]["rows"] if kind != VTEP else [entry["value"]]
        for row in rows:
            if "src_vni" in row:
                assert row["src_vni"] == instances[key]["vni"], (key, row)
                seen.add((key, "vni"))
            if "vlan" in row:
                assert row["vlan"] == instances[key]["vlan"], (key, row)
                seen.add((key, "vlan"))
    assert seen == {(k, w) for k in instances for w in ("vni", "vlan")}
    assert (EDGE_BD100, VTEP, LEAF2) in entries
    assert (EDGE_BD200, VTEP, LEAF2) in entries
    assert (EDGE_T10, VTEP, LEAF2) not in entries
    assert entries[(EDGE_T10, RMAC, LEAF2_RMAC)]["owners"] == ("zebra",)
    rows = entries[(EDGE_BD100, MAC, LEAF2_MAC100)]["value"]["rows"]
    assert {"dst": LEAF2, "src_vni": 100} in [
        {k: row[k] for k in ("dst", "src_vni") if k in row} for row in rows
    ]


def test_rows_of_no_vni_are_not_read():
    "A row of VLAN 1, or without a VLAN, on a VLAN-aware bridge is no instance's."
    entries = _read(EDGE)[KERNEL]["entries"]
    for (key, kind, _), entry in entries.items():
        if kind in (MAC, RMAC):
            for row in entry["value"]["rows"]:
                assert "vlan" in row or "src_vni" in row, (key, row)
                assert row.get("vlan") != 1, (key, row)


def test_next_hops_of_a_single_vxlan_device_belong_to_the_domain():
    """zebra keeps one next-hop neighbor per VTEP on vxlan0 for all its L3
    instances: the domain's, in zebra and in the kernel."""
    state = _read(EDGE)
    for name in (ZEBRA, KERNEL):
        entry = state[name]["entries"][(EDGE_DOMAIN, NH, LEAF2)]
        assert entry["value"].get("routerMac", entry["value"].get("lladdr")) == (
            LEAF2_RMAC
        ), name
    assert state[KERNEL]["entries"][(EDGE_DOMAIN, NH, LEAF2)]["owners"] == ("zebra",)
    assert state[KERNEL]["entries"][(EDGE_T10, NH, LEAF2)]["owners"] == ("zebra",)


def test_zebra_and_the_kernel_agree_on_a_single_vxlan_device():
    "Every entry zebra installed on leaf1 is in its kernel and back."
    # pylint: disable=import-outside-toplevel
    from lib import evpn_oracle

    assert evpn_oracle.desired_actual(_read(EDGE)) == []


def test_a_vni_on_two_vlans_fails():
    "vxlan0 maps VNI 100 to a second VLAN: two places for one instance."

    def second(doc):
        doc[0]["tunnels"].append({"vlan": 300, "tunid": 100})
        return doc

    router = Router(EDGE)
    router.edit(TUNNELS, second)
    with pytest.raises(evpn_state.InventoryError, match="bd100"):
        evpn_state.read(router)


def test_a_vlan_range_of_the_map_names_each_vni():
    "A range of the VLAN to VNI map (vlanEnd, tunidEnd) maps VLAN by VLAN."
    # pylint: disable=import-outside-toplevel
    from lib import evpn_state_kernel

    tunnels = [
        {
            "ifname": "vxlan0",
            "tunnels": [{"vlan": 100, "vlanEnd": 102, "tunid": 500, "tunidEnd": 502}],
        },
        {"ifname": "other", "tunnels": [{"vlan": 7, "tunid": 7}]},
    ]
    assert evpn_state_kernel.tunnels(tunnels, "vxlan0") == {
        100: 500,
        101: 501,
        102: 502,
    }


def test_a_vxlan_device_in_vni_filter_mode_fails():
    "A device that maps VNIs through its VNI filter is not read: named."

    def vnifilter(links):
        for link in links:
            if link["ifname"] == "vxlan0":
                link["linkinfo"]["info_data"]["vnifilter"] = True
        return links

    router = Router(EDGE)
    router.edit(LINKS, vnifilter)
    with pytest.raises(evpn_state.InventoryError, match="vxlan0.*VNI filter"):
        evpn_state.read(router)
