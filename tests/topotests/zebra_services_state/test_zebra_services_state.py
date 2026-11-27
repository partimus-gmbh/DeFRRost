# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra as the frr-services backend: configuration enters as YANG JSON
through "mgmt edit", operational state is read through "show mgmt
get-data".

r1 has VRF t10 with bridge br100 (VNI 100) and bridge br200 (VNI 200),
each a traditional bridge whose SVI is the bridge itself. It also has the
VLAN-aware bridge brv carrying VNI 300 on VLAN 30 and VNI 400 on VLAN 40,
with the SVIs brv.30 in VRF t30 and brv.40 in VRF t40. bgpd does not run:
the bridge domain binding comes from the kernel devices, not from EVPN.
"""

import json
import os

import pytest
from lib import topotest
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
ROOT = "/frr-services:services"
MODULE = "frr-services:services"
SVI_MAC = "02:00:00:00:01:00"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add t10 type vrf table 110")
    r1.cmd_raises("ip link set t10 up")
    for vni, mac in ((100, SVI_MAC), (200, "02:00:00:00:02:00")):
        r1.cmd_raises(f"ip link add br{vni} type bridge")
        r1.cmd_raises(f"ip link set br{vni} address {mac}")
        r1.cmd_raises(f"ip link set br{vni} master t10")
        r1.cmd_raises(
            f"ip link add vxlan{vni} type vxlan id {vni} dstport 4789"
            " local 10.0.0.1 nolearning"
        )
        r1.cmd_raises(f"ip link set vxlan{vni} master br{vni} addrgenmode none")
        r1.cmd_raises(f"ip link set br{vni} up")
        r1.cmd_raises(f"ip link set vxlan{vni} up")
    r1.cmd_raises("ip link add brv type bridge vlan_filtering 1")
    r1.cmd_raises("ip link set brv up")
    for vni, vid in ((300, 30), (400, 40)):
        r1.cmd_raises(f"ip link add t{vid} type vrf table 1{vid}")
        r1.cmd_raises(f"ip link set t{vid} up")
        r1.cmd_raises(
            f"ip link add vxlan{vni} type vxlan id {vni} dstport 4789"
            " local 10.0.0.1 nolearning"
        )
        r1.cmd_raises(f"ip link set vxlan{vni} master brv addrgenmode none")
        r1.cmd_raises(f"bridge vlan del vid 1 dev vxlan{vni}")
        r1.cmd_raises(f"bridge vlan add vid {vid} dev vxlan{vni} pvid untagged")
        r1.cmd_raises(f"bridge vlan add vid {vid} dev brv self")
        r1.cmd_raises(f"ip link add link brv name brv.{vid} type vlan id {vid}")
        r1.cmd_raises(f"ip link set brv.{vid} address 02:00:00:00:{vid:02x}:00")
        r1.cmd_raises(f"ip link set brv.{vid} master t{vid}")
        r1.cmd_raises(f"ip link set brv.{vid} up")
        r1.cmd_raises(f"ip link set vxlan{vni} up")
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def _edit(r1, op, xpath, data=None):
    "Apply a mgmt edit and commit it, return the vtysh output."
    xpath = xpath.replace("'", '"')
    cmd = f"mgmt edit {op} {xpath} lock commit"
    if data is not None:
        cmd += " " + json.dumps(data, separators=(",", ":"))
    return r1.net.cmd_nostatus(f"vtysh -c 'conf term' -c '{cmd}'")


def _edit_ok(r1, op, xpath, data=None):
    out = _edit(r1, op, xpath, data)
    assert "error" not in out.lower(), out


def _refused(r1, data, message, undo):
    """Merge data, expect mgmtd to refuse it with message, then drop the
    refused change from the candidate again."""
    out = _edit(r1, "merge", ROOT, {MODULE: data})
    assert message in out, out
    _edit(r1, "remove", undo)


def _state(r1):
    "The frr-services tree with operational state, keyed by name."
    out = json.loads(r1.vtysh_cmd(f"show mgmt get-data {ROOT} with-config json"))
    l3vpns = {}
    for l3vpn in out.get(MODULE, {}).get("l3vpn", []):
        l3vpn["vpls"] = {v["name"]: v for v in l3vpn.get("vpls", [])}
        l3vpns[l3vpn["name"]] = l3vpn
    return l3vpns


def _expect_state(r1, expected):
    _, result = topotest.run_and_expect(
        lambda: topotest.json_cmp(_state(r1), expected), None, count=10, wait=1
    )
    assert result is None, result


def _vpls(name, vni, gateways=None, domain="dc"):
    v = {
        "name": name,
        "domain": [{"name": domain, "evpn": {"vni": vni}}],
        "irb": {
            "unique": {
                "ipv4": {"address": ["192.0.2.2/24"]},
                "ipv6": {"link-local": "fe80::2", "address": ["2001:db8::2/64"]},
            },
        },
    }
    if gateways:
        v["irb"]["dataplane"] = {"linux": {"unique-on-interface": "svi"}}
        v["irb"]["anycast"] = gateways
    return v


GW1 = {"name": "gw1", "ipv4": ["192.0.2.1"], "ipv6": {"link-local": "fe80::1"}}
WEB = ROOT + "/l3vpn[name='TENANT-10']/vpls[name='web']"


def test_bridge_domain_state(tgen):
    """A tenant with a bridge domain and an anycast set: addresses read
    back exactly as configured, the bridge domain is bound to br100 without
    EVPN, the unique MAC is the SVI's MAC, the set uses the auto MACs."""
    r1 = tgen.gears["r1"]
    _edit_ok(
        r1,
        "merge",
        ROOT,
        {
            MODULE: {
                "domain": [
                    {"name": "dc", "transport": ["vxlan"]},
                    {"name": "dc2", "transport": ["vxlan"]},
                ],
                "l3vpn": [
                    {
                        "name": "TENANT-10",
                        "vrf": "t10",
                        "vpls": [_vpls("web", 100, [GW1])],
                    }
                ],
            }
        },
    )
    _expect_state(
        r1,
        {
            "TENANT-10": {
                "oper-vrf": "t10",
                "vrf-origin": "configured",
                "vpls": {
                    "web": {
                        "irb": {
                            "unique": {
                                "ipv4": {"address": ["192.0.2.2/24"]},
                                "ipv6": {
                                    "link-local": "fe80::2",
                                    "address": ["2001:db8::2/64"],
                                },
                                "oper-mac": SVI_MAC,
                                "mac-origin": "auto",
                            },
                            "oper-svi": "br100",
                            "svi-state": "resolved",
                            "anycast": [
                                {
                                    "name": "gw1",
                                    "ipv4": ["192.0.2.1"],
                                    "oper-mac-ipv4": "00:00:5e:00:01:01",
                                    "oper-mac-ipv6": "00:00:5e:00:02:01",
                                    "mac-origin": "auto",
                                }
                            ],
                        }
                    }
                },
            }
        },
    )


def test_vrf_name_fallback(tgen):
    "Without vrf, the l3vpn name is the VRF name."
    r1 = tgen.gears["r1"]
    _edit_ok(r1, "merge", ROOT, {MODULE: {"l3vpn": [{"name": "t20"}]}})
    _expect_state(r1, {"t20": {"oper-vrf": "t20", "vrf-origin": "fallback"}})


def test_svi_in_other_vrf(tgen):
    """br200 carries VNI 200 but is in VRF t10. A bridge domain of tenant
    t20 with VNI 200 is not bound to it: no SVI and no MAC."""
    r1 = tgen.gears["r1"]
    _edit_ok(
        r1,
        "merge",
        ROOT,
        {MODULE: {"l3vpn": [{"name": "t20", "vpls": [_vpls("app", 200)]}]}},
    )
    _expect_state(
        r1,
        {"t20": {"vpls": {"app": {"irb": {"svi-state": "vrf-mismatch"}}}}},
    )
    irb = _state(r1)["t20"]["vpls"]["app"]["irb"]
    assert "oper-mac" not in irb["unique"] and "oper-svi" not in irb, irb
    _edit_ok(r1, "remove", ROOT + "/l3vpn[name='t20']/vpls[name='app']")


def test_ambiguous_vni(tgen):
    """VNI 100 in a second domain is valid configuration, but on this node
    it no longer names one bridge domain: both stay unbound until it goes."""
    r1 = tgen.gears["r1"]
    _edit_ok(
        r1,
        "merge",
        ROOT,
        {
            MODULE: {
                "l3vpn": [{"name": "t20", "vpls": [_vpls("dup", 100, domain="dc2")]}]
            }
        },
    )
    _expect_state(
        r1, {"TENANT-10": {"vpls": {"web": {"irb": {"svi-state": "ambiguous"}}}}}
    )
    assert "oper-mac" not in _state(r1)["TENANT-10"]["vpls"]["web"]["irb"]["unique"]

    _edit_ok(r1, "remove", ROOT + "/l3vpn[name='t20']/vpls[name='dup']")
    _expect_state(
        r1, {"TENANT-10": {"vpls": {"web": {"irb": {"svi-state": "resolved"}}}}}
    )


def test_configured_gateway_mac(tgen):
    "A configured anycast MAC serves both address families."
    r1 = tgen.gears["r1"]
    gw = dict(GW1, mac="02:aa:00:00:00:01")
    _edit_ok(
        r1,
        "merge",
        ROOT,
        {MODULE: {"l3vpn": [{"name": "TENANT-10", "vpls": [_vpls("web", 100, [gw])]}]}},
    )
    _expect_state(
        r1,
        {
            "TENANT-10": {
                "vpls": {
                    "web": {
                        "irb": {
                            "anycast": [
                                {
                                    "name": "gw1",
                                    "oper-mac-ipv4": "02:aa:00:00:00:01",
                                    "oper-mac-ipv6": "02:aa:00:00:00:01",
                                    "mac-origin": "configured",
                                }
                            ]
                        }
                    }
                }
            }
        },
    )


def test_duplicate_vni_refused(tgen):
    "A VNI used by two bridge domains of one domain is refused by mgmtd."
    r1 = tgen.gears["r1"]
    _refused(
        r1,
        {"l3vpn": [{"name": "t20", "vpls": [_vpls("app", 100)]}]},
        "VNI 100 is used twice in domain dc",
        ROOT + "/l3vpn[name='t20']/vpls[name='app']",
    )
    assert "app" not in _state(r1)["t20"]["vpls"]


def test_effective_vrf_collision_refused(tgen):
    """Tenant t20 has no vrf, so its VRF is t20. Another tenant that sets
    vrf t20 collides on the VRF name in use."""
    r1 = tgen.gears["r1"]
    _refused(
        r1,
        {"l3vpn": [{"name": "other", "vrf": "t20"}]},
        "VRF t20 is used by l3vpn",
        ROOT + "/l3vpn[name='other']",
    )
    assert "other" not in _state(r1)


def test_effective_gateway_mac_collision_refused(tgen):
    """Set gw1 uses its automatic IPv4 MAC 00:00:5e:00:01:01 after the
    configured MAC is removed. Set gw2 configures the same MAC."""
    r1 = tgen.gears["r1"]
    _edit_ok(r1, "remove", WEB + "/irb/anycast[name='gw1']/mac")
    gw2 = {"name": "gw2", "mac": "00:00:5e:00:01:01", "ipv4": ["192.0.2.3"]}
    _refused(
        r1,
        {
            "l3vpn": [
                {
                    "name": "TENANT-10",
                    "vpls": [{"name": "web", "irb": {"anycast": [gw2]}}],
                }
            ]
        },
        "both use MAC 00:00:5e:00:01:01",
        WEB + "/irb/anycast[name='gw2']",
    )


def test_delete(tgen):
    "Deleting a bridge domain, then the tenant, removes their state."
    r1 = tgen.gears["r1"]
    _edit_ok(r1, "remove", WEB)
    assert _state(r1)["TENANT-10"]["vpls"] == {}

    _edit_ok(r1, "remove", ROOT + "/l3vpn[name='TENANT-10']")
    assert "TENANT-10" not in _state(r1)


def test_gateway_mac_across_families_refused(tgen):
    """An IPv4-only and an IPv6-only anycast set with the same configured MAC
    claim one Ethernet address on the bridge."""
    r1 = tgen.gears["r1"]
    gws = [
        {"name": "gw3", "mac": "02:00:00:00:00:01", "ipv4": ["192.0.2.4"]},
        {"name": "gw4", "mac": "02:00:00:00:00:01", "ipv6": {"link-local": "fe80::4"}},
    ]
    _refused(
        r1,
        {"l3vpn": [{"name": "t20", "vpls": [_vpls("mac", 300, gws)]}]},
        "both use MAC 02:00:00:00:00:01",
        ROOT + "/l3vpn[name='t20']/vpls[name='mac']",
    )


def test_vrf_name_bytes(tgen):
    """A VRF name is ASCII, so 15 characters fit IFNAMSIZ. Two names that
    differ only after 15 bytes would otherwise collide when stored."""
    r1 = tgen.gears["r1"]
    _refused(
        r1,
        {"l3vpn": [{"name": "utf8", "vrf": "m\u00fcnchen-kunde-1"}]},
        "Unsatisfied pattern",
        ROOT + "/l3vpn[name='utf8']",
    )


def _snapshots(path):
    try:
        with open(path) as f:
            return f.read().count("frr-services: device snapshot")
    except FileNotFoundError:
        return 0


def test_vlan_aware_bridge_domains(tgen):
    """Bridge domains on a VLAN-aware bridge bind to the VLAN SVI of their
    VNI's access VLAN, each in its tenant's VRF. One bulk read takes one
    device snapshot, binding each bridge domain from it."""
    r1 = tgen.gears["r1"]
    log = os.path.join(tgen.logdir, "r1", "services-debug.log")
    r1.vtysh_cmd(f"conf t\nlog file {log} debug\ndebug zebra vxlan\n")
    _edit_ok(
        r1,
        "merge",
        ROOT,
        {
            MODULE: {
                "l3vpn": [
                    {"name": "T30", "vrf": "t30", "vpls": [_vpls("a", 300)]},
                    {"name": "T40", "vrf": "t40", "vpls": [_vpls("b", 400)]},
                ]
            }
        },
    )
    expected = {
        "T30": {
            "vpls": {
                "a": {
                    "irb": {
                        "oper-svi": "brv.30",
                        "svi-state": "resolved",
                        "unique": {"oper-mac": "02:00:00:00:1e:00"},
                    }
                }
            }
        },
        "T40": {
            "vpls": {
                "b": {
                    "irb": {
                        "oper-svi": "brv.40",
                        "svi-state": "resolved",
                        "unique": {"oper-mac": "02:00:00:00:28:00"},
                    }
                }
            }
        },
    }
    _expect_state(r1, expected)

    before = _snapshots(log)
    assert topotest.json_cmp(_state(r1), expected) is None
    assert _snapshots(log) == before + 1, "a bulk read took %d snapshots" % (
        _snapshots(log) - before
    )
    r1.vtysh_cmd("conf t\nno debug zebra vxlan\nno log file\n")
