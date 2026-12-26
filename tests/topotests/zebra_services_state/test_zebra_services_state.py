# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra as the frr-services backend: configuration enters as YANG JSON
through the MD-CLI's edit command, operational state is read through "show mgmt
get-data".

r1 has VRF t10 with bridge br100 (VNI 100) and bridge br200 (VNI 200),
each a traditional bridge whose SVI is the bridge itself. It also has the
VLAN-aware bridge brv carrying VNI 300 on VLAN 30 and VNI 400 on VLAN 40,
with the SVIs brv.30 in VRF t30 and brv.40 in VRF t40. bgpd does not run:
the bridge domain binding comes from the kernel devices, not from EVPN.

Every case replaces the services configuration with its own, in the one
domain dc a node supports (R1 of the EVPN design).
"""

import json
import os

import pytest
from lib import system_config, topotest, vrf_types
from lib.mgmt_edit import VRF, VRF_LIST, config, edits_refused, vrf_edits
from lib.mgmt_edit import edit_ok as _edit_ok
from lib.mgmt_edit import edits_ok, vrf_entries, vrf_list_edits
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


def _refused(r1, data, message):
    """Merge data (the vrf list and frr-services), expect mgmtd to refuse it
    with message and to leave the running and the candidate configuration
    as they were."""
    edits_refused(r1, vrf_edits("merge", data), message, [ROOT, VRF])


def _get(r1, xpath, top):
    return json.loads(r1.vtysh_cmd(f"show mgmt get-data {xpath} with-config json")).get(
        top, {}
    )


def _state(r1):
    """The vrf entries with operational state, keyed by name, each with its
    bridge domains under "vpls", keyed by name."""
    vrfs = {}
    for entry in _get(r1, VRF, VRF_LIST) or []:
        entry["vpls"] = {}
        vrfs[entry["name"]] = entry
    for vpls in _get(r1, ROOT, MODULE).get("vpls", []):
        if vpls.get("vrf") in vrfs:
            vrfs[vpls["vrf"]]["vpls"][vpls["name"]] = vpls
    return vrfs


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
WEB = ROOT + "/vpls[name='web']"


def _tenant(name, linux_vrf=None, vpls=()):
    "A vrf entry and its bridge domains, each naming it as its vrf."
    entry = {"name": name}
    if linux_vrf:
        entry["linux-vrf"] = linux_vrf
    return entry, [dict(v, vrf=name) for v in vpls]


def _tenant10(gateways=(GW1,)):
    "Tenant TENANT-10 in VRF t10 with bridge domain web, VNI 100 on br100."
    return _tenant("TENANT-10", "t10", [_vpls("web", 100, list(gateways))])


def _start(r1, *tenants):
    """Make the configuration the one domain dc over vrf default and the
    tenants, so that a case starts from its own configuration and not from
    what the cases before it left."""
    services = {
        "domain": [
            {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
        ]
    }
    vplss = [v for _, bds in tenants for v in bds]
    if vplss:
        services["vpls"] = vplss
    doc = vrf_types.typed(
        {VRF_LIST: [{"name": "default"}] + [e for e, _ in tenants], MODULE: services}
    )
    edits = [("replace", ROOT, {MODULE: doc[MODULE]})]
    edits_ok(r1, edits + vrf_list_edits(vrf_entries(r1), doc[VRF_LIST]))


def _svi_state(r1, vrf, vpls, state):
    _expect_state(r1, {vrf: {"vpls": {vpls: {"irb": {"svi-state": state}}}}})


def test_bridge_domain_state(tgen):
    """A tenant with a bridge domain and an anycast set: addresses read
    back exactly as configured, the bridge domain is bound to br100 without
    EVPN, the unique MAC is the SVI's MAC, the set uses the auto MACs."""
    r1 = tgen.gears["r1"]
    _start(r1, _tenant10())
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
    "Without linux-vrf, the entry's name is the VRF name."
    r1 = tgen.gears["r1"]
    _start(r1, _tenant("t20"))
    _expect_state(r1, {"t20": {"oper-vrf": "t20", "vrf-origin": "fallback"}})


def test_svi_in_other_vrf(tgen):
    """br200 carries VNI 200 but is in VRF t10. A bridge domain of tenant
    t20 with VNI 200 is not bound to it: no SVI and no MAC."""
    r1 = tgen.gears["r1"]
    _start(r1, _tenant("t20", vpls=[_vpls("app", 200)]))
    _svi_state(r1, "t20", "app", "vrf-mismatch")
    irb = _state(r1)["t20"]["vpls"]["app"]["irb"]
    assert "oper-mac" not in irb["unique"] and "oper-svi" not in irb, irb


def test_second_domain_refused(tgen):
    """VNI 100 in a second domain was the configuration that left both
    bridge domains of VNI 100 unbound. One domain only (R1 of the EVPN
    design): the second domain is refused, and web stays bound."""
    r1 = tgen.gears["r1"]
    _start(r1, _tenant10())
    _svi_state(r1, "TENANT-10", "web", "resolved")
    _refused(
        r1,
        {
            VRF_LIST: [{"name": "t20", "type": "tenant"}],
            MODULE: {
                "domain": [
                    {
                        "name": "dc2",
                        "transport": {"vxlan": {}},
                        "underlay-vrf": "default",
                    }
                ],
                "vpls": [dict(_vpls("dup", 100, domain="dc2"), vrf="t20")],
            },
        },
        "Only one domain is supported: domain dc and domain dc2",
    )
    _svi_state(r1, "TENANT-10", "web", "resolved")
    assert "t20" not in _state(r1)


def _present(r1, name):
    "Whether the kernel has the device name."
    status, _, _ = r1.net.cmd_status(f"ip link show {name}", warn=False)
    return status == 0


def _add_vxlan100(r1, name, port, bridge=None):
    "A VXLAN device name of VNI 100 on the UDP port port, in bridge, up."
    r1.cmd_raises(
        f"ip link add {name} type vxlan id 100 dstport {port}"
        " local 10.0.0.1 nolearning"
    )
    if bridge:
        r1.cmd_raises(f"ip link set {name} master {bridge} addrgenmode none")
    r1.cmd_raises(f"ip link set {name} up")


def _del_link(r1, name):
    "The kernel device name deleted where it exists, a failed delete raises."
    if _present(r1, name):
        r1.cmd_raises(f"ip link del {name}")


def _log_length(r1):
    return len(r1.run(f"cat {r1.gearlogdir}/zebra.log"))


def _ambiguity_said(r1, at, devices):
    """zebra said, after the log position at, that devices carry VNI 100:
    the warning names the devices, here zebra's only view of them."""
    log = r1.run(f"cat {r1.gearlogdir}/zebra.log")[at:]
    for line in log.splitlines():
        if "VNI 100 is carried by" in line and all(d in line for d in devices):
            return None
    return "zebra did not say that %s carry VNI 100" % " and ".join(devices)


def _zebra_evpn_vni(r1, vni, want):
    """zebra's EVPN, which needs no bgpd, shows the VNI with the fields want.
    A failed show is no answer."""
    try:
        out = json.loads(r1.vtysh_cmd(f"show evpn vni {vni} json"))
    except ValueError:
        return f"show evpn vni {vni} json gave no JSON answer"
    return topotest.json_cmp(out, want)


def _zebra_vni100(r1, want):
    return _zebra_evpn_vni(r1, 100, want)


def _zebra_vni100_ambiguous(r1):
    return _zebra_vni100(
        r1,
        {
            "type": "L2",
            "state": "Down",
            "downReason": "ambiguous",
            "ambiguousVxlanIntfs": ["vxlan100", "vxlan100b"],
        },
    )


def _zebra_vni100_on(r1, device):
    "VNI 100 has an instance on this device."
    return _zebra_vni100(
        r1, {"type": "L2", "vxlanInterface": device, "downReason": None}
    )


def _expect(check):
    _, result = topotest.run_and_expect(check, None, count=10, wait=1)
    assert result is None, result


def test_ambiguous_vni(tgen):
    """A second VXLAN device carrying VNI 100 (another UDP port): the VNI
    no longer names one device on this node, so web stays unbound and its
    svi-state is ambiguous, zebra names both devices, until the device
    goes. zebra's EVPN has the VNI on the one device, without a bgpd."""
    r1 = tgen.gears["r1"]
    _start(r1, _tenant10())
    _svi_state(r1, "TENANT-10", "web", "resolved")
    _expect(lambda: _zebra_vni100_on(r1, "vxlan100"))
    at = _log_length(r1)
    try:
        _add_vxlan100(r1, "vxlan100b", 4790)
        _svi_state(r1, "TENANT-10", "web", "ambiguous")
        irb = _state(r1)["TENANT-10"]["vpls"]["web"]["irb"]
        assert "oper-mac" not in irb["unique"] and "oper-svi" not in irb, irb
        _expect(lambda: _ambiguity_said(r1, at, ["vxlan100", "vxlan100b"]))
        _expect(lambda: _zebra_vni100_ambiguous(r1))
    finally:
        _del_link(r1, "vxlan100b")
    _svi_state(r1, "TENANT-10", "web", "resolved")
    _expect(lambda: _zebra_vni100_on(r1, "vxlan100"))


def test_ambiguous_vni_first_device_deleted(tgen):
    """vxlan100b (another UDP port) in br100 next to vxlan100: web is
    ambiguous. vxlan100 deleted: web is bound through vxlan100b's bridge
    br100. Restored: vxlan100b deleted, vxlan100 made again in br100."""
    r1 = tgen.gears["r1"]
    _start(r1, _tenant10())
    _svi_state(r1, "TENANT-10", "web", "resolved")
    at = _log_length(r1)
    try:
        _add_vxlan100(r1, "vxlan100b", 4790, "br100")
        _svi_state(r1, "TENANT-10", "web", "ambiguous")
        _expect(lambda: _ambiguity_said(r1, at, ["vxlan100", "vxlan100b"]))
        _expect(lambda: _zebra_vni100_ambiguous(r1))
        r1.cmd_raises("ip link del vxlan100")
        _expect_state(
            r1,
            {
                "TENANT-10": {
                    "vpls": {
                        "web": {"irb": {"svi-state": "resolved", "oper-svi": "br100"}}
                    }
                }
            },
        )
        _expect(lambda: _zebra_vni100_on(r1, "vxlan100b"))
    finally:
        _del_link(r1, "vxlan100b")
        if not _present(r1, "vxlan100"):
            _add_vxlan100(r1, "vxlan100", 4789, "br100")
    _svi_state(r1, "TENANT-10", "web", "resolved")
    _expect(lambda: _zebra_vni100_on(r1, "vxlan100"))


def test_configured_gateway_mac(tgen):
    "A configured anycast MAC serves both address families."
    r1 = tgen.gears["r1"]
    _start(r1, _tenant10([dict(GW1, mac="02:aa:00:00:00:01")]))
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
    """A VNI used by two bridge domains of one domain is refused by mgmtd.
    The refusal names both in the order of their names, whichever of the
    two the edit adds."""
    r1 = tgen.gears["r1"]
    _start(r1, _tenant10(), _tenant("t20"))
    _refused(
        r1,
        {
            VRF_LIST: [{"name": "t20", "type": "tenant"}],
            MODULE: {"vpls": [dict(_vpls("app", 100), vrf="t20")]},
        },
        "VNI 100 is used twice in domain dc: vpls app and vpls web",
    )
    _refused(
        r1,
        {
            VRF_LIST: [{"name": "A20", "type": "tenant"}],
            MODULE: {"vpls": [dict(_vpls("zoo", 100), vrf="A20")]},
        },
        "VNI 100 is used twice in domain dc: vpls web and vpls zoo",
    )
    state = _state(r1)
    assert "app" not in state["t20"]["vpls"] and "A20" not in state, state
    assert "zoo" not in json.dumps(state), state


def test_effective_vrf_collision_refused(tgen):
    """Tenant t20 has no linux-vrf, so its VRF is t20. Another entry that
    sets linux-vrf t20 collides on the VRF name in use."""
    r1 = tgen.gears["r1"]
    _start(r1, _tenant("t20"))
    _refused(
        r1,
        {VRF_LIST: [{"name": "other", "linux-vrf": "t20"}]},
        "Linux VRF t20 is the VRF of vrf ",
    )
    assert "other" not in _state(r1)


def test_effective_gateway_mac_collision_refused(tgen):
    """Set gw1 uses its automatic IPv4 MAC 00:00:5e:00:01:01 after the
    configured MAC is removed. Set gw2 configures the same MAC."""
    r1 = tgen.gears["r1"]
    _start(r1, _tenant10([dict(GW1, mac="02:aa:00:00:00:01")]))
    _edit_ok(r1, "remove", WEB + "/irb/anycast[name='gw1']/mac")
    gw2 = {"name": "gw2", "mac": "00:00:5e:00:01:01", "ipv4": ["192.0.2.3"]}
    _refused(
        r1,
        {MODULE: {"vpls": [{"name": "web", "irb": {"anycast": [gw2]}}]}},
        "both use MAC 00:00:5e:00:01:01",
    )


def test_delete(tgen):
    "Deleting a bridge domain, then the tenant, removes their state."
    r1 = tgen.gears["r1"]
    _start(r1, _tenant10())
    _svi_state(r1, "TENANT-10", "web", "resolved")
    _edit_ok(r1, "remove", WEB)
    assert _state(r1)["TENANT-10"]["vpls"] == {}

    _edit_ok(r1, "remove", "/frr-vrf:vrf[name='TENANT-10']")
    assert "TENANT-10" not in _state(r1)


def test_gateway_mac_across_families_refused(tgen):
    """An IPv4-only and an IPv6-only anycast set with the same configured MAC
    claim one Ethernet address on the bridge."""
    r1 = tgen.gears["r1"]
    _start(r1)
    gws = [
        {"name": "gw3", "mac": "02:00:00:00:00:01", "ipv4": ["192.0.2.4"]},
        {"name": "gw4", "mac": "02:00:00:00:00:01", "ipv6": {"link-local": "fe80::4"}},
    ]
    _refused(
        r1,
        {
            VRF_LIST: [{"name": "t20", "type": "tenant"}],
            MODULE: {"vpls": [dict(_vpls("mac", 300, gws), vrf="t20")]},
        },
        "both use MAC 02:00:00:00:00:01",
    )


def test_vrf_name_bytes(tgen):
    """A VRF name is ASCII, so 15 characters fit IFNAMSIZ. Two names that
    differ only after 15 bytes would otherwise collide when stored."""
    r1 = tgen.gears["r1"]
    _refused(
        r1,
        {VRF_LIST: [{"name": "utf8", "linux-vrf": "münchen-kunde-1"}]},
        "Unsatisfied pattern",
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
    system_config.commit(r1, system_config.destination("file", "debug", log))
    config(r1, "configure terminal\ndebug zebra vxlan\n")
    _start(
        r1,
        _tenant("T30", "t30", [_vpls("a", 300)]),
        _tenant("T40", "t40", [_vpls("b", 400)]),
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
    config(r1, "configure terminal\nno debug zebra vxlan\n")
    system_config.commit(r1, [system_config.delete("logging", "file")])


def _interface(r1, name, vrf, up):
    "zebra has the device name in the VRF vrf, up or down"
    out = json.loads(r1.vtysh_cmd(f"show interface {name} json"))
    status = "up" if up else "down"
    return topotest.json_cmp(
        out, {name: {"vrfName": vrf, "administrativeStatus": status}}
    )


def _bridge_domain_and_instance(r1, svi):
    """Bridge domain a and zebra's EVPN instance of its VNI 300 have the one SVI
    svi, or none that is up"""
    irb = _state(r1)["T30"]["vpls"]["a"]["irb"]
    got = irb.get("svi-state"), irb.get("oper-svi")
    want = ("resolved", svi) if svi else ("no-svi", None)
    if got != want:
        return f"bridge domain a has {got}, not {want}"
    return _zebra_evpn_vni(r1, 300, {"type": "L2", "sviInterface": svi} if svi else {})


def test_two_vlan_devices_on_a_vlan(tgen):
    """second, a VLAN device of the other tag protocol, is on VLAN 30 of brv
    beside brv.30. In the VRF of another tenant it takes nothing from bridge
    domain a. In t30 the one with the lower number is the SVI while it is up,
    and the other one while it is down. Down, both of them, there is none."""
    r1 = tgen.gears["r1"]
    _start(r1, _tenant("T30", "t30", [_vpls("a", 300)]))
    _expect(lambda: _bridge_domain_and_instance(r1, "brv.30"))
    try:
        for cmd in (
            "add link brv name second type vlan protocol 802.1ad id 30",
            "set second addrgenmode none",
            "set second master t40",
            "set second up",
        ):
            r1.cmd_raises("ip link " + cmd)
        _expect(lambda: _interface(r1, "second", "t40", True))
        _expect(lambda: _bridge_domain_and_instance(r1, "brv.30"))

        r1.cmd_raises("ip link set second master t30")
        _expect(lambda: _interface(r1, "second", "t30", True))
        _expect(lambda: _bridge_domain_and_instance(r1, "brv.30"))

        r1.cmd_raises("ip link set brv.30 down")
        _expect(lambda: _bridge_domain_and_instance(r1, "second"))
        r1.cmd_raises("ip link set second down")
        _expect(lambda: _bridge_domain_and_instance(r1, None))
        r1.cmd_raises("ip link set second up")
        _expect(lambda: _bridge_domain_and_instance(r1, "second"))
        r1.cmd_raises("ip link set brv.30 up")
        _expect(lambda: _bridge_domain_and_instance(r1, "brv.30"))
    finally:
        _del_link(r1, "second")
        r1.cmd_raises("ip link set brv.30 up")
    _expect(lambda: _bridge_domain_and_instance(r1, "brv.30"))
