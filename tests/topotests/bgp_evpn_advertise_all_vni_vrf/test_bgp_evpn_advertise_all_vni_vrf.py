#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Maxim Lotka
#

"""
Functional regression test for EVPN in a non-default EVPN underlay VRF.

Topology::

    host1                                                  host2
192.168.100.1/24                                    192.168.100.2/24
      |                                                    |
   pe1-eth0                                             pe2-eth0
      |                                                    |
    br100                                                br100
      |                                                    |
  vxlan100 ========================================== vxlan100
      |                  L2VNI 100                         |
      |                                                    |
   pe1-eth1                                             pe2-eth1
 10.0.0.1/30                                          10.0.0.2/30
      +-------------- VRF "underlay" ----------------------+

Each PE also has a default BGP instance without EVPN.

The domain dc names the vrf entry "underlay" as its underlay-vrf: the BGP
instance of VRF "underlay" is the EVPN instance and carries the EVPN
session.

The test verifies:

* default BGP and EVPN in the non-default VRF coexist;
* Zebra sees the connected non-default underlay;
* the two VTEPs are reachable through the underlay VRF;
* the EVPN BGP session establishes inside the underlay VRF;
* VNI 100 learns the remote VTEP;
* real host-to-host traffic crosses VXLAN;
* the remote host MAC is programmed in the VXLAN FDB;
* an EVPN session in another BGP instance is refused while the domain
  names the vrf entry underlay;
* zebra's EVPN domain shows each declared instance, its incarnation and
  why it is not live: with no device, with the underlay VRF deleted or
  renamed, with a tenant set, with an L3VNI and its devices, with the
  tenant's Linux VRF changed or renamed. zebra holds no VNI that none of
  them declares;
* the VPN route that the EVPN instance puts into the default instance's
  VPN table reaches a BMP collector of the default instance's Loc-RIB
  as a route of the default instance, live and in a sync, and its
  withdrawal does when the EVPN instance is deleted.

The BMP collector bmp1 (198.51.100.10) hangs off pe2-eth2.
"""

import os
import sys

import json

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import (
    create_address_on_interface,
    required_linux_kernel_version,
    shutdown_bringup_interface_in_kernel,
)
from lib.mgmt_edit import (
    edit_ok,
    edit_refused,
    edits_ok,
    edits_refused,
    vrf_xpath,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.vrf_contradiction import (
    each_ends_once,
    exit_status,
    log_sizes,
    pids,
    processes,
    start_new,
    vrf_rename,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.evpn,
]

UNDERLAY_VRF = "underlay"
UNDERLAY_TABLE = 1001
UNDERLAY_AS = 65000

VNI = 100
BRIDGE = "br100"
VXLAN = "vxlan100"

PE_CONFIG = {
    "pe1": {
        "underlay_if": "pe1-eth1",
        "access_if": "pe1-eth0",
        "vtep_ip": "10.0.0.1",
        "vtep_prefix": "10.0.0.1/30",
        "peer_ip": "10.0.0.2",
    },
    "pe2": {
        "underlay_if": "pe2-eth1",
        "access_if": "pe2-eth0",
        "vtep_ip": "10.0.0.2",
        "vtep_prefix": "10.0.0.2/30",
        "peer_ip": "10.0.0.1",
    },
}

HOST_CONFIG = {
    "host1": {
        "ifname": "host1-eth0",
        "ip": "192.168.100.1/24",
        "peer_ip": "192.168.100.2",
        "mac": "02:00:00:00:01:01",
    },
    "host2": {
        "ifname": "host2-eth0",
        "ip": "192.168.100.2/24",
        "peer_ip": "192.168.100.1",
        "mac": "02:00:00:00:02:02",
    },
}


BMP_IP = "198.51.100.10"
BMP_PORT = 1789
# pe2's default instance, the one its BMP collector monitors
PE2_DEFAULT_ID = "192.0.2.2"
PE2_DEFAULT_AS = 65000


def _bmp_log(tgen):
    return os.path.join(tgen.logdir, "bmp1", "bmp.log")


def build_topo(tgen):
    """Build two PEs, two access hosts and one shared underlay segment."""
    for name in ("pe1", "pe2", "host1", "host2"):
        tgen.add_router(name)

    access1 = tgen.add_switch("s-access1")
    access1.add_link(tgen.gears["host1"], nodeif="host1-eth0")
    access1.add_link(tgen.gears["pe1"], nodeif="pe1-eth0")

    underlay = tgen.add_switch("s-underlay")
    underlay.add_link(tgen.gears["pe1"], nodeif="pe1-eth1")
    underlay.add_link(tgen.gears["pe2"], nodeif="pe2-eth1")

    access2 = tgen.add_switch("s-access2")
    access2.add_link(tgen.gears["pe2"], nodeif="pe2-eth0")
    access2.add_link(tgen.gears["host2"], nodeif="host2-eth0")

    tgen.add_bmp_server(
        "bmp1", ip=BMP_IP, defaultRoute="via 198.51.100.1", port=BMP_PORT
    )
    bmp = tgen.add_switch("s-bmp")
    bmp.add_link(tgen.gears["pe2"], nodeif="pe2-eth2")
    bmp.add_link(tgen.gears["bmp1"])


def _prepare_underlay_linux(pe, config):
    """
    Create the Linux VRF before FRR starts.

    The IP address is configured by FRR from frr.conf so Zebra owns and
    observes the exact connected route used by BGP nexthop tracking.
    """
    underlay_if = config["underlay_if"]

    pe.run("sysctl -q -w net.ipv4.conf.all.rp_filter=0")
    pe.run("sysctl -q -w net.ipv4.conf.default.rp_filter=0")
    pe.run("sysctl -q -w net.ipv4.tcp_l3mdev_accept=0")

    pe.run(f"ip link add {UNDERLAY_VRF} type vrf table {UNDERLAY_TABLE}")
    shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, UNDERLAY_VRF, True)

    pe.run(f"ip link set dev {underlay_if} master {UNDERLAY_VRF}")
    shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, underlay_if, True)


def _setup_overlay_linux(pe, config):
    """Create a traditional one-device-per-VNI VXLAN bridge."""
    access_if = config["access_if"]
    underlay_if = config["underlay_if"]
    vtep_ip = config["vtep_ip"]

    pe.run(f"ip link add name {BRIDGE} type bridge stp_state 0")
    shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, BRIDGE, True)

    pe.run(f"ip link set dev {access_if} master {BRIDGE}")
    shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, access_if, True)

    pe.run(
        f"ip link add {VXLAN} type vxlan id {VNI} "
        f"local {vtep_ip} dev {underlay_if} "
        "dstport 4789 nolearning"
    )
    pe.run(f"ip link set dev {VXLAN} master {BRIDGE}")
    pe.run(f"bridge link set dev {VXLAN} learning off")
    shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, VXLAN, True)


def _setup_host(host, config):
    ifname = config["ifname"]

    shutdown_bringup_interface_in_kernel(host.tgen, host.name, ifname, False)
    host.run(f"ip addr flush dev {ifname}")
    host.run(f"ip link set dev {ifname} address {config['mac']}")
    create_address_on_interface(host.tgen, host.name, ifname, config["ip"])
    shutdown_bringup_interface_in_kernel(host.tgen, host.name, ifname, True)


def _kernel_address_present(pe, ifname, address):
    output = pe.run(f"ip -4 -o addr show dev {ifname}")
    return address in output


def _wait_for_underlay_address(pe, config):
    """Wait until FRR/Zebra has installed the VTEP/underlay address."""
    success, _ = topotest.run_and_expect(
        lambda: _kernel_address_present(pe, config["underlay_if"], config["vtep_ip"]),
        True,
        count=20,
        wait=1,
    )

    if not success:
        running = pe.vtysh_cmd("show running-config")
        addresses = pe.run("ip -br -4 addr")
        raise RuntimeError(
            f"FRR did not install {config['vtep_prefix']} on "
            f"{config['underlay_if']}\n\n"
            f"=== running-config ===\n{running}\n"
            f"=== addresses ===\n{addresses}\n"
        )


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    result = required_linux_kernel_version("5.15")
    if result is not True:
        pytest.skip("Linux kernel >= 5.15 is required")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # The Linux VRF must exist before Zebra/bgpd start.
    for name, config in PE_CONFIG.items():
        _prepare_underlay_linux(tgen.gears[name], config)

    for name in PE_CONFIG:
        # pe2's bgpd with BMP, whose collector monitors its default instance
        extra = [(TopoRouter.RD_BGP, "-M bmp")] if name == "pe2" else None
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=extra
        )

    tgen.start_router()
    tgen.gears["bmp1"].start(log_file=_bmp_log(tgen))

    # VXLAN requires the local VTEP address to exist first.
    for name, config in PE_CONFIG.items():
        _wait_for_underlay_address(tgen.gears[name], config)

    for name, config in PE_CONFIG.items():
        _setup_overlay_linux(tgen.gears[name], config)

    for name, config in HOST_CONFIG.items():
        _setup_host(tgen.gears[name], config)


def teardown_module(mod):
    tgen = get_topogen()
    tgen.gears["bmp1"].stop()

    # The daemons stop with EVPN on in the underlay VRF. Topogen removes
    # the namespaces and interfaces afterwards.
    tgen.stop_topology()


def _routers_have_failure():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    return tgen


def _ping_succeeds(node, command):
    output = node.run(command)
    return "0% packet loss" in output


def _bgp_established(router, peer):
    output = router.vtysh_cmd(f"show bgp vrf {UNDERLAY_VRF} neighbors {peer}")
    return "BGP state = Established" in output


def _extract_vni_data(output):
    """Accept both direct and VNI-keyed JSON shapes used by show evpn vni."""
    if not isinstance(output, dict):
        return None

    if output.get("vni") in (VNI, str(VNI)):
        return output

    keyed = output.get(str(VNI))
    if isinstance(keyed, dict):
        return keyed

    vnis = output.get("vnis")
    if isinstance(vnis, list):
        for item in vnis:
            if not isinstance(item, dict):
                continue
            if item.get("vni") in (VNI, str(VNI)):
                return item

    return None


def _vni_has_remote_vtep(router, remote_vtep):
    output = router.vtysh_cmd(f"show evpn vni {VNI} json", isjson=True)
    data = _extract_vni_data(output)

    if data is None:
        return False

    remote_vteps = data.get("remoteVteps", [])

    for item in remote_vteps:
        if isinstance(item, str) and item == remote_vtep:
            return True

        if isinstance(item, dict):
            value = item.get("ip") or item.get("vtep") or item.get("remoteVtep")
            if value == remote_vtep:
                return True

    return False


def _remote_mac_in_fdb(router, mac, remote_vtep):
    output = router.run(f"bridge fdb show dev {VXLAN}")

    for line in output.splitlines():
        if mac.lower() not in line.lower():
            continue
        if f"dst {remote_vtep}" not in line:
            continue
        return True

    return False


def _diagnose_bgp_failure(pe, name, config):
    peer = config["peer_ip"]

    neighbor = pe.vtysh_cmd(f"show bgp vrf {UNDERLAY_VRF} neighbors {peer}")
    summary = pe.vtysh_cmd(f"show bgp vrf {UNDERLAY_VRF} summary")
    nht = pe.vtysh_cmd(f"show ip nht vrf {UNDERLAY_VRF} {peer}")
    zebra_routes = pe.vtysh_cmd(f"show ip route vrf {UNDERLAY_VRF}")

    kernel_routes = pe.run(f"ip -4 route show table {UNDERLAY_TABLE}")
    route_get = pe.run(f"ip -4 route get vrf {UNDERLAY_VRF} {peer} 2>&1")
    addresses = pe.run(
        "ip -br -4 addr; "
        f"ip -d link show {UNDERLAY_VRF}; "
        f"ip -d link show {config['underlay_if']}"
    )
    sockets = pe.run("ss -lntp | grep ':179' || true")
    sysctl = pe.run("sysctl net.ipv4.tcp_l3mdev_accept")

    pytest.fail(
        f"{name}: EVPN BGP peer {peer} did not establish\n\n"
        f"=== neighbor ===\n{neighbor}\n"
        f"=== summary ===\n{summary}\n"
        f"=== NHT ===\n{nht}\n"
        f"=== Zebra RIB ===\n{zebra_routes}\n"
        f"=== kernel table {UNDERLAY_TABLE} ===\n{kernel_routes}\n"
        f"=== kernel route-get ===\n{route_get}\n"
        f"=== addresses/interfaces ===\n{addresses}\n"
        f"=== TCP/179 ===\n{sockets}\n"
        f"=== tcp_l3mdev_accept ===\n{sysctl}\n"
    )


def _evpn_state(pe):
    """Where zebra and bgpd run EVPN: zebra's EVPN VRF, bgpd's EVPN
    instance and whether it has EVPN on, and whether each has VNI 100
    (bgpd's from zebra)."""
    zebra = json.loads(pe.vtysh_cmd("show evpn json") or "{}")
    bgp = json.loads(pe.vtysh_cmd("show bgp l2vpn evpn vni json") or "{}")
    zvni = json.loads(pe.vtysh_cmd(f"show evpn vni {VNI} json") or "{}")
    bvni = json.loads(pe.vtysh_cmd(f"show bgp l2vpn evpn vni {VNI} json") or "{}")
    return {
        "zebraVrf": zebra.get("evpnVrf"),
        "zebraVni": bool(_extract_vni_data(zvni)),
        "bgpInstance": bgp.get("evpnInstance"),
        "bgpEvpn": bgp.get("advertiseAllVnis"),
        # a VNI bgpd is configured with stays while zebra has none: live only
        "bgpVni": (str(bvni.get("vni")) == str(VNI) and bvni.get("inKernel") == "True"),
    }


def _evpn_in(vrf, on=True):
    """The _evpn_state() of EVPN on (or off in bgpd) in vrf."""
    return {
        "zebraVrf": vrf,
        "zebraVni": True,
        "bgpInstance": vrf,
        "bgpEvpn": "Enabled" if on else "Disabled",
        "bgpVni": on,
    }


def _expect_evpn(pe, want, count=30):
    _, result = topotest.run_and_expect(
        lambda: _evpn_state(pe), want, count=count, wait=1
    )
    assert result == want, f"{pe.name}: EVPN state {result}, wanted {want}"


def test_default_bgp_and_non_default_evpn_config():
    """The default instance runs beside the EVPN instance of VRF underlay."""
    tgen = _routers_have_failure()

    for name in PE_CONFIG:
        pe = tgen.gears[name]
        default = json.loads(pe.vtysh_cmd("show bgp json") or "{}")
        assert default.get("vrfName") == "default", f"{name}: {default}"
        _expect_evpn(pe, _evpn_in(UNDERLAY_VRF))


def test_underlay_vrf_and_vtep_reachability():
    """The directly connected VTEPs must work inside the non-default VRF."""
    tgen = _routers_have_failure()

    for name, config in PE_CONFIG.items():
        pe = tgen.gears[name]

        zebra_routes = pe.vtysh_cmd(f"show ip route vrf {UNDERLAY_VRF}")

        assert "10.0.0.0/30" in zebra_routes, (
            f"{name}: connected underlay route is missing from Zebra:\n"
            f"{zebra_routes}"
        )

        command = (
            f"ip vrf exec {UNDERLAY_VRF} "
            f"ping -c 1 -W 1 -I {config['vtep_ip']} "
            f"{config['peer_ip']}"
        )
        success, last = topotest.run_and_expect(
            lambda pe=pe, command=command: _ping_succeeds(pe, command),
            True,
            count=20,
            wait=1,
        )

        assert success, f"{name}: peer VTEP is unreachable: {last}"


def test_evpn_bgp_session_in_underlay_vrf():
    """The EVPN peers must establish inside the non-default VRF."""
    tgen = _routers_have_failure()

    for name, config in PE_CONFIG.items():
        pe = tgen.gears[name]
        peer = config["peer_ip"]

        success, _ = topotest.run_and_expect(
            lambda pe=pe, peer=peer: _bgp_established(pe, peer),
            True,
            count=30,
            wait=1,
        )

        if not success:
            _diagnose_bgp_failure(pe, name, config)


def test_evpn_vni_discovers_remote_vtep():
    """EVPN Type-3 processing must populate the remote VTEP for VNI 100."""
    tgen = _routers_have_failure()

    for name, config in PE_CONFIG.items():
        pe = tgen.gears[name]
        remote_vtep = config["peer_ip"]

        success, last = topotest.run_and_expect(
            lambda pe=pe, remote_vtep=remote_vtep: _vni_has_remote_vtep(
                pe, remote_vtep
            ),
            True,
            count=30,
            wait=1,
        )

        if not success:
            output = pe.vtysh_cmd(f"show evpn vni {VNI} json")
            pytest.fail(
                f"{name}: VNI {VNI} did not learn remote VTEP "
                f"{remote_vtep}: {last}\n\n"
                f"=== show evpn vni {VNI} json ===\n{output}"
            )


def _domain(pe):
    """zebra's EVPN domain (show evpn domain json), None where zebra does
    not answer with JSON."""
    out = pe.vtysh_cmd("show evpn domain json")
    try:
        return json.loads(out)
    except ValueError:
        return None


def _domain_instance(dom, kind, entry):
    """The declared instance kind/entry of dom, None if it has none."""
    for inst in (dom or {}).get("instances", []):
        if inst.get("kind") == kind and inst.get("entry") == entry:
            return inst
    return None


def _domain_view(pe, keys, kind=None, entry=None):
    """Of zebra's EVPN domain (or of its instance kind/entry), the fields
    keys, a field without a value as None. None where zebra does not answer
    or has no such instance."""
    dom = _domain(pe)
    if dom is None:
        return None
    if kind:
        dom = _domain_instance(dom, kind, entry)
        if dom is None:
            return None
    view = {}
    for key in keys:
        value = dom
        for part in key.split("."):
            value = value.get(part) if isinstance(value, dict) else None
        view[key] = value
    return view


def _expect_domain(pe, want, kind=None, entry=None, count=30):
    """Poll the fields of want until they read as want."""
    _, got = topotest.run_and_expect(
        lambda: _domain_view(pe, list(want), kind, entry), want, count=count, wait=1
    )
    assert (
        got == want
    ), f"{pe.name}: EVPN domain {kind or ''} {entry or ''}: {got}, wanted {want}"


def _expect_all_declared(pe):
    "Every VNI zebra holds (show evpn vni json) is one of an instance of its domain."
    dom = _domain(pe)
    assert dom is not None, "pe1: show evpn domain json does not answer"
    declared = {inst["vni"] for inst in dom["instances"]}
    held = {int(vni) for vni in json.loads(pe.vtysh_cmd("show evpn vni json"))}
    assert held <= declared, f"pe1: zebra holds {held}, the domain has {declared}"


DOMAIN_ON = {
    "state": "on",
    "reason": None,
    "mode": "model",
    "evpnVrf.selection": "live",
    "evpnVrf.name": UNDERLAY_VRF,
    "evpnVrf.isUnderlay": True,
    "bgpConnected": True,
}

# the incarnation of bd100 on pe1, as the first show of the domain gives it
BD100_INCARNATION = {}


def test_domain_shows_the_live_bridge_domain():
    """zebra's EVPN domain is on in the underlay VRF, bd100 is live with an
    incarnation, its instance ready for bgpd. It has no tenant: no Linux
    VRF is its own and there is none to compare."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    _expect_domain(pe, DOMAIN_ON)
    _expect_domain(
        pe,
        {
            "vni": VNI,
            "state": "live",
            "reason": None,
            "linuxVrf": None,
            "readyForBgp": True,
            "tenantVrf": "not compared",
        },
        "L2",
        "bd100",
    )
    incarnation = _domain_instance(_domain(pe), "L2", "bd100")["incarnation"]
    assert (
        isinstance(incarnation, int) and incarnation > 0
    ), f"incarnation {incarnation}"
    BD100_INCARNATION["pe1"] = incarnation


def test_evpn_vxlan_moves_host_traffic():
    """Real L2 host traffic must cross the EVPN-programmed VXLAN tunnel."""
    tgen = _routers_have_failure()
    host1 = tgen.gears["host1"]
    host2 = tgen.gears["host2"]

    # Repeated ping generates ARP and gives EVPN time to advertise/program
    # host MAC state before the assertion is evaluated.
    success, last = topotest.run_and_expect(
        lambda: _ping_succeeds(
            host1,
            f"ping -c 2 -W 1 {HOST_CONFIG['host1']['peer_ip']}",
        ),
        True,
        count=30,
        wait=1,
    )
    assert success, f"host1 -> host2 VXLAN ping failed: {last}"

    success, last = topotest.run_and_expect(
        lambda: _ping_succeeds(
            host2,
            f"ping -c 2 -W 1 {HOST_CONFIG['host2']['peer_ip']}",
        ),
        True,
        count=20,
        wait=1,
    )
    assert success, f"host2 -> host1 VXLAN ping failed: {last}"


def test_remote_host_macs_are_programmed_in_vxlan_fdb():
    """Zebra must program remote host MACs with the correct VTEP destination."""
    tgen = _routers_have_failure()

    checks = (
        (
            "pe1",
            HOST_CONFIG["host2"]["mac"],
            PE_CONFIG["pe1"]["peer_ip"],
        ),
        (
            "pe2",
            HOST_CONFIG["host1"]["mac"],
            PE_CONFIG["pe2"]["peer_ip"],
        ),
    )

    for name, mac, remote_vtep in checks:
        pe = tgen.gears[name]

        success, last = topotest.run_and_expect(
            lambda pe=pe, mac=mac, remote_vtep=remote_vtep: _remote_mac_in_fdb(
                pe, mac, remote_vtep
            ),
            True,
            count=20,
            wait=1,
        )

        if not success:
            fdb = pe.run(f"bridge fdb show dev {VXLAN}")
            pytest.fail(
                f"{name}: remote MAC {mac} was not programmed via "
                f"VTEP {remote_vtep}: {last}\n\n"
                f"=== FDB ===\n{fdb}"
            )


DEFAULT_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
NOT_OF_FAMILY = (
    "bgpd has no such setting in this address family of this instance, "
    "remove it from the configuration"
)


def test_other_bgp_instance_cannot_take_evpn_ownership():
    """An EVPN session of the default instance is refused while the domain's
    underlay is the vrf entry underlay, and EVPN stays where it is."""
    tgen = _routers_have_failure()

    for name, config in PE_CONFIG.items():
        pe = tgen.gears[name]
        neighbor = {
            "address": config["peer_ip"],
            "remote-as": "internal",
            "address-family": {"l2vpn-evpn": {"admin-state": "enable"}},
        }
        edit_refused(
            pe,
            "merge",
            DEFAULT_BGP,
            {"frr-bgp:bgp": {"neighbor": [neighbor]}},
            NOT_OF_FAMILY,
            VRF,
        )
        _expect_evpn(pe, _evpn_in(UNDERLAY_VRF), count=5)


SVC = "/frr-services:services"
VRF = "/frr-vrf:vrf"
DOMAIN = SVC + "/domain[name='dc']"
UNDERLAY_LEAF = DOMAIN + "/underlay-vrf"
UNDERLAY_BGP = vrf_xpath(UNDERLAY_VRF, "/frr-bgp:bgp")


def _model_tree(name):
    """The YANG section of name's frr.conf."""
    with open(os.path.join(CWD, name, "frr.conf"), encoding="utf-8") as conf:
        text = conf.read()
    return json.loads(text.split("yang-config json\n", 1)[1])


def _underlay_entry(name):
    """The vrf entry underlay of name's frr.conf, its BGP with the EVPN session."""
    entries = _model_tree(name)["frr-vrf:vrf"]
    return [entry for entry in entries if entry["name"] == UNDERLAY_VRF][0]


def _set_underlay(pe, vrf, has_session=True):
    """One commit: underlay-vrf set to vrf, typed underlay, and the EVPN
    session of the vrf entry underlay put back where it is the underlay,
    removed (if it has_session) where it is not (another instance's EVPN
    session is refused)."""
    session = UNDERLAY_BGP + "/neighbor[address='{}']/address-family/l2vpn-evpn".format(
        PE_CONFIG[pe.name]["peer_ip"]
    )
    edits = [
        (
            "merge",
            vrf_xpath(vrf),
            {"frr-vrf:vrf": [{"name": vrf, "type": "underlay"}]},
        ),
        (
            "merge",
            SVC,
            {
                "frr-services:services": {
                    "domain": [{"name": "dc", "underlay-vrf": vrf}]
                }
            },
        ),
    ]
    if vrf == UNDERLAY_VRF:
        edits.append(
            (
                "merge",
                vrf_xpath(vrf),
                {"frr-vrf:vrf": [_underlay_entry(pe.name)]},
            )
        )
    elif has_session:
        edits.insert(0, ("delete", session, None))
    edits_ok(pe, edits)


def _expect_underlay_works(tgen):
    """EVPN back in the underlay VRF: state, session, remote VTEP."""
    for name, config in PE_CONFIG.items():
        pe = tgen.gears[name]
        _expect_evpn(pe, _evpn_in(UNDERLAY_VRF), count=60)
        success, _ = topotest.run_and_expect(
            lambda pe=pe: _bgp_established(pe, config["peer_ip"]),
            True,
            count=60,
            wait=1,
        )
        if not success:
            _diagnose_bgp_failure(pe, name, config)
        success, last = topotest.run_and_expect(
            lambda pe=pe: _vni_has_remote_vtep(pe, config["peer_ip"]),
            True,
            count=60,
            wait=1,
        )
        assert success, f"{name}: VNI {VNI} has no remote VTEP: {last}"


def _zebra_log(pe):
    return pe.cmd_raises(f"cat {pe.gearlogdir}/zebra.log")


def _watch_replay(pe):
    """Where zebra's log is before a commit that moves the underlay."""
    pe.vtysh_cmd("debug zebra vxlan")
    return len(_zebra_log(pe))


def _expect_replay_ended(pe, begin):
    """bgpd took the answer of the full replay it asked for when it moved to
    the new underlay, whichever of the two daemons moved first: it sends
    zebra the SYNC then, and zebra echoes it."""

    def missing():
        log = _zebra_log(pe)[begin:]
        for text in ("Recv EVPN_REPLAY_SYNC id", "Send EVPN_REPLAY_SYNC id"):
            if text not in log:
                return f"{pe.name}: no '{text}' since the move"
        return None

    _, result = topotest.run_and_expect(missing, None, count=60, wait=1)
    assert result is None, result


def test_underlay_default_named():
    """underlay-vrf default: EVPN moves to the default VRF in zebra and to
    the default instance in bgpd, the session of the underlay instance goes
    with the commit. The full replay bgpd asks for is answered."""
    tgen = _routers_have_failure()

    begin = {name: _watch_replay(tgen.gears[name]) for name in PE_CONFIG}
    for name in PE_CONFIG:
        _set_underlay(tgen.gears[name], "default")
    for name in PE_CONFIG:
        pe = tgen.gears[name]
        _expect_evpn(pe, _evpn_in("default"))
        _expect_replay_ended(pe, begin[name])
        assert not _bgp_established(pe, PE_CONFIG[name]["peer_ip"])


def test_underlay_unset_refused():
    """underlay-vrf is mandatory: its delete is refused and EVPN stays in
    the default VRF."""
    tgen = _routers_have_failure()

    for name in PE_CONFIG:
        pe = tgen.gears[name]
        edit_refused(
            pe, "delete", UNDERLAY_LEAF, None, 'Mandatory node "underlay-vrf"', SVC
        )
        _expect_evpn(pe, _evpn_in("default"))


def test_underlay_named_again():
    """underlay-vrf back to the vrf entry underlay with its session: EVPN
    starts again in its VRF, the full replay bgpd asks for is answered, and
    the VNI learns the remote VTEP."""
    tgen = _routers_have_failure()

    begin = {name: _watch_replay(tgen.gears[name]) for name in PE_CONFIG}
    for name in PE_CONFIG:
        _set_underlay(tgen.gears[name], UNDERLAY_VRF)
    for name in PE_CONFIG:
        _expect_replay_ended(tgen.gears[name], begin[name])
    _expect_underlay_works(tgen)


STATIC_RD = "65007:7"
STATIC_PREFIX = "10.71.1.0/24"
STATIC_KEY = "[5]:[0]:[24]:[10.71.1.0]"
STATIC_LABEL = 10
STATIC_ROUTE = {
    "frr-bgp:bgp": {
        "address-family": {
            "l2vpn-evpn": {
                "network": {
                    "rd-as2": [
                        {
                            "administrator": 65007,
                            "assigned-number": 7,
                            "ethernet-tag": 0,
                            "prefix": STATIC_PREFIX,
                            "label": STATIC_LABEL,
                        }
                    ]
                }
            }
        }
    }
}
STATIC_PATH = (
    "/address-family/l2vpn-evpn/network/rd-as2[administrator='65007']"
    "[assigned-number='7'][ethernet-tag='0'][prefix='%s']" % STATIC_PREFIX
)


def _static_route_vni(router):
    """The VNI field of router's first path of the static route in its EVPN
    instance, None where it has no such route. The show must answer."""
    out = router.vtysh_cmd(f"show bgp l2vpn evpn route rd {STATIC_RD} json")
    routes = json.loads(out)
    for path in routes.get(STATIC_RD, {}).get(STATIC_KEY, {}).get("paths", []):
        if isinstance(path, list) and path:
            path = path[0]
        if isinstance(path, dict):
            return path.get("vni")
    return None


def _expect_static_route(router, present, count=60):
    # the label in the 3 octets the EVPN show reads as a VNI, bottom of stack set
    want = str(STATIC_LABEL << 4 | 1) if present else None
    _, got = topotest.run_and_expect(
        lambda: _static_route_vni(router), want, count=count, wait=1
    )
    assert got == want, f"{router.name}: static EVPN route VNI {got}, wanted {want}"


def test_static_evpn_route_of_the_underlay_arrives():
    """A static EVPN IP prefix route of the underlay's BGP: pe2 receives it
    over the EVPN session of the underlay VRF."""
    tgen = _routers_have_failure()

    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    _expect_static_route(pe2, False, count=1)
    edit_ok(pe1, "merge", UNDERLAY_BGP, STATIC_ROUTE)
    _expect_static_route(pe1, True)
    _expect_static_route(pe2, True)


def test_static_evpn_route_refused_outside_the_underlay():
    """The same route in the default instance, which has no EVPN session
    while the domain names the vrf entry underlay, is refused."""
    tgen = _routers_have_failure()

    pe1 = tgen.gears["pe1"]
    edit_refused(
        pe1,
        "merge",
        DEFAULT_BGP,
        STATIC_ROUTE,
        DEFAULT_BGP + STATIC_PATH + ": " + NOT_OF_FAMILY,
        VRF,
    )
    _expect_static_route(tgen.gears["pe2"], True, count=5)


def test_underlay_move_refused_while_static_route_stays():
    """A move of the underlay to default that leaves the static route in the
    vrf entry underlay is refused, as one that leaves its EVPN session there.
    The route removed: pe2 loses it."""
    tgen = _routers_have_failure()

    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    session = UNDERLAY_BGP + "/neighbor[address='{}']/address-family/l2vpn-evpn".format(
        PE_CONFIG["pe1"]["peer_ip"]
    )
    edits_refused(
        pe1,
        [
            ("delete", session, None),
            (
                "merge",
                vrf_xpath("default"),
                {"frr-vrf:vrf": [{"name": "default", "type": "underlay"}]},
            ),
            (
                "merge",
                SVC,
                {
                    "frr-services:services": {
                        "domain": [{"name": "dc", "underlay-vrf": "default"}]
                    }
                },
            ),
        ],
        UNDERLAY_BGP + STATIC_PATH + ": " + NOT_OF_FAMILY,
        [SVC, VRF],
    )
    _expect_evpn(pe1, _evpn_in(UNDERLAY_VRF), count=5)
    _expect_static_route(pe2, True, count=5)
    edit_ok(pe1, "delete", UNDERLAY_BGP + STATIC_PATH)
    _expect_static_route(pe1, False)
    _expect_static_route(pe2, False)


def test_underlay_vrf_entry_cannot_go():
    """The vrf entry the domain names cannot be removed."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    edit_refused(pe, "delete", vrf_xpath(UNDERLAY_VRF), None, "underlay", VRF)
    _expect_evpn(pe, _evpn_in(UNDERLAY_VRF), count=5)


def test_underlay_instance_deleted_and_created():
    """The BGP of the underlay ends: EVPN is off in bgpd (the role falls
    back to the default instance), zebra keeps the VNIs of the underlay
    VRF. It comes back: EVPN runs there again."""
    tgen = _routers_have_failure()

    for name in PE_CONFIG:
        edit_ok(tgen.gears[name], "delete", UNDERLAY_BGP)
    for name in PE_CONFIG:
        pe = tgen.gears[name]
        want = _evpn_in("default", on=False)
        want["zebraVrf"] = UNDERLAY_VRF
        _expect_evpn(pe, want)
    for name in PE_CONFIG:
        edit_ok(
            tgen.gears[name],
            "merge",
            vrf_xpath(UNDERLAY_VRF),
            {"frr-vrf:vrf": [_underlay_entry(name)]},
        )
    _expect_underlay_works(tgen)


def test_underlay_vrf_deleted_and_created():
    """The underlay VRF is deleted from the kernel: zebra ends EVPN, bgpd
    loses the VNI. A VRF of the name comes back: EVPN starts again."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    config = PE_CONFIG["pe1"]
    pe.run(f"ip link del {UNDERLAY_VRF}")
    _expect_evpn(
        pe,
        {
            "zebraVrf": None,
            "zebraVni": False,
            "bgpInstance": UNDERLAY_VRF,
            "bgpEvpn": "Enabled",
            "bgpVni": False,
        },
    )
    # zebra's domain while the VRF is gone
    off = {
        "state": "off",
        "reason": "underlay VRF not active",
        "evpnVrf.selection": "none",
    }
    try:
        topotest.expect_within(
            lambda: _domain_view(pe, list(off)), off, 10, desc="pe1: EVPN domain"
        )
        pending = {
            "state": "pending",
            "reason": "underlay VRF not active",
            "incarnation": BD100_INCARNATION.get("pe1"),
        }
        bd100_off = _domain_view(pe, list(pending), "L2", "bd100")
    finally:
        _prepare_underlay_linux(pe, config)
        _wait_for_underlay_address(pe, config)
        _expect_underlay_works(tgen)
    assert bd100_off == pending, f"pe1: bd100 {bd100_off}, wanted {pending}"
    _expect_domain(pe, DOMAIN_ON)
    _expect_domain(
        pe,
        {"state": "live", "incarnation": BD100_INCARNATION.get("pe1")},
        "L2",
        "bd100",
    )


def test_domain_underlay_renamed_and_back():
    """The kernel renames the underlay VRF and back, no commit and no event of
    another VRF between: EVPN runs on in the VRF it runs in, shown under its
    new name as not the underlay's, and as before with the name back."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    pe.run(f"ip link set dev {UNDERLAY_VRF} down")
    pe.run(f"ip link set dev {UNDERLAY_VRF} name {UNDERLAY_VRF}2")
    away = {
        "state": "on",
        "reason": None,
        "evpnVrf.selection": "live",
        "evpnVrf.name": UNDERLAY_VRF + "2",
        "evpnVrf.isUnderlay": False,
    }
    try:
        # the rename itself is what zebra follows, not something after it
        topotest.expect_within(
            lambda: _domain_view(pe, list(away)), away, 10, desc="pe1: EVPN domain"
        )
    finally:
        pe.run(f"ip link set dev {UNDERLAY_VRF}2 name {UNDERLAY_VRF}")
        pe.run(f"ip link set dev {UNDERLAY_VRF} up")
        _expect_underlay_works(tgen)
    _expect_domain(pe, DOMAIN_ON)


BD200 = SVC + "/vpls[name='bd200']"
RED = "RED"
# the tables of the Linux VRFs: a table is one VRF's only
RED_TABLES = {"RED": 1102, "RED2": 1103}


def _bd200(vrf=None):
    """The vpls bd200 with VNI 200 in the domain dc, of the tenant vrf."""
    vpls = {"name": "bd200", "domain": [{"name": "dc", "evpn": {"vni": 200}}]}
    if vrf:
        vpls["vrf"] = vrf
    return {"frr-services:services": {"vpls": [vpls]}}


def _linux_vrf(pe, name, table=None):
    table = table or RED_TABLES[name]
    pe.run(f"ip link add {name} type vrf table {table}")
    pe.run(f"ip link set dev {name} up")


def test_domain_bridge_domain_without_device():
    """bd200 is declared with a VNI no device carries: pending, no carrier.
    Its VXLAN device comes: live."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    edit_ok(pe, "merge", SVC, _bd200())
    try:
        topotest.expect_within(
            lambda: _domain_view(pe, ["state", "reason"], "L2", "bd200"),
            {"state": "pending", "reason": "no carrier"},
            10,
            desc="pe1: bd200",
        )
    finally:
        # the tests after this one need the device
        pe.run("ip link add name br200 type bridge stp_state 0")
        pe.run("ip link set dev br200 up")
        pe.run(
            "ip link add vxlan200 type vxlan id 200 local 10.0.0.1 dev pe1-eth1 "
            "dstport 4789 nolearning"
        )
        pe.run("ip link set dev vxlan200 master br200")
        pe.run("ip link set dev vxlan200 up")
    _expect_domain(pe, {"state": "live", "reason": None}, "L2", "bd200")


BD300 = SVC + "/vpls[name='bd300']"


def test_domain_bridge_domain_vlan_removed():
    """bd300's VXLAN device is a port of a VLAN-aware bridge with the access
    VLAN 30: live. The VLAN goes from the device, which stays a port of the
    bridge: zebra withdraws the instance, pending with no access VLAN in
    JSON and text. The VLAN comes back: live. bd300 and its devices go."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    vpls = {"name": "bd300", "domain": [{"name": "dc", "evpn": {"vni": 300}}]}
    edit_ok(pe, "merge", SVC, {"frr-services:services": {"vpls": [vpls]}})
    for cmd in (
        "ip link add name br300 type bridge stp_state 0 vlan_filtering 1",
        "ip link set dev br300 up",
        "ip link add vxlan300 type vxlan id 300 local 10.0.0.1 dev pe1-eth1 "
        "dstport 4789 nolearning",
        "ip link set dev vxlan300 master br300",
        "ip link set dev vxlan300 up",
        "bridge vlan add vid 30 dev br300 self",
        "bridge vlan del vid 1 dev vxlan300",
        "bridge vlan add vid 30 dev vxlan300 pvid untagged",
    ):
        pe.run(cmd)
    _expect_domain(
        pe, {"state": "live", "reason": None, "readyForBgp": True}, "L2", "bd300"
    )

    pe.run("bridge vlan del vid 30 dev vxlan300")
    _expect_domain(
        pe,
        {"state": "pending", "reason": "no access VLAN", "readyForBgp": False},
        "L2",
        "bd300",
    )
    text = pe.vtysh_cmd("show evpn domain")
    line = [ln for ln in text.splitlines() if "L2 dc/bd300 VNI 300 " in ln]
    assert len(line) == 1 and line[0].endswith(
        ": pending, no access VLAN"
    ), f"pe1: show evpn domain\n{text}"
    # bd300 has no tenant
    assert " Linux VRF " not in line[0], f"pe1: show evpn domain\n{text}"

    pe.run("bridge vlan add vid 30 dev vxlan300 pvid untagged")
    _expect_domain(pe, {"state": "live", "reason": None}, "L2", "bd300")

    edit_ok(pe, "delete", BD300)
    for dev in ("vxlan300", "br300"):
        pe.run(f"ip link del {dev}")
    _expect_domain(pe, DOMAIN_ON)


# the incarnations of bd200 and of RED's L3VNI
INCARNATIONS = {}


def test_domain_bridge_domain_tenant_set():
    """bd200 is given the tenant RED: a new incarnation, and the tenant's
    VRF is compared with the instance's, which has no SVI."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    dom = _domain(pe)
    assert dom is not None, "pe1: show evpn domain json does not answer"
    before = _domain_instance(dom, "L2", "bd200")["incarnation"]
    _linux_vrf(pe, RED)
    edits_ok(
        pe,
        [
            (
                "merge",
                vrf_xpath(RED),
                {"frr-vrf:vrf": [{"name": RED, "type": "tenant"}]},
            ),
            ("merge", SVC, _bd200(RED)),
        ],
    )
    _expect_domain(
        pe,
        {
            "tenant": RED,
            "linuxVrf": RED,
            "tenantVrf": "different",
            "instanceVrf": "default",
        },
        "L2",
        "bd200",
    )
    after = _domain_instance(_domain(pe), "L2", "bd200")["incarnation"]
    assert after > before, f"pe1: bd200 incarnation {before}, then {after}"
    INCARNATIONS["bd200"] = after


def _red_l3vni():
    return {
        "frr-vrf:vrf": [
            {
                "name": RED,
                "type": "tenant",
                "frr-services:l3vpn": {
                    "domain": [{"name": "dc", "evpn": {"l3vni": 4001}}]
                },
            }
        ]
    }


def test_domain_l3vni_live():
    """The vrf entry RED with the L3VNI 4001, its VXLAN device, bridge and
    SVI in RED: the L3 instance is live."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    for cmd in (
        "ip link add name br4001 type bridge stp_state 0 vlan_filtering 1",
        "ip link set dev br4001 up",
        "ip link add vxlan4001 type vxlan id 4001 local 10.0.0.1 dev pe1-eth1 "
        "dstport 4789 nolearning",
        "ip link set dev vxlan4001 master br4001",
        "ip link set dev vxlan4001 up",
        "bridge vlan add vid 40 dev br4001 self",
        "bridge vlan del vid 1 dev vxlan4001",
        "bridge vlan add vid 40 dev vxlan4001 pvid untagged",
        "ip link add link br4001 name vlan40 type vlan id 40",
        f"ip link set dev vlan40 master {RED}",
        "ip link set dev vlan40 up",
    ):
        pe.run(cmd)
    edit_ok(pe, "merge", vrf_xpath(RED), _red_l3vni())
    _expect_domain(
        pe,
        {"vni": 4001, "linuxVrf": RED, "state": "live", "reason": None},
        "L3",
        RED,
        count=60,
    )
    INCARNATIONS["RED"] = _domain_instance(_domain(pe), "L3", RED)["incarnation"]


def test_domain_tenant_linux_vrf_changed():
    """RED's Linux VRF becomes RED2, its SVI moves there: both instances
    keep their incarnation, the L3VNI is live again in RED2."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    _linux_vrf(pe, "RED2")
    edit_ok(
        pe,
        "merge",
        vrf_xpath(RED),
        {"frr-vrf:vrf": [{"name": RED, "type": "tenant", "linux-vrf": "RED2"}]},
    )
    pe.run("ip link set dev vlan40 master RED2")
    _expect_domain(
        pe,
        {
            "linuxVrf": "RED2",
            "state": "live",
            "incarnation": INCARNATIONS.get("RED"),
        },
        "L3",
        RED,
        count=60,
    )
    _expect_domain(
        pe,
        {"linuxVrf": "RED2", "incarnation": INCARNATIONS.get("bd200")},
        "L2",
        "bd200",
    )


def test_domain_underlay_flap_leaves_nothing_outside():
    """The underlay VRF is deleted and made again while RED has its L3VNI:
    the L3 instance is live again, the same one, and no instance is outside
    the EVPN VRF or undeclared."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    config = PE_CONFIG["pe1"]
    pe.run(f"ip link del {UNDERLAY_VRF}")
    _, off = topotest.run_and_expect(
        lambda: _domain_view(pe, ["state"]), {"state": "off"}, count=30, wait=1
    )
    _prepare_underlay_linux(pe, config)
    _wait_for_underlay_address(pe, config)
    _expect_underlay_works(tgen)
    assert off == {
        "state": "off"
    }, f"pe1: EVPN domain {off} while its underlay was gone"
    _expect_domain(pe, DOMAIN_ON)
    _expect_domain(
        pe,
        {"state": "live", "incarnation": INCARNATIONS.get("RED")},
        "L3",
        RED,
        count=60,
    )
    _expect_all_declared(pe)


def test_domain_underlay_renamed_then_deleted():
    """The kernel renames the underlay VRF, deletes it under its new name and
    makes it again: EVPN goes off with it and on in the new one, the L3
    instance is live again."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    config = PE_CONFIG["pe1"]
    pe.run(f"ip link set dev {UNDERLAY_VRF} down")
    pe.run(f"ip link set dev {UNDERLAY_VRF} name {UNDERLAY_VRF}2")
    pe.run(f"ip link del {UNDERLAY_VRF}2")
    off = {"state": "off", "evpnVrf.selection": "none"}
    _, gone = topotest.run_and_expect(
        lambda: _domain_view(pe, list(off)), off, count=30, wait=1
    )
    _prepare_underlay_linux(pe, config)
    _wait_for_underlay_address(pe, config)
    _expect_underlay_works(tgen)
    assert gone == off, f"pe1: EVPN domain {gone}, wanted {off}"
    _expect_domain(pe, DOMAIN_ON)
    _expect_domain(pe, {"state": "live"}, "L3", RED, count=60)


def test_domain_vrf_renamed_into_the_underlay():
    """The underlay VRF is made under another name, renamed to its own, and
    then an unrelated VRF comes: EVPN is on in it, and no VNI is in the
    default VRF."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    config = PE_CONFIG["pe1"]
    pe.run(f"ip link del {UNDERLAY_VRF}")
    off = {"state": "off", "evpnVrf.selection": "none"}
    _, gone = topotest.run_and_expect(
        lambda: _domain_view(pe, list(off)), off, count=30, wait=1
    )
    assert gone == off, f"pe1: EVPN domain {gone}, wanted {off}"
    pe.run(f"ip link add X type vrf table {UNDERLAY_TABLE}")
    pe.run("ip link set dev X up")
    _, seen = topotest.run_and_expect(
        lambda: "X" in pe.vtysh_cmd("show vrf"), True, count=30, wait=1
    )
    assert seen, "pe1: zebra does not know the VRF X"
    pe.run("ip link set dev X down")
    pe.run(f"ip link set dev X name {UNDERLAY_VRF}")
    pe.run(f"ip link set dev {UNDERLAY_VRF} up")
    _linux_vrf(pe, "OTHER", 1105)
    _expect_domain(pe, {"state": "on", "evpnVrf.name": UNDERLAY_VRF})
    _expect_all_declared(pe)
    # the devices back in it, as a new underlay VRF gets them
    pe.run(f"ip link del {UNDERLAY_VRF}")
    pe.run("ip link del OTHER")
    _prepare_underlay_linux(pe, config)
    _wait_for_underlay_address(pe, config)
    _expect_underlay_works(tgen)
    _expect_domain(pe, DOMAIN_ON)


def test_domain_tenant_linux_vrf_renamed():
    """The kernel renames RED2 to RED3 and a new VRF RED2 comes: RED's L3
    instance is bound to the new one, and down, as its SVI is in RED3. bgpd
    and staticd know RED2 by the number RED3 has now: each ends once, zebra
    and mgmtd run on. New ones take mgmtd's configuration and zebra's VRFs,
    and EVPN runs again. Then the vrf entry names RED3: the instance is live
    there, the same one."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    ending = ["bgpd", "staticd"]
    before = pids(pe)
    assert sorted(before) == ["bgpd", "mgmtd", "staticd", "zebra"], before
    sizes = log_sizes(pe, ending)
    held = processes(pe, ending)
    # RED3 keeps the table it had as RED2
    vrf_rename(pe, "RED2", "RED3")
    _linux_vrf(pe, "RED2", 1104)
    each_ends_once(pe, ending, sizes, "RED2")
    assert {d: exit_status(held[d]) for d in ending} == {d: 75 for d in ending}
    assert pids(pe) == {d: before[d] for d in ("mgmtd", "zebra")}
    start_new(pe, ending)
    _expect_underlay_works(tgen)
    _expect_domain(pe, DOMAIN_ON)
    _expect_domain(
        pe,
        {"state": "pending", "reason": "vrf-mismatch", "linuxVrf": "RED2"},
        "L3",
        RED,
    )
    edit_ok(
        pe,
        "merge",
        vrf_xpath(RED),
        {"frr-vrf:vrf": [{"name": RED, "type": "tenant", "linux-vrf": "RED3"}]},
    )
    _expect_domain(
        pe,
        {
            "state": "live",
            "linuxVrf": "RED3",
            "incarnation": INCARNATIONS.get("RED"),
        },
        "L3",
        RED,
        count=60,
    )


def test_domain_cases_removed():
    """bd200 and the vrf entry RED go, bd200's devices with them: EVPN runs
    on, and no instance is left of what RED declared."""
    tgen = _routers_have_failure()

    pe = tgen.gears["pe1"]
    edits_ok(pe, [("delete", BD200, None), ("delete", vrf_xpath(RED), None)])
    for dev in ("vxlan200", "br200"):
        pe.run(f"ip link del {dev}")
    _expect_underlay_works(tgen)
    _expect_domain(pe, DOMAIN_ON)
    _expect_all_declared(pe)


RT_MAP = "RT5"
RT_MAP_PATH = "/frr-route-map:lib"
RT_MAP_TREE = {
    "frr-route-map:lib": {
        "route-map": [
            {
                "name": RT_MAP,
                "entry": [
                    {
                        "sequence": 10,
                        "action": "permit",
                        "set-action": [
                            {
                                "action": "frr-bgp-route-map:set-extcommunity-rt",
                                "rmap-set-action": {
                                    "frr-bgp-route-map:extcommunity-rt": "65000:5"
                                },
                            }
                        ],
                    }
                ],
            }
        ]
    }
}


def _export_map_path(pe):
    return UNDERLAY_BGP + (
        "/neighbor[address='{}']/address-family/l2vpn-evpn/export-route-map".format(
            PE_CONFIG[pe.name]["peer_ip"]
        )
    )


def _default_bgp_entry(name):
    """The BGP of vrf default in name's frr.conf."""
    entries = _model_tree(name)["frr-vrf:vrf"]
    return [entry for entry in entries if entry["name"] == "default"][0]["frr-bgp:bgp"]


def _show_json(router, command):
    """The JSON of command at router; the show must answer with JSON."""
    out = router.vtysh_cmd(command)
    try:
        return json.loads(out)
    except ValueError:
        return None


def _underlay_instance_runs(router):
    """The BGP instance of the underlay VRF answers its show."""
    out = _show_json(router, "show bgp vrf all json")
    return bool(out) and UNDERLAY_VRF in out


def test_evpn_without_default_bgp():
    """pe2 without the BGP of vrf default: EVPN goes on in the underlay, whose
    instance has an AS of its own."""
    tgen = _routers_have_failure()

    pe2 = tgen.gears["pe2"]
    edit_ok(pe2, "delete", DEFAULT_BGP)
    _, out = topotest.run_and_expect(
        lambda: sorted(_show_json(pe2, "show bgp vrf all json") or {}),
        [UNDERLAY_VRF],
        count=30,
        wait=1,
    )
    assert out == [UNDERLAY_VRF], f"pe2: BGP instances {out}"
    _expect_underlay_works(tgen)


def test_ip_prefix_route_for_the_vpn_table_without_default_bgp():
    """pe1 sends pe2 an IP prefix route with a label and a route target and
    without a tunnel encapsulation, a route for the VPN table. pe2 has no
    default instance and so no VPN table: the route stays in pe2's EVPN
    table and bgpd runs on."""
    tgen = _routers_have_failure()

    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    _send_vpn_route(pe1)
    _expect_static_route(pe1, True)
    _expect_static_route(pe2, True)
    assert not tgen.routers_have_failure(), tgen.errors
    assert _underlay_instance_runs(pe2), "pe2: the underlay instance does not answer"
    _stop_vpn_route(pe1)
    _expect_static_route(pe2, False)
    assert not tgen.routers_have_failure(), tgen.errors


def _send_vpn_route(pe1):
    """pe1's underlay sends the static route with a label and a route target
    and without a tunnel encapsulation: a route for the VPN table."""
    edit_ok(pe1, "merge", RT_MAP_PATH, RT_MAP_TREE)
    binding = {
        "frr-bgp:bgp": {
            "neighbor": [
                {
                    "address": PE_CONFIG["pe1"]["peer_ip"],
                    "address-family": {"l2vpn-evpn": {"export-route-map": RT_MAP}},
                }
            ]
        }
    }
    edits_ok(
        pe1,
        [
            ("merge", UNDERLAY_BGP, STATIC_ROUTE),
            ("merge", UNDERLAY_BGP, binding),
        ],
    )


def _stop_vpn_route(pe1):
    """pe1 withdraws the route of _send_vpn_route() and drops its route map."""
    edits_ok(
        pe1,
        [
            ("delete", UNDERLAY_BGP + STATIC_PATH, None),
            ("delete", _export_map_path(pe1), None),
        ],
    )
    edit_ok(pe1, "delete", RT_MAP_PATH + f"/route-map[name='{RT_MAP}']")


def _vpn_route_paths(router):
    """The paths of the static route's prefix under its RD in the VPN table
    of router's default instance, [] where it has none."""
    out = _show_json(router, "show bgp ipv4 vpn json") or {}
    rds = out.get("routes", {}).get("routeDistinguishers", {})
    return rds.get(STATIC_RD, {}).get(STATIC_PREFIX, [])


def test_evpn_off_gives_the_role_back():
    """The transport of the domain disabled on pe2, the underlay's BGP
    stays: bgpd has EVPN off and no instance keeps the EVPN role (pe2 has no
    default instance to take it). Enabled again: EVPN runs in the
    underlay."""
    tgen = _routers_have_failure()

    pe2 = tgen.gears["pe2"]
    admin = DOMAIN + "/transport/vxlan/admin-state"
    edit_ok(
        pe2,
        "merge",
        SVC,
        {
            "frr-services:services": {
                "domain": [
                    {"name": "dc", "transport": {"vxlan": {"admin-state": "disable"}}}
                ]
            }
        },
    )
    _, out = topotest.run_and_expect(
        lambda: _show_json(pe2, "show bgp l2vpn evpn vni json"), {}, count=30, wait=1
    )
    assert out == {}, f"pe2: an instance keeps the EVPN role: {out}"
    assert _underlay_instance_runs(pe2), "pe2: the underlay instance does not answer"
    edit_ok(pe2, "delete", admin)
    _expect_underlay_works(tgen)


def test_default_bgp_back():
    """vrf default's BGP back on pe2: EVPN stays in the underlay."""
    tgen = _routers_have_failure()

    pe2 = tgen.gears["pe2"]
    edit_ok(pe2, "merge", DEFAULT_BGP, {"frr-bgp:bgp": _default_bgp_entry("pe2")})
    _expect_underlay_works(tgen)


def test_vpn_route_goes_with_the_evpn_instance():
    """pe2's EVPN instance, the BGP of the underlay, receives an IP prefix
    route for the VPN table and puts it into the VPN table of pe2's default
    instance with the peer of the EVPN instance. The BGP of the underlay
    deleted first: the default instance selects the destination again and
    the route leaves its VPN table."""
    tgen = _routers_have_failure()

    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    _send_vpn_route(pe1)
    _expect_static_route(pe2, True)
    found, _ = topotest.run_and_expect(
        lambda: bool(_vpn_route_paths(pe2)), True, count=60, wait=1
    )
    assert found, "pe2: the route of the EVPN instance is not in the VPN table"

    edit_ok(pe2, "delete", UNDERLAY_BGP)
    _, paths = topotest.run_and_expect(
        lambda: _vpn_route_paths(pe2), [], count=30, wait=1
    )
    assert (
        paths == []
    ), f"pe2: the VPN table keeps the route of the deleted EVPN instance: {paths}"
    assert not tgen.routers_have_failure(), tgen.errors

    edit_ok(
        pe2,
        "merge",
        vrf_xpath(UNDERLAY_VRF),
        {"frr-vrf:vrf": [_underlay_entry("pe2")]},
    )
    _expect_underlay_works(tgen)
    _stop_vpn_route(pe1)
    _expect_static_route(pe2, False)


BMP_GROUP = "loc-rib"
BMP_XPATH = DEFAULT_BGP + "/frr-bgp-bmp:bmp"
SAFI_MPLS_VPN = 128


def _bmp_logged(tgen):
    "The messages bmp1 logged."
    out = tgen.gears["bmp1"].run("cat {} 2>/dev/null".format(_bmp_log(tgen)))
    msgs = []
    for line in out.splitlines():
        try:
            msgs.append(json.loads(line))
        except ValueError:
            continue
    return msgs


def _bmp_last_seq(tgen):
    return max((m.get("seq", -1) for m in _bmp_logged(tgen)), default=-1)


def _bmp_loc_rib(tgen, after):
    "bmp1's IPv4 VPN Loc-RIB messages logged after seq after."
    return [
        m
        for m in _bmp_logged(tgen)
        if m.get("seq", -1) > after
        and m.get("policy") == "loc-rib"
        and m.get("safi") == SAFI_MPLS_VPN
    ]


def _bmp_static_route(tgen, kind, after):
    "bmp1's Loc-RIB messages of kind about the static route after seq after."
    return [
        m
        for m in _bmp_loc_rib(tgen, after)
        if m.get("bmp_log_type") == kind
        and m.get("rd") == STATIC_RD
        and m.get("ip_prefix") == STATIC_PREFIX
    ]


def _expect_bmp(func, what):
    "Waits until func() returns a non-empty list and returns it."
    _, got = topotest.run_and_expect(lambda: bool(func()), True, count=60, wait=1)
    assert got, what
    return func()


def _bmp_monitor(pe2, monitor):
    "pe2's default instance sends bmp1 the families and RIBs of monitor."
    group = {
        "name": BMP_GROUP,
        "monitor": monitor,
        "connect": [
            {"host": BMP_IP, "port": BMP_PORT, "min-retry": 1000, "max-retry": 10000}
        ],
    }
    edit_ok(pe2, "merge", BMP_XPATH, {"frr-bgp-bmp:bmp": {"station-group": [group]}})


def _of_the_default_instance(msgs, what):
    "Every message of msgs is about pe2's default instance, not the EVPN one."
    for m in msgs:
        got = (m.get("peer_bgp_id"), m.get("peer_asn"))
        assert got == (
            PE2_DEFAULT_ID,
            PE2_DEFAULT_AS,
        ), f"{what}: a Loc-RIB message of the instance {got}: {m}"


def test_bmp_loc_rib_has_the_vpn_route_of_the_evpn_instance():
    """bmp1 monitors the IPv4 VPN Loc-RIB of pe2's default instance. The
    route that pe2's EVPN instance puts into that VPN table goes out live,
    and in the sync a new monitoring asks for, both as a route of the
    default instance."""
    tgen = _routers_have_failure()

    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    base = _bmp_last_seq(tgen)
    _bmp_monitor(pe2, [{"address-family": "ipv4-vpn", "loc-rib": True}])
    # the end of the first sync of the table
    _expect_bmp(
        lambda: [
            m
            for m in _bmp_loc_rib(tgen, base)
            if m.get("bmp_log_type") == "withdraw" and "ip_prefix" not in m
        ],
        "bmp1: no end of the IPv4 VPN Loc-RIB sync",
    )

    base = _bmp_last_seq(tgen)
    _send_vpn_route(pe1)
    found, _ = topotest.run_and_expect(
        lambda: bool(_vpn_route_paths(pe2)), True, count=60, wait=1
    )
    assert found, "pe2: the route of the EVPN instance is not in the VPN table"
    live = _expect_bmp(
        lambda: _bmp_static_route(tgen, "update", base),
        "bmp1: the VPN route of the EVPN instance did not go out live",
    )
    _of_the_default_instance(live, "live")

    base = _bmp_last_seq(tgen)
    _bmp_monitor(
        pe2,
        [
            {
                "address-family": "ipv4-vpn",
                "loc-rib": True,
                "adj-rib-in-post-policy": True,
            }
        ],
    )
    synced = _expect_bmp(
        lambda: _bmp_static_route(tgen, "update", base),
        "bmp1: the sync did not send the VPN route of the EVPN instance",
    )
    _of_the_default_instance(synced, "sync")


def test_bmp_loc_rib_withdrawal_when_the_evpn_instance_goes():
    """The BGP of the underlay, pe2's EVPN instance, deleted while bmp1
    monitors the default instance's VPN Loc-RIB: the route leaves the VPN
    table, its withdrawal reaches bmp1 as one of the default instance, and
    bgpd runs on."""
    tgen = _routers_have_failure()

    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    _bmp_monitor(pe2, [{"address-family": "ipv4-vpn", "loc-rib": True}])
    _expect_bmp(
        lambda: [
            m
            for m in _bmp_loc_rib(tgen, -1)
            if m.get("bmp_log_type") == "withdraw" and "ip_prefix" not in m
        ],
        "bmp1: no end of the IPv4 VPN Loc-RIB sync",
    )
    if not _vpn_route_paths(pe2):
        _send_vpn_route(pe1)
        found, _ = topotest.run_and_expect(
            lambda: bool(_vpn_route_paths(pe2)), True, count=60, wait=1
        )
        assert found, "pe2: the route of the EVPN instance is not in the VPN table"

    base = _bmp_last_seq(tgen)
    edit_ok(pe2, "delete", UNDERLAY_BGP)
    _, paths = topotest.run_and_expect(
        lambda: _vpn_route_paths(pe2), [], count=30, wait=1
    )
    assert paths == [], f"pe2: the VPN table keeps the route: {paths}"
    gone = _expect_bmp(
        lambda: _bmp_static_route(tgen, "withdraw", base),
        "bmp1: no withdrawal of the VPN route of the deleted EVPN instance",
    )
    _of_the_default_instance(gone, "withdrawal")
    assert not tgen.routers_have_failure(), tgen.errors

    edit_ok(
        pe2,
        "merge",
        vrf_xpath(UNDERLAY_VRF),
        {"frr-vrf:vrf": [_underlay_entry("pe2")]},
    )
    _expect_underlay_works(tgen)
    _stop_vpn_route(pe1)
    _expect_static_route(pe2, False)
    edit_ok(pe2, "remove", BMP_XPATH + f"/station-group[name='{BMP_GROUP}']")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.basename(__file__)] + sys.argv[1:]))
