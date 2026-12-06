#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The life of the object of a bridge domain at a model bgpd (r1: zebra,
mgmtd, bgpd --model) against what zebra sends, seen at the classic VTEP r2:

- the base instance removed and made again twice while zebra's full
  replay of the first making has sent its VNI adds and waits for its kernel
  reads (zebra's dataplane results held by a test command of a
  development build): bgpd asks for the replay again, bd100 goes live and
  r2 has its silent host;
- a second VXLAN device of VNI 100 in the same tenant: the kernel refuses
  one on the same UDP port; on another port the first device keeps the
  VNI, zebra says the second is ambiguous, bgpd keeps publishing, and the
  removal of the second changes nothing;
- the domain's VXLAN admin-state disable and an RD change in one commit
  while r1's zebra is stopped: bgpd publishes nothing, under neither RD;
  zebra started and both undone: bd100 is back with its silent host.

r1 has the tenant RED with br100 (VNI 100) in VRF RED. A host that never
sends sits behind dummy100 in br100: a static entry of r1's bridge.

The tests run in order and each starts from the state the one before left.
"""

import os

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
BGP = "/frr-bgp:bgp"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
DOMAIN = ROOT + "/domain[name='dc']"
L3VPN = ROOT + "/l3vpn[name='RED']"
SILENT_MAC = "00:00:5e:00:53:51"
AMBIGUOUS = "VNI 100 of interface vxlan100b is bound to vxlan100 already: ambiguous"
PLUG = "zebra test dplane disable results"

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


def bd_entry(vni):
    return L3VPN + "/vpls[name='bd%d']/domain[name='dc']" % vni


def services(vnis):
    "The domain dc and the tenant RED with a bridge domain per VNI."
    return {
        MODULE: {
            "domain": [{"name": "dc", "transport": ["vxlan"]}],
            "l3vpn": [
                {
                    "name": "RED",
                    "vpls": [
                        {
                            "name": "bd%d" % vni,
                            "domain": [{"name": "dc", "evpn": {"vni": vni}}],
                        }
                        for vni in vnis
                    ],
                }
            ],
        }
    }


def bd_data(vni, evpn):
    "The tree of bd<vni>'s entry of the domain with evpn."
    vpls = {"name": "bd%d" % vni, "domain": [{"name": "dc", "evpn": evpn}]}
    return {MODULE: {"l3vpn": [{"name": "RED", "vpls": [vpls]}]}}


def domain_data(**fields):
    "The tree of the domain dc with fields."
    domain = {"name": "dc", "transport": ["vxlan"]}
    domain.update(fields)
    return {MODULE: {"domain": [domain]}}


def add_vni(router, vni, vrf=None, suffix="", port=4789):
    "A traditional VXLAN device for vni in a bridge br<vni><suffix> of its own."
    bridge, dev = "br%d%s" % (vni, suffix), "vxlan%d%s" % (vni, suffix)
    router.cmd_raises("ip link add %s type bridge" % bridge)
    if vrf:
        router.cmd_raises("ip link set %s master %s" % (bridge, vrf))
    router.cmd_raises(
        "ip link add %s type vxlan id %d dstport %d local %s nolearning"
        % (dev, vni, port, LO[router.name])
    )
    router.cmd_raises("ip link set %s master %s addrgenmode none" % (dev, bridge))
    router.cmd_raises("ip link set %s up" % bridge)
    router.cmd_raises("ip link set %s up" % dev)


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
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    add_vni(r1, 100, "RED")
    add_vni(tgen.gears["r2"], 100)
    r1.cmd_raises("ip link add dummy100 type dummy")
    r1.cmd_raises("ip link set dummy100 master br100")
    r1.cmd_raises("ip link set dummy100 up")
    r1.cmd_raises("bridge fdb add %s dev dummy100 master static" % SILENT_MAC)
    r1.load_frr_config(
        os.path.join(CWD, "object_life/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "object_life/r2/frr.conf"))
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


def r1_routes_at_r2(tgen, kind, needle):
    "The RDs of r1's routes of type kind (multicast, macip) at r2 whose prefix holds needle."
    out = tgen.gears["r2"].vtysh_cmd(
        "show bgp l2vpn evpn route type %s json" % kind, isjson=True
    )
    return sorted(
        rd
        for rd, entry in out.items()
        if isinstance(entry, dict)
        and any(p.startswith("[") and needle in p for p in entry)
    )


def at_r2(tgen, kind, needle, rds):
    "A check: r1's routes of kind with needle are at r2 under exactly the RDs rds."

    def check():
        got = r1_routes_at_r2(tgen, kind, needle)
        return (
            None if got == sorted(rds) else "%s %s at r2 under %s" % (kind, needle, got)
        )

    return check


def rt3_at_r2(tgen, rds):
    "A check: r1's RT-3 routes at r2 are under exactly the RDs rds."
    return at_r2(tgen, "multicast", LO["r1"], rds)


def silent_at_r2(tgen, rds):
    "A check: the silent host's RT-2 at r2 is under exactly the RDs rds."
    return at_r2(tgen, "macip", SILENT_MAC, rds)


def bgp_vni(r1, vni):
    "r1's bgpd on the VNI (show bgp l2vpn evpn vni N json), {} if it has none."
    return r1.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni, isjson=True)


def vni_has(r1, vni, **fields):
    "A check: r1's bgpd shows vni with fields."

    def check():
        return topotest.json_cmp(bgp_vni(r1, vni), fields)

    return check


def vni_absent(r1, vni):
    "A check: r1's bgpd holds no VNI vni."

    def check():
        out = bgp_vni(r1, vni)
        return None if "vni" not in out else "bgpd holds VNI %d: %s" % (vni, out)

    return check


def zebra_vni(r1, vni):
    "r1's zebra on the VNI (show evpn vni N json)."
    return r1.vtysh_cmd("show evpn vni %d json" % vni, isjson=True)


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def backends(r1, names, present=True):
    "A check: the daemons names are backends of mgmtd (present), or none of them is."

    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        missing = [n for n in names if (n in out) != present]
        return None if not missing else "backends %s: %s" % (missing, out)

    return check


def log_of(router, daemon):
    "The log of daemon on router."
    return router.run("cat %s/%s.log" % (router.gearlogdir, daemon))


#
# the tests
#


def test_base_and_bridge_domain(tgen):
    "The base instance, the domain and bd100: r2 has r1's RT-3 and the silent host."
    r1 = tgen.gears["r1"]
    expect(backends(r1, ["bgpd", "zebra"]), "bgpd or zebra is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    expect(lambda: check_session(tgen), "no session")
    edit_ok(r1, "merge", ROOT, services((100,)))
    expect(rt3_at_r2(tgen, ["10.0.0.1:100"]), "no RT-3 of 100")
    expect(silent_at_r2(tgen, ["10.0.0.1:100"]), "the silent host is not at r2")


def test_base_made_again_while_the_full_replay_is_outstanding(tgen):
    """zebra's dataplane results held: the full replay that the base made
    again asks for sends its VNI adds (bd100 goes live) and waits for its
    kernel reads. The base removed and made again once more: bd100 is new
    and zebra's adds of the outstanding replay went before it. The results
    released: bgpd asked for the replay again, bd100 is live and r2 has
    the silent host."""
    r1 = tgen.gears["r1"]
    if "Unknown command" in r1.vtysh_cmd("no " + PLUG):
        pytest.skip("zebra has no dataplane test commands (no development build)")
    r1.vtysh_cmd(PLUG)
    try:
        edit_ok(r1, "remove", BGP)
        expect(vni_absent(r1, 100), "VNI 100 stays without the base")
        edit_ok(r1, "merge", BGP, BASE)
        expect(
            vni_has(r1, 100, inKernel="True", modelReason="none"),
            "the outstanding replay did not send its adds",
        )
        edit_ok(r1, "remove", BGP)
        expect(vni_absent(r1, 100), "VNI 100 stays without the base")
        edit_ok(r1, "merge", BGP, BASE)
    finally:
        r1.vtysh_cmd("no " + PLUG)
    expect(
        vni_has(r1, 100, inKernel="True", modelReason="none"),
        "bd100 not live after the base was made again",
    )
    expect(lambda: check_session(tgen), "no session after the base was made again")
    expect(rt3_at_r2(tgen, ["10.0.0.1:100"]), "no RT-3 of 100")
    expect(silent_at_r2(tgen, ["10.0.0.1:100"]), "the silent host is not at r2")


def test_second_device_of_the_vni(tgen):
    """The kernel refuses a second VXLAN device of VNI 100 on the same UDP
    port. On another port, in a bridge of the same tenant: zebra keeps VNI
    100 on vxlan100 and says the second is ambiguous; bgpd keeps bd100
    published, r2 keeps the RT-3 and the silent host. The second device
    removed: zebra sends no delete of VNI 100 and nothing changes."""
    r1 = tgen.gears["r1"]
    status, _, _ = r1.net.cmd_status(
        "ip link add vxlan100c type vxlan id 100 dstport 4789 local 10.0.0.1"
        " nolearning",
        warn=False,
    )
    if status == 0:
        r1.cmd_raises("ip link del vxlan100c")
    assert status != 0, "the kernel took a second device of VNI 100 on port 4789"

    zebra_at = len(log_of(r1, "zebra"))
    add_vni(r1, 100, "RED", suffix="b", port=4790)
    try:
        expect(
            lambda: None
            if AMBIGUOUS in log_of(r1, "zebra")[zebra_at:]
            else "zebra says no ambiguity",
            "the second device is not ambiguous",
        )
        expect(
            lambda: topotest.json_cmp(
                zebra_vni(r1, 100), {"vxlanInterface": "vxlan100"}
            ),
            "zebra moved VNI 100",
        )
        expect(
            vni_has(r1, 100, inKernel="True", modelReason="none"),
            "bd100 not published with a second device",
        )
        expect(rt3_at_r2(tgen, ["10.0.0.1:100"]), "RT-3 of 100 with a second device")
        expect(
            silent_at_r2(tgen, ["10.0.0.1:100"]), "the silent host with a second device"
        )
        bgpd_at = len(log_of(r1, "bgpd"))
    finally:
        r1.cmd_raises("ip link del vxlan100b")
        r1.cmd_raises("ip link del br100b")

    def device_gone():
        out = r1.vtysh_cmd("show interface vxlan100b json", isjson=True)
        return None if "vxlan100b" not in out else "zebra still has vxlan100b"

    expect(device_gone, "zebra keeps the second device")
    assert topotest.json_cmp(zebra_vni(r1, 100), {"vxlanInterface": "vxlan100"}) is None
    dels = [
        line
        for line in log_of(r1, "bgpd")[bgpd_at:].splitlines()
        if "Rx VNI del" in line and "VNI 100 tenant-vrf" in line
    ]
    assert not dels, "zebra deleted VNI 100 with the second device: %s" % dels
    expect(vni_has(r1, 100, inKernel="True", modelReason="none"), "bd100 not live")
    expect(rt3_at_r2(tgen, ["10.0.0.1:100"]), "RT-3 of 100 after the second device")
    expect(silent_at_r2(tgen, ["10.0.0.1:100"]), "the silent host after the device")


def test_vxlan_disabled_and_rd_changed_while_zebra_is_stopped(tgen):
    """r1's zebra stopped: bgpd keeps bd100 published and r2 its routes.
    One commit disables the domain's VXLAN admin-state and gives bd100 the
    RD 65000:7: bgpd holds no VNI 100 and r2 has nothing of r1, under
    neither RD. zebra started and both undone: back under 10.0.0.1:100
    with the silent host."""
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["zebra"])
    expect(backends(r1, ["zebra"], present=False), "zebra did not stop")
    expect(lambda: check_session(tgen), "the session ended with zebra")
    expect(rt3_at_r2(tgen, ["10.0.0.1:100"]), "r2 lost r1's RT-3 with zebra")
    edits_ok(
        r1,
        [
            ("merge", ROOT, domain_data(vxlan={"admin-state": "disable"})),
            (
                "merge",
                ROOT,
                bd_data(
                    100,
                    {
                        "vni": 100,
                        "rd": {"as2": {"administrator": 65000, "assigned-number": 7}},
                    },
                ),
            ),
        ],
    )
    expect(vni_absent(r1, 100), "bgpd holds VNI 100 with the VXLAN disabled")
    expect(rt3_at_r2(tgen, []), "r1's RT-3 at r2 with the VXLAN disabled")
    expect(silent_at_r2(tgen, []), "the silent host at r2 with the VXLAN disabled")

    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "starting zebra: %s" % error
    expect(backends(r1, ["zebra"]), "zebra did not come back")
    edits_ok(
        r1,
        [
            ("remove", DOMAIN + "/vxlan/admin-state", None),
            ("remove", bd_entry(100) + "/evpn/rd", None),
        ],
    )
    expect(lambda: check_session(tgen), "no session after zebra started")
    expect(
        vni_has(r1, 100, inKernel="True", modelReason="none"), "bd100 not live again"
    )
    expect(rt3_at_r2(tgen, ["10.0.0.1:100"]), "RT-3 of 100 not back")
    expect(silent_at_r2(tgen, ["10.0.0.1:100"]), "the silent host not back")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
