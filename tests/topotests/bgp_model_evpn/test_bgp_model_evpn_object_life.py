#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The life of the object of a bridge domain at a model bgpd (r1: zebra,
mgmtd, bgpd --model) against what zebra sends, seen at the VTEP r2:

- the base instance removed and made again twice while zebra's full
  replay of the first making has sent its VNI adds and waits for its kernel
  reads (zebra's dataplane results held by a test command of a
  development build): bgpd asks for the replay again, bd100 goes live and
  r2 has its silent host;
- a second VXLAN device of VNI 100 in the same tenant: the kernel refuses
  one on the same UDP port, whatever the local address; on another port
  the VNI is down as ambiguous (r1's kernel has no flood entry and no
  remote MAC of r2 left on either device, bgpd withdraws it, r2 loses its
  routes) until one device is left, the second (in another bridge) or
  the first (the second in br100 too), and then up on the one left;
- the second device made while r1's zebra is away, zebra started
  gracefully: the flood entry and r2's MAC the kernel kept leave vxlan100;
- the domain's VXLAN admin-state disable and an RD change in one commit
  while r1's zebra is stopped: bgpd publishes nothing, under neither RD;
  zebra started and both undone: bd100 is back with its silent host;
- a neighbor of br100 that moves to another MAC while r1's zebra is
  stopped: r2 holds the MAC/IP route of the neighbor's IP under the new
  MAC only once zebra replayed it.

r1 has the tenant RED with br100 (VNI 100) in VRF RED. A host that never
sends sits behind dummy100 in br100: a static entry of r1's bridge. r2 has
such a host too (R2_MAC), r1 installs it as a remote MAC.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import re
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
DOMAIN = ROOT + "/domain[name='dc']"
L3VPN = ROOT + "/l3vpn[name='RED']"
SILENT_MAC = "00:00:5e:00:53:51"
R2_MAC = "00:00:5e:00:53:52"
AMBIGUOUS = "VNI 100 is carried by"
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
            "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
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
    domain = {"name": "dc", "transport": {"vxlan": {}}}
    domain.update(fields)
    return {MODULE: {"domain": [domain]}}


def add_device(router, dev, vni, port, bridge):
    "A traditional VXLAN device dev for vni on the UDP port port in bridge, up."
    router.cmd_raises(
        "ip link add %s type vxlan id %d dstport %d local %s nolearning"
        % (dev, vni, port, LO[router.name])
    )
    router.cmd_raises("ip link set %s master %s addrgenmode none" % (dev, bridge))
    router.cmd_raises("ip link set %s up" % dev)


def add_vni(router, vni, vrf=None, suffix="", port=4789):
    "A traditional VXLAN device for vni in a bridge br<vni><suffix> of its own."
    bridge, dev = "br%d%s" % (vni, suffix), "vxlan%d%s" % (vni, suffix)
    router.cmd_raises("ip link add %s type bridge" % bridge)
    if vrf:
        router.cmd_raises("ip link set %s master %s" % (bridge, vrf))
    router.cmd_raises("ip link set %s up" % bridge)
    add_device(router, dev, vni, port, bridge)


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
    for router, mac in ((r1, SILENT_MAC), (tgen.gears["r2"], R2_MAC)):
        router.cmd_raises("ip link add dummy100 type dummy")
        router.cmd_raises("ip link set dummy100 master br100")
        router.cmd_raises("ip link set dummy100 up")
        router.cmd_raises("bridge fdb add %s dev dummy100 master static" % mac)
    r1.load_frr_config(
        os.path.join(CWD, "object_life/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "object_life/r2/frr.conf"),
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


def r1_routes_at_r2(tgen, kind, needle):
    """The RDs of r1's routes of type kind (multicast, macip) at r2 whose
    prefix holds needle, None where r2 gave no JSON answer."""
    out = tgen.gears["r2"].vtysh_json("show bgp l2vpn evpn route type %s json" % kind)
    if out is None:
        return None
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
        if got is None:
            return "r2 gave no answer on its %s routes" % kind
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


def sessions_made(tgen):
    "How often r2's session to r1 was established, None without an answer."
    out = tgen.gears["r2"].vtysh_json("show bgp neighbors 192.168.1.1 json")
    if out is None:
        return None
    return out.get("192.168.1.1", {}).get("connectionsEstablished")


def session_kept(tgen, made):
    "r2's session to r1 is up and was not made again since made was read."
    result = check_session(tgen)
    if result is not None:
        return result
    now = sessions_made(tgen)
    return None if now == made else "r2's session was made again: %s, %s" % (made, now)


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


def refused(router, cmd):
    "The kernel refuses cmd (a device made all the same is deleted again)."
    status, _, _ = router.net.cmd_status(cmd, warn=False)
    if status == 0:
        router.run("ip link del vxlan100c")
    return status != 0


def present(router, name):
    "Whether the kernel has the device name."
    status, _, _ = router.net.cmd_status("ip link show %s" % name, warn=False)
    return status == 0


def device_gone(r1, name):
    "A check: zebra has no interface name (a failed show is no answer)."

    def check():
        try:
            out = json.loads(r1.vtysh_cmd("show interface %s json" % name))
        except ValueError:
            return "show interface %s json gave no JSON answer" % name
        return None if out == {} else "zebra still has %s" % name

    return check


def fdb_rows(r1, dev):
    "The entries of r1's kernel on dev (bridge -j fdb show): a failed read fails."
    out = r1.cmd_raises("bridge -j fdb show dev %s" % dev).strip()
    return json.loads(out) if out else []


def hrep_to_r2(r1, dev):
    "Whether r1's kernel floods dev's VNI to r2 (the all-zero entry to 10.0.0.2)."
    return any(
        row.get("mac") == "00:00:00:00:00:00" and row.get("dst") == LO["r2"]
        for row in fdb_rows(r1, dev)
    )


def r2_mac_on(r1, dev):
    "Whether r1's kernel has an entry of r2's host R2_MAC on dev."
    return any(row.get("mac") == R2_MAC for row in fdb_rows(r1, dev))


def r2_mac_to_r2(r1, dev):
    "Whether r1's kernel sends R2_MAC on dev to r2 (the device's own entry)."
    return any(
        row.get("mac") == R2_MAC and row.get("dst") == LO["r2"]
        for row in fdb_rows(r1, dev)
    )


def ambiguous(r1, names):
    """A check: zebra's VNI 100 is down as ambiguous on exactly the devices
    names, r1's kernel floods nothing on them and has no entry of R2_MAC on
    them, bgpd holds bd100 and it is not live."""

    def check():
        out = zebra_vni(r1, 100)
        result = topotest.json_cmp(
            out, {"vni": 100, "type": "L2", "downReason": "ambiguous"}
        )
        if result is not None:
            return "zebra: %s" % result
        got = sorted(out.get("ambiguousVxlanIntfs", []))
        if got != sorted(names):
            return "ambiguous devices %s, not %s" % (got, sorted(names))
        flooding = [dev for dev in names if hrep_to_r2(r1, dev)]
        if flooding:
            return "%s still flood to r2" % flooding
        remote = [dev for dev in names if r2_mac_on(r1, dev)]
        if remote:
            return "%s keep r2's MAC %s" % (remote, R2_MAC)
        out = r1.vtysh_json("show bgp l2vpn evpn vni 100 json")
        if out is None:
            return "bgpd gave no JSON answer"
        if str(out.get("vni")) != "100" or out.get("inKernel") != "False":
            return "bd100 is not held, or live: %s" % out
        return None

    return check


def up_on(tgen, dev):
    """A check: zebra's VNI 100 is on dev with no ambiguity and floods to
    r2, bd100 is live, r2 has the RT-3 and the silent host."""
    r1 = tgen.gears["r1"]

    def check():
        result = topotest.json_cmp(
            zebra_vni(r1, 100),
            {
                "vni": 100,
                "vxlanInterface": dev,
                "downReason": None,
                "ambiguousVxlanIntfs": None,
            },
        )
        if result is not None:
            return "zebra: %s" % result
        if not hrep_to_r2(r1, dev):
            return "%s does not flood to r2" % dev
        if not r2_mac_to_r2(r1, dev):
            return "%s has no entry of r2's MAC %s" % (dev, R2_MAC)
        result = vni_has(r1, 100, inKernel="True", modelReason="none")()
        if result is not None:
            return "bgpd: %s" % result
        return (
            rt3_at_r2(tgen, ["10.0.0.1:100"])()
            or silent_at_r2(tgen, ["10.0.0.1:100"])()
        )

    return check


def withdrawn_at_r2(tgen):
    "A check: r2 has neither r1's RT-3 nor the silent host."
    return lambda: rt3_at_r2(tgen, [])() or silent_at_r2(tgen, [])()


def test_second_device_of_the_vni(tgen):
    """The kernel refuses a second VXLAN device of VNI 100 on the same UDP
    port, also with another local address. On another port, in a bridge of
    the same tenant: VNI 100 is down as ambiguous with both devices, zebra
    says so, floods nothing to r2 and withdraws it from bgpd: bd100 is not
    live and r2 loses the RT-3 and the silent host. The second device
    removed: VNI 100 is up on vxlan100 again with all of it."""
    r1 = tgen.gears["r1"]
    expect(up_on(tgen, "vxlan100"), "VNI 100 not up on vxlan100")
    for local in ("10.0.0.1", "10.0.0.9"):
        assert refused(
            r1,
            "ip link add vxlan100c type vxlan id 100 dstport 4789 local %s"
            " nolearning" % local,
        ), (
            "the kernel took a second device of VNI 100 on port 4789, local %s" % local
        )

    zebra_at = len(log_of(r1, "zebra"))
    made = sessions_made(tgen)
    assert made is not None, "r2 gave no answer on its session"
    try:
        add_vni(r1, 100, "RED", suffix="b", port=4790)
        expect(
            lambda: None
            if any(
                AMBIGUOUS in line and "vxlan100b" in line
                for line in log_of(r1, "zebra")[zebra_at:].splitlines()
            )
            else "zebra says no ambiguity",
            "the second device is not ambiguous",
        )
        expect(ambiguous(r1, ["vxlan100", "vxlan100b"]), "VNI 100 not ambiguous")
        expect(withdrawn_at_r2(tgen), "r2 keeps r1's routes of VNI 100")
        # withdrawn by the ambiguity, not by a session that went away
        assert session_kept(tgen, made) is None, session_kept(tgen, made)
    finally:
        r1.run("ip link del vxlan100b")
        r1.run("ip link del br100b")
    expect(device_gone(r1, "vxlan100b"), "zebra keeps the second device")
    expect(up_on(tgen, "vxlan100"), "VNI 100 not up on vxlan100 again")


def test_first_device_of_the_vni_deleted(tgen):
    """vxlan100b on port 4790 in br100 next to vxlan100 (two VXLAN ports of
    one bridge): VNI 100 is down as ambiguous. vxlan100 deleted: VNI 100 is
    up on vxlan100b as on a new device, floods to r2, bd100 is live and r2
    has the RT-3 and the silent host (a static entry of br100). Restored:
    vxlan100b deleted, vxlan100 made again in br100."""
    r1 = tgen.gears["r1"]
    made = sessions_made(tgen)
    assert made is not None, "r2 gave no answer on its session"
    try:
        add_device(r1, "vxlan100b", 100, 4790, "br100")
        expect(ambiguous(r1, ["vxlan100", "vxlan100b"]), "VNI 100 not ambiguous")
        expect(withdrawn_at_r2(tgen), "r2 keeps r1's routes of VNI 100")
        assert session_kept(tgen, made) is None, session_kept(tgen, made)
        r1.cmd_raises("ip link del vxlan100")
        expect(device_gone(r1, "vxlan100"), "zebra keeps vxlan100")
        expect(up_on(tgen, "vxlan100b"), "VNI 100 not up on vxlan100b")
    finally:
        r1.run("ip link del vxlan100b")
        if not present(r1, "vxlan100"):
            add_device(r1, "vxlan100", 100, 4789, "br100")
    expect(device_gone(r1, "vxlan100b"), "zebra keeps vxlan100b")
    expect(up_on(tgen, "vxlan100"), "VNI 100 not up on vxlan100 again")


def test_second_device_while_zebra_is_away(tgen):
    """VNI 100 up on vxlan100: r1's kernel floods to r2 and has R2_MAC.
    r1's zebra stopped, the kernel keeps both. vxlan100b made in br100b
    while zebra is away, zebra started gracefully (it takes the kernel's
    entries as its own): VNI 100 is ambiguous, and the flood entry and
    R2_MAC leave vxlan100. vxlan100b deleted: VNI 100 is up on vxlan100
    with both. zebra started once more without the graceful start."""
    r1 = tgen.gears["r1"]
    options = r1.net.daemons_options.get("zebra", "")
    expect(up_on(tgen, "vxlan100"), "VNI 100 not up on vxlan100")
    try:
        r1.net.killRouterDaemons(["zebra"])
        assert hrep_to_r2(r1, "vxlan100"), "the kernel lost the flood entry"
        assert r2_mac_to_r2(r1, "vxlan100"), "the kernel lost r2's MAC"
        add_vni(r1, 100, "RED", suffix="b", port=4790)
        r1.net.daemons_options["zebra"] = (options + " -K 60").strip()
        error = r1.net.startRouterDaemons(["zebra"])
        assert error == "", "starting zebra: %s" % error
        expect(
            ambiguous(r1, ["vxlan100", "vxlan100b"]),
            "VNI 100 not ambiguous after the restart",
        )
    finally:
        r1.run("ip link del vxlan100b")
        r1.run("ip link del br100b")
    expect(device_gone(r1, "vxlan100b"), "zebra keeps vxlan100b")
    expect(up_on(tgen, "vxlan100"), "VNI 100 not up on vxlan100 again")
    r1.net.killRouterDaemons(["zebra"])
    r1.net.daemons_options["zebra"] = options
    error = r1.net.startRouterDaemons(["zebra"])
    assert error == "", "starting zebra: %s" % error
    expect(up_on(tgen, "vxlan100"), "VNI 100 not up after zebra started")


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
            (
                "merge",
                ROOT,
                domain_data(transport={"vxlan": {"admin-state": "disable"}}),
            ),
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
            ("remove", DOMAIN + "/transport/vxlan/admin-state", None),
            ("remove", bd_entry(100) + "/evpn/rd", None),
        ],
    )
    expect(lambda: check_session(tgen), "no session after zebra started")
    expect(
        vni_has(r1, 100, inKernel="True", modelReason="none"), "bd100 not live again"
    )
    expect(rt3_at_r2(tgen, ["10.0.0.1:100"]), "RT-3 of 100 not back")
    expect(silent_at_r2(tgen, ["10.0.0.1:100"]), "the silent host not back")


HOST_IP = "10.10.100.50"
# neither the silent host nor r2's host: r1 holds those as other entries
MOVED_MACS = ("00:00:5e:00:53:53", "00:00:5e:00:53:54")
MACIP = re.compile(r"^\[2\]:\[\d+\]:\[48\]:\[([0-9a-f:]{17})\]:\[32\]:\[([0-9.]+)\]$")


def macs_of_ip_at_r2(tgen, ip):
    """The MACs of r1's MAC/IP routes of ip at r2, sorted, None where r2
    gave no table."""
    out = tgen.gears["r2"].vtysh_json("show bgp l2vpn evpn route type macip json")
    if out is None or "numPrefix" not in out:
        return None
    macs = []
    for rd, entry in out.items():
        if not isinstance(entry, dict) or not rd.startswith(LO["r1"] + ":"):
            continue
        for prefix in entry:
            found = MACIP.match(prefix)
            if found and found.group(2) == ip:
                macs.append(found.group(1))
    return sorted(macs)


def ip_at_r2_with(tgen, ip, macs):
    "A check: r1's MAC/IP routes of ip at r2 are under exactly the MACs macs."

    def check():
        got = macs_of_ip_at_r2(tgen, ip)
        if got is None:
            return "r2 gave no table"
        return None if got == sorted(macs) else "%s at r2 with %s" % (ip, got)

    return check


def test_neighbor_moved_to_another_mac_while_zebra_is_stopped(tgen):
    """br100 has an address, HOST_IP a neighbor with the first MAC (both
    MACs static entries of dummy100): r2 has its MAC/IP route with that
    MAC. r1's zebra stopped, the neighbor moved to the second MAC, zebra
    started: r2 has the route of HOST_IP with the second MAC only."""
    r1 = tgen.gears["r1"]
    old, new = MOVED_MACS
    try:
        r1.cmd_raises("ip addr add 10.10.100.1/24 dev br100")
        for mac in MOVED_MACS:
            r1.cmd_raises("bridge fdb add %s dev dummy100 master static" % mac)
        r1.cmd_raises(
            "ip neigh replace %s lladdr %s dev br100 nud reachable" % (HOST_IP, old)
        )
        expect(ip_at_r2_with(tgen, HOST_IP, [old]), "the neighbor is not at r2")

        r1.net.killRouterDaemons(["zebra"])
        expect(backends(r1, ["zebra"], present=False), "zebra did not stop")
        r1.cmd_raises(
            "ip neigh replace %s lladdr %s dev br100 nud reachable" % (HOST_IP, new)
        )
        error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
        assert error == "", "starting zebra: %s" % error
        expect(backends(r1, ["zebra"]), "zebra did not come back")
        expect(lambda: check_session(tgen), "no session after zebra started")
        expect(
            ip_at_r2_with(tgen, HOST_IP, [new]),
            "r2 does not hold the neighbor under its new MAC alone",
            count=90,
        )
    finally:
        r1.run("ip neigh del %s dev br100" % HOST_IP)
        for mac in MOVED_MACS:
            r1.run("bridge fdb del %s dev dummy100 master static" % mac)
        r1.run("ip addr del 10.10.100.1/24 dev br100")
    expect(ip_at_r2_with(tgen, HOST_IP, []), "the neighbor stays at r2")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
