#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A device that EVPN uses is renamed while it is up, and the kernel says no more
of it than the new name: not its VLANs, not the hosts behind it. EVPN goes on
over the device under its new name.

pe1 and pe2 are one iBGP session apart, the VNIs 100 and 300 are on both, each
with a host. pe2 has a VXLAN device for each. pe1 has one for VNI 100 in br100,
and a single one, svd, for VNI 300 in the bridge brs, which has VLANs. VLAN 30
of brs has the SVI vlan30 and the bond hostbond1, a segment with its host. VLAN
40 of brs is the L3VNI 400 of the VRF tenant, with the SVI vlan40.

One device of pe1 after the other is renamed and gets its name back. The last
one has the BGP session: how long is it away? Then two bonds swap their names.
"""

import json
import os
import sys
import time

import pytest
from lib import topotest
from lib.topogen import Topogen
from lib.topolog import logger

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

VTEP = {"pe1": "10.0.0.1", "pe2": "10.0.0.2"}
VNIS = (100, 300)
# the segments of pe1's frr.conf: each is a name's, the bond has the one of the
# name it has
ESI = {
    "hostbond1": "03:44:38:39:ff:ff:01:00:00:01",
    "hostbond2": "03:44:38:39:ff:ff:01:00:00:02",
}
# the names in the order of the tests, the roles they have at pe1
NAMES = {
    "vxlan": "vxlan100",
    "single": "svd",
    "bridge": "br100",
    "vlan-bridge": "brs",
    "svi": "vlan30",
    "port": "acc100",
    "bond": "hostbond1",
}


def host(name, vni):
    "The MAC address of the host of VNI vni behind name."
    return "00:00:5e:00:53:%s%s" % (name[2], str(vni)[0])


def run(router, *lines):
    for line in lines:
        router.cmd_raises(line)


def bridge_with_device(pe, vni):
    "br<vni> with a VXLAN device of the VNI and a port with the host."
    names = {"vni": vni, "local": VTEP[pe.name], "mac": host(pe.name, vni)}
    run(
        pe,
        *(
            line % names
            for line in (
                "ip link add br%(vni)d type bridge",
                "ip link set br%(vni)d up",
                "ip link add vxlan%(vni)d type vxlan id %(vni)d dstport 4789"
                " local %(local)s nolearning",
                "ip link set vxlan%(vni)d master br%(vni)d addrgenmode none",
                "ip link set vxlan%(vni)d up",
                "ip link add acc%(vni)d type dummy",
                "ip link set acc%(vni)d master br%(vni)d up",
                "bridge fdb add %(mac)s dev acc%(vni)d master static",
            )
        )
    )


def bridge_with_vlans(pe):
    """brs with svd for VNI 300 in VLAN 30, its SVI, and hostbond1 with the host,
    and for the L3VNI 400 in VLAN 40, with its SVI in tenant."""
    run(
        pe,
        "ip link add brs type bridge vlan_filtering 1 vlan_default_pvid 0",
        "ip link set brs up",
        "ip link add svd type vxlan dstport 4790 local 10.0.0.1 nolearning external",
        "ip link set svd master brs addrgenmode none",
        "bridge link set dev svd vlan_tunnel on learning off",
        "bridge vlan add vid 30 dev svd",
        "bridge vlan add vid 30 dev svd tunnel_info id 300",
        "bridge vlan add vid 30 dev brs self",
        "ip link set svd up",
        "ip link add link brs name vlan30 type vlan id 30",
        "ip link set vlan30 up",
        "ip link add hostbond1 type bond mode active-backup",
        "ip link add member1 type dummy",
        "ip link set member1 master hostbond1",
        "ip link set member1 up",
        "ip link set hostbond1 master brs",
        "bridge vlan add vid 30 dev hostbond1 pvid untagged",
        "ip link set hostbond1 up",
        "bridge fdb add %s dev hostbond1 master static vlan 30" % host("pe1", 300),
        "ip link add tenant type vrf table 1000",
        "ip link set tenant up",
        "bridge vlan add vid 40 dev svd",
        "bridge vlan add vid 40 dev svd tunnel_info id 400",
        "bridge vlan add vid 40 dev brs self",
        "ip link add link brs name vlan40 type vlan id 40",
        "ip link set vlan40 master tenant addrgenmode none up",
    )


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("pe1", "pe2")}, request.module.__name__)
    tgen.start_topology()
    bridge_with_device(tgen.gears["pe1"], 100)
    bridge_with_vlans(tgen.gears["pe1"])
    for vni in VNIS:
        bridge_with_device(tgen.gears["pe2"], vni)
    for name in VTEP:
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    for name, local in VTEP.items():
        # the address is the device's, no setting of a name
        run(tgen.gears[name], "ip addr add %s/24 dev %s-eth0" % (local, name))
    yield tgen
    tgen.stop_topology()


def expect(tgen, check, what, count=30):
    "Every daemon runs, and check gets to answer None."

    def checked():
        for name in VTEP:
            assert tgen.gears[name].check_router_running() == "", what
        return check()

    _, result = topotest.run_and_expect(checked, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


def show(router, command):
    return router.vtysh_cmd("show %s json" % command, isjson=True)


def index_of(router, dev):
    return int(router.cmd_raises("cat /sys/class/net/%s/ifindex" % dev))


def host_speaks(pe1, bond):
    """A frame of the host behind the bond: the end and the start of a segment
    take the hosts of the port out of the bridge too, to be learned again."""
    mac = host("pe1", 300)
    rows = json.loads(pe1.cmd_raises("bridge -j fdb show dev %s" % bond))
    if not any(row["mac"] == mac for row in rows):
        run(pe1, "bridge fdb add %s dev %s master static vlan 30" % (mac, bond))


def l3vni(pe1, state, svi, device):
    "None, or what is wrong with the L3VNI 400."
    got = show(pe1, "evpn vni 400")
    wanted = {"state": state, "sviIntf": svi, "vxlanIntf": device}
    has = {key: got.get(key) for key in wanted}
    return None if has == wanted else "VNI 400 at pe1: %s, not %s" % (got, wanted)


def right(tgen, names):
    """A check: pe1 has both VNIs over the devices with these names, and what
    pe1 and pe2 tell each other of them is there."""
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]

    def devices():
        for vni, device, bridge, vlan in (
            (100, names["vxlan"], names["bridge"], 1),
            (300, names["single"], names["vlan-bridge"], 30),
        ):
            got = show(pe1, "evpn vni %d" % vni)
            wanted = {
                "vxlanInterface": device,
                "vxlanIfindex": index_of(pe1, device),
                "bridge": bridge,
                "vlan": vlan,
                "remoteVteps": [VTEP["pe2"]],
            }
            # a bridge without VLANs is its own SVI
            svi = names["svi"] if vni == 300 else bridge
            wanted["sviInterface"] = svi
            wanted["sviIfindex"] = index_of(pe1, svi)
            has = {key: got.get(key) for key in wanted}
            has["remoteVteps"] = [
                v.get("ip") if isinstance(v, dict) else v
                for v in got.get("remoteVteps", [])
            ]
            if has != wanted:
                return "VNI %d at pe1: %s, not %s" % (vni, got, wanted)
        return None

    def told():
        for vni in VNIS:
            for pe, other in ((pe1, "pe2"), (pe2, "pe1")):
                macs = show(pe, "evpn mac vni %d" % vni).get("macs", {})
                own, far = macs.get(host(pe.name, vni)), macs.get(host(other, vni))
                if not own or own.get("type") != "local":
                    return "VNI %d at %s: its host is %s" % (vni, pe.name, own)
                if not far or far.get("type") != "remote":
                    return "VNI %d at %s: the other's host is %s" % (vni, pe.name, far)
                if other == "pe1" and vni == 300:
                    if far.get("remoteEs") != ESI[names["bond"]]:
                        return "VNI 300 at pe2: pe1's host is %s" % far
        local = show(pe1, "evpn mac vni 100")["macs"][host("pe1", 100)]
        if local.get("intf") != names["port"]:
            return "VNI 100 at pe1: its host is %s" % local
        return None

    def kernel():
        for vni, device in ((100, names["vxlan"]), (300, names["single"])):
            rows = json.loads(pe1.cmd_raises("bridge -j fdb show dev %s" % device))
            if not any(
                row["mac"] == host("pe2", vni) and row.get("dst") == VTEP["pe2"]
                for row in rows
            ):
                return "%s has no row of pe2's host: %s" % (device, rows)
        return None

    def segment():
        for name, esi in ESI.items():
            got = show(pe1, "evpn es %s" % esi)
            flags = got.get("flags", []) if isinstance(got, dict) else []
            has = "local" in flags and "operUp" in flags
            if has != (name == names["bond"]):
                return "the segment of %s at pe1: %s" % (name, got)
            got = show(pe2, "bgp l2vpn evpn es %s" % esi)
            vteps = [v["vtep_ip"] for v in got.get("vteps", [])]
            if (VTEP["pe1"] in vteps) != (name == names["bond"]):
                return "the segment of %s at pe2: %s" % (name, got)
        member = show(pe1, "interface member1")["member1"]
        if member.get("masterInterface") != names["bond"]:
            return "member1: %s" % member
        return None

    def domains():
        "The VLANs of brs: the VXLAN device and the bond are in them."
        rows = show(pe1, "evpn access-vlan detail")
        for vlan, vni, members in ((30, 300, [names["bond"]]), (40, None, [])):
            has = [
                (r.get("vxlanIf"), r.get("vni"), [m["ifName"] for m in r["members"]])
                for r in rows
                if r["vlan"] == vlan
            ]
            if has != [(names["single"], vni, members)]:
                return "VLAN %d at pe1: %s" % (vlan, has)
        return l3vni(pe1, "Up", "vlan40", names["single"])

    return lambda: devices() or told() or kernel() or segment() or domains()


def test_at_the_start(tgen):
    "The hosts and the segment are where they belong."
    expect(tgen, right(tgen, NAMES), "at the start", count=90)


@pytest.mark.parametrize("role", NAMES)
def test_renamed(tgen, role):
    "The device of the role is renamed, and renamed back."
    pe1 = tgen.gears["pe1"]
    expect(tgen, right(tgen, NAMES), "before")
    name = NAMES[role]
    other = "hostbond2" if role == "bond" else name + "x"
    names = dict(NAMES, **{role: other})

    def settled(names):
        "The check of the names, the bond has another segment with each of its own."
        check = right(tgen, names)
        if role != "bond":
            return check
        return lambda: host_speaks(pe1, names["bond"]) or check()

    run(pe1, "ip link set dev %s name %s" % (name, other))
    try:
        expect(tgen, settled(names), "renamed")
        if role in ("vlan-bridge", "single"):
            # the SVI finds its VNI by the VLAN of the bridge
            run(pe1, "ip link set vlan40 down")
            expect(tgen, lambda: l3vni(pe1, "Down", "vlan40", names["single"]), "down")
            run(pe1, "ip link set vlan40 up")
            expect(tgen, right(tgen, names), "up again")
    finally:
        # the cases behind this one start with the names they know
        run(pe1, "ip link set dev %s name %s" % (other, name))
    expect(tgen, settled(NAMES), "renamed back")


def test_session_over_a_renamed_device(tgen):
    "The BGP session over pe1-eth0 comes back at once, with the hosts of both."
    pe1 = tgen.gears["pe1"]
    expect(tgen, right(tgen, NAMES), "before")

    def session():
        out = show(pe1, "bgp vrf default neighbors %s" % VTEP["pe2"])
        return out.get(VTEP["pe2"], {})

    def over(dev):
        "The device of the connected route of the session, None without one."
        out = show(pe1, "ip route 10.0.0.0/24").get("10.0.0.0/24", [])
        return out[0]["nexthops"][0].get("interfaceName") if out else None

    was = session()
    run(pe1, "ip link set dev pe1-eth0 name uplink")
    began = time.monotonic()

    def back():
        now = session()
        if over("uplink") != "uplink" or now.get("bgpState") != "Established":
            return "over %s, %s" % (over("uplink"), now.get("bgpState"))
        return None

    topotest.expect_within(back, None, 15, "the session is back", wait=0.1)
    took = time.monotonic() - began
    now = session()
    logger.info(
        "the session after the rename: back after %.2f s, dropped %s times, was %s",
        took,
        now.get("connectionsDropped"),
        was.get("connectionsDropped"),
    )
    expect(tgen, right(tgen, NAMES), "renamed")
    run(pe1, "ip link set dev uplink name pe1-eth0")
    expect(tgen, right(tgen, NAMES), "renamed back")


def two_bonds(tgen, with_host, second):
    """A check: the segments of both names are at pe1, the host is behind the
    one of with_host, and the bonds are in VLAN 30. second is None: it is gone."""
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    there = {name for name in (with_host, second) if name}

    def check():
        host_speaks(pe1, with_host)
        for name, esi in ESI.items():
            got = show(pe1, "evpn es %s" % esi)
            flags = got.get("flags", []) if isinstance(got, dict) else []
            if ("local" in flags and "operUp" in flags) != (name in there):
                return "the segment of %s at pe1: %s" % (name, got)
            got = show(pe2, "bgp l2vpn evpn es %s" % esi)
            vteps = [v["vtep_ip"] for v in got.get("vteps", [])]
            if (VTEP["pe1"] in vteps) != (name in there):
                return "the segment of %s at pe2: %s" % (name, got)
        far = show(pe2, "evpn mac vni 300").get("macs", {}).get(host("pe1", 300), {})
        if far.get("remoteEs") != ESI[with_host]:
            return "VNI 300 at pe2: pe1's host is %s" % far
        for member, name in (("member1", with_host), ("member2", second)):
            got = show(pe1, "interface vrf all").get(member, {})
            if got.get("masterInterface") != name:
                return "%s: %s" % (member, got)
        for row in show(pe1, "evpn access-vlan detail"):
            if row["vlan"] == 30:
                if {m["ifName"] for m in row["members"]} != there:
                    return "VLAN 30 at pe1: %s" % row
        return None

    return check


def test_two_bonds_swap_their_names(tgen):
    "Each has the segment of the name it has, and one is deleted under a new name."
    pe1 = tgen.gears["pe1"]
    expect(tgen, right(tgen, NAMES), "before")
    run(
        pe1,
        "ip link add hostbond2 type bond mode active-backup",
        "ip link add member2 type dummy",
        "ip link set member2 master hostbond2",
        "ip link set member2 up",
        "ip link set hostbond2 master brs",
        "bridge vlan add vid 30 dev hostbond2 pvid untagged",
        "ip link set hostbond2 up",
    )
    expect(tgen, two_bonds(tgen, "hostbond1", "hostbond2"), "made")
    for name, other in (("hostbond1", "hostbond2"), ("hostbond2", "hostbond1")):
        # the bond with the host is name and becomes other
        run(
            pe1,
            "ip link set dev %s name bondtmp" % other,
            "ip link set dev %s name %s" % (name, other),
            "ip link set dev bondtmp name %s" % name,
        )
        expect(tgen, two_bonds(tgen, other, name), "swapped")
    run(
        pe1,
        "ip link set dev hostbond2 name bondtmp",
        "ip link del dev bondtmp",
    )
    expect(tgen, two_bonds(tgen, "hostbond1", None), "deleted")
    run(pe1, "ip link del dev member2")
    expect(tgen, right(tgen, NAMES), "behind it")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
