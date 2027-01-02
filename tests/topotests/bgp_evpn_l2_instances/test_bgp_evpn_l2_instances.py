#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A bridge domain's EVPN instance in zebra follows its entry of the declaration:
another tenant, VNI or domain is another instance, which gets its remote MACs
and VTEPs from bgpd again.

r1 is the router under test, r2 the remote VTEP. Both have a host's MAC as a
static entry in the bridge of each VNI, so each sees the other as a VTEP and
its MAC. r1 has a VXLAN device per VNI, or a single one for all of them.
"""

import json
import os

import pytest

from lib import topotest
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
SERVICES = "/frr-services:services"
L3VPN = "/frr-vrf:vrf[name='RED']/frr-services:l3vpn"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
L3VNI = 4001
MOVING_MAC = "00:00:5e:00:53:aa"
LATE_MAC = "00:00:5e:00:53:bb"
# every show of zebra's EVPN that has a JSON form and names no object
SHOWS = (
    "show evpn",
    "show evpn l2-nh",
    "show evpn es",
    "show evpn es-peer",
    "show evpn es-evi",
    "show evpn access-vlan",
    "show evpn vni",
    "show evpn domain",
    "show evpn device",
    "show evpn vni detail",
    "show evpn vni 101",
    "show evpn rmac vni 4001",
    "show evpn rmac vni all",
    "show evpn next-hops vni 4001",
    "show evpn next-hops svd",
    "show evpn next-hops vni all",
    "show evpn mac vni 101",
    "show evpn mac vni 101 detail",
    "show evpn mac vni all",
    "show evpn mac vni all detail",
    "show evpn mac vni all vtep 10.0.0.2",
    "show evpn mac vni 101 vtep 10.0.0.2",
    "show evpn mac vni all duplicate",
    "show evpn mac vni 101 duplicate",
    "show evpn arp-cache vni 101 duplicate",
    "show evpn arp-cache vni all duplicate",
    "show evpn arp-cache vni 101",
    "show evpn arp-cache vni all",
    "show evpn arp-cache vni all detail",
)


def host_mac(name, vni):
    return "00:00:5e:00:5%s:%02x" % (name[1], vni % 100)


def host_add(router, vni, bridge, vid=None):
    "A port of the bridge with the host's MAC, no traffic."
    port = "host%d" % vni
    router.cmd_raises("ip link add %s type dummy" % port)
    router.cmd_raises("ip link set %s master %s up" % (port, bridge))
    entry = "bridge fdb add %s dev %s master static" % (
        host_mac(router.name, vni),
        port,
    )
    if vid:
        router.cmd_raises("bridge vlan add vid %d dev %s pvid untagged" % (vid, port))
        entry += " vlan %d" % vid
    router.cmd_raises(entry)


def vxlan_add(router, vni):
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set vxlan%d up" % vni)


def vni_add(router, vni, vrf=None, host=True):
    "A VXLAN device for the VNI in a bridge of its own."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    if vrf:
        router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises("ip link set br%d up" % vni)
    if host:
        host_add(router, vni, "br%d" % vni)
    vxlan_add(router, vni)


def svd_add(router):
    "One VLAN-aware bridge and one VXLAN device for every VNI."
    router.cmd_raises("ip link add br0 type bridge vlan_filtering 1 stp_state 0")
    router.cmd_raises("ip link set br0 type bridge mcast_snooping 0")
    router.cmd_raises("ip link set br0 up")
    router.cmd_raises(
        "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
        % LO[router.name]
    )
    router.cmd_raises("ip link set vxlan0 master br0 addrgenmode none")
    router.cmd_raises("bridge link set dev vxlan0 vlan_tunnel on learning off")
    router.cmd_raises("ip link set vxlan0 up")


def svd_vni_add(router, vni, vrf=None, host=True):
    "The VNI on the single device, on a VLAN of its own."
    vid = 40 if vni == L3VNI else vni - 90
    router.cmd_raises("bridge vlan add vid %d dev vxlan0" % vid)
    router.cmd_raises("bridge vlan add vid %d dev br0 self" % vid)
    router.cmd_raises("ip link add link br0 name br%d type vlan id %d" % (vni, vid))
    if vrf:
        router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises("ip link set br%d up" % vni)
    if host:
        host_add(router, vni, "br0", vid)
    router.cmd_raises(
        "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vid, vni)
    )


@pytest.fixture(scope="module", params=["device per VNI", "single device"])
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for router, vrfs in ((r1, ("RED", "BLUE")), (r2, ("RED",))):
        for table, vrf in enumerate(vrfs, 10):
            router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
            router.cmd_raises("ip link set %s up" % vrf)
    for vni in (101, 102, 103, 104):
        vni_add(r2, vni)
    vni_add(r2, L3VNI, "RED", host=False)
    r1.single = request.param == "single device"
    r1.vni_add = svd_vni_add if r1.single else vni_add
    if r1.single:
        svd_add(r1)
    for vni in (101, 102):
        r1.vni_add(r1, vni)
    r1.vni_add(r1, L3VNI, "RED", host=False)
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(fn, *args, count=60, **kwargs):
    "Run fn until it answers None."
    _, result = topotest.run_and_expect(
        lambda: fn(*args, **kwargs), None, count=count, wait=1
    )
    assert result is None, result


def show(router, cmd):
    "The JSON answer of cmd, None where it gives none."
    try:
        return json.loads(router.vtysh_cmd(cmd + " json"))
    except ValueError:
        return None


def check_seen(tgen, vnis):
    """In each of vnis r1 and r2 have each other as a VTEP and the MAC behind
    it, r1 has no other L2VNI."""
    r1 = tgen.gears["r1"]
    held = show(r1, "show evpn vni")
    if held is None:
        return "show evpn vni gave no JSON"
    held = sorted(
        int(v)
        for v, entry in held.items()
        if entry["type"] == "L2" and entry["instance"]
    )
    if held != sorted(vnis):
        return "r1 has the L2VNIs %s, not %s" % (held, sorted(vnis))
    for router, peer in ((r1, "r2"), (tgen.gears["r2"], "r1")):
        for vni in vnis:
            entry = show(router, "show evpn vni %d" % vni) or {}
            vteps = [v["ip"] for v in entry.get("remoteVteps", [])]
            if vteps != [LO[peer]]:
                return "%s: VNI %d has the VTEPs %s" % (router.name, vni, vteps)
            macs = (show(router, "show evpn mac vni %d" % vni) or {}).get("macs", {})
            mac = macs.get(host_mac(peer, vni), {})
            if (mac.get("type"), mac.get("remoteVtep")) != ("remote", LO[peer]):
                return "%s: VNI %d has %s as %s" % (
                    router.name,
                    vni,
                    host_mac(peer, vni),
                    mac,
                )
    return None


def check_l3vni(router, state):
    "RED's L3VNI is Up or Down, or not there with None."
    entry = show(router, "show evpn vni %d" % L3VNI)
    if entry is None:
        return "no JSON"
    got = entry.get("state")
    return None if got == state else "L3VNI %s, not %s" % (got, state)


def vni_counts(router):
    "How often zebra told bgpd of an L2VNI and of an end of one."
    clients = json.loads(router.vtysh_cmd("show zebra client json"))
    for client in clients.get("bgp", []):
        if client.get("asynchronous"):
            vni = client["evpn"]["vni"]
            return vni["add"], vni["delete"]
    return None


def check_counts(router, before, ends, more=0):
    """Since before zebra told bgpd of ends ends or of up to more others, and of
    at least as many VNIs."""
    after = vni_counts(router)
    ended = after[1] - before[1]
    if ends <= ended <= ends + more and after[0] >= before[0] + ended:
        return None
    return "VNIs (told, ended): %s, before %s, %d ends due" % (after, before, ends)


def check_remote_mac(router, vni, mac, there):
    "router has mac as a remote one, or not."
    macs = show(router, "show evpn mac vni %d" % vni)
    if macs is None:
        return "no JSON"
    entry = macs.get("macs", {}).get(mac, {})
    if there == (entry.get("type") == "remote"):
        return None
    return "VNI %d: %s is %s" % (vni, mac, entry)


def expect_followed(tgen, vnis):
    """What r2 tells now reaches r1: check_seen() alone may read what was
    there before a commit."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for vni in vnis:
        entry = "%s dev host%d master static" % (MOVING_MAC, vni)
        r2.cmd_raises("bridge fdb add " + entry)
        expect(check_remote_mac, r1, vni, MOVING_MAC, True)
        r2.cmd_raises("bridge fdb del %s dev host%d master" % (MOVING_MAC, vni))
        expect(check_remote_mac, r1, vni, MOVING_MAC, False)
    expect(check_seen, tgen, vnis)


def bridge_domain(name, vni, vrf=None, domain="dc"):
    entry = {"name": name, "domain": [{"name": domain, "evpn": {"vni": vni}}]}
    if vrf:
        entry["vrf"] = vrf
    return entry


def declare(router, bridge_domains, domain="dc"):
    "One commit: the domain, RED's L3VNI in it and the bridge domains, nothing else."
    services = {
        "domain": [
            {"name": domain, "transport": {"vxlan": {}}, "underlay-vrf": "default"}
        ],
        "vpls": bridge_domains,
    }
    l3vpn = {"domain": [{"name": domain, "evpn": {"l3vni": L3VNI}}]}
    edits_ok(
        router,
        [
            ("replace", L3VPN, {"frr-services:l3vpn": l3vpn}),
            ("replace", SERVICES, {"frr-services:services": services}),
        ],
    )


BD1 = bridge_domain("bd1", 101)
BD2 = bridge_domain("bd2", 102)


def test_start(tgen):
    expect(check_seen, tgen, [101, 102])
    expect(check_l3vni, tgen.gears["r1"], "Up")


def test_declared_before_and_after_the_device(tgen):
    "103 gets its device before its bridge domain, 104 after it."
    r1 = tgen.gears["r1"]
    r1.vni_add(r1, 103)
    more = [bridge_domain("bd3", 103), bridge_domain("bd4", 104)]
    declare(r1, [BD1, BD2] + more)
    expect(check_seen, tgen, [101, 102, 103])
    r1.vni_add(r1, 104)
    expect(check_seen, tgen, [101, 102, 103, 104])
    declare(r1, [BD1, BD2])
    expect(check_seen, tgen, [101, 102])


def test_another_tenant(tgen):
    "bd1 gets the tenant RED, then BLUE, then none, its SVI moves with it."
    r1 = tgen.gears["r1"]
    for vrf in ("RED", "BLUE", None):
        before = vni_counts(r1)
        r1.cmd_raises("ip link set br101 %s" % ("master " + vrf if vrf else "nomaster"))
        declare(r1, [bridge_domain("bd1", 101, vrf), BD2])
        # an SVI that is up in the VRF of another tenant ends the VNI before the commit does
        expect(check_counts, r1, before, 1, 1, count=15)
        expect_followed(tgen, [101, 102])


def test_vnis_exchanged(tgen):
    "bd1 and bd2 exchange their VNIs in one commit, and back."
    r1 = tgen.gears["r1"]
    for vnis in ((102, 101), (101, 102)):
        before = vni_counts(r1)
        declare(r1, [bridge_domain("bd1", vnis[0]), bridge_domain("bd2", vnis[1])])
        expect(check_counts, r1, before, 2, count=15)
        expect_followed(tgen, [101, 102])


def test_domain_renamed_state_is_back(tgen):
    "The domain gets another name: what r1 and r2 have of each other is there after it."
    r1 = tgen.gears["r1"]
    renamed = [bridge_domain("bd%d" % i, 100 + i, None, "dc2") for i in (1, 2)]
    declare(r1, renamed, "dc2")
    expect_followed(tgen, [101, 102])
    expect(check_l3vni, r1, "Up")
    declare(r1, [BD1, BD2])
    expect_followed(tgen, [101, 102])
    expect(check_l3vni, r1, "Up")


def test_domain_renamed_is_another_instance(tgen):
    "Each bridge domain of the renamed domain ends once and starts again."
    r1 = tgen.gears["r1"]
    renamed = [bridge_domain("bd%d" % i, 100 + i, None, "dc2") for i in (1, 2)]
    before = vni_counts(r1)
    try:
        declare(r1, renamed, "dc2")
        expect(check_counts, r1, before, 2, count=15)
    finally:
        declare(r1, [BD1, BD2])


@pytest.mark.parametrize("again", ["another tenant", "the domain renamed"])
def test_host_behind_a_blocked_vlan(tgen, again):
    """bd1 is another instance while the kernel blocks its VLAN on the VXLAN
    device, and a host comes meanwhile: r2 has it once the VLAN forwards."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    if not r1.single:
        pytest.skip("no VLAN of a device per VNI is blocked")
    declare(r1, [BD1, BD2])
    expect(check_seen, tgen, [101, 102])
    host = "%s dev host%d master static vlan %d"
    r1.cmd_raises("bridge vlan set dev vxlan0 vid 11 state blocking")
    expect(check_remote_mac, r2, 101, host_mac("r1", 101), False)
    if again == "another tenant":
        # its SVI too, bgpd publishes no VNI with another tenant than its SVI
        r1.cmd_raises("ip link set br101 master RED")
        declare(r1, [bridge_domain("bd1", 101, "RED"), BD2])
    else:
        renamed = [bridge_domain("bd%d" % i, 100 + i, None, "dc2") for i in (1, 2)]
        declare(r1, renamed, "dc2")
    expect(check_remote_mac, r2, 102, host_mac("r1", 102), True)
    r1.cmd_raises("bridge fdb add " + host % (LATE_MAC, 101, 11))
    # zebra read of the one before once r2 has this one
    r1.cmd_raises("bridge fdb add " + host % (LATE_MAC, 102, 12))
    expect(check_remote_mac, r2, 102, LATE_MAC, True)
    # one look: a MAC that was sent and withdrawn again must not pass
    assert check_remote_mac(r2, 101, LATE_MAC, False) is None
    r1.cmd_raises("bridge vlan set dev vxlan0 vid 11 state forwarding")
    try:
        expect(check_remote_mac, r2, 101, LATE_MAC, True, count=30)
    finally:
        for vni in (101, 102):
            entry = host % (LATE_MAC, vni, vni - 90)
            r1.cmd_raises("bridge fdb del " + entry.replace(" static", ""))
        r1.cmd_raises("ip link set br101 nomaster")
        declare(r1, [BD1, BD2])
    expect(check_remote_mac, r2, 101, LATE_MAC, False)
    expect(check_seen, tgen, [101, 102])


def routes_of_r1(tgen):
    "The EVPN prefixes r2 has from r1."
    routes = show(tgen.gears["r2"], "show bgp l2vpn evpn") or {}
    return sorted(
        "%s %s" % (rd, prefix)
        for rd, prefixes in routes.items()
        if rd.startswith(LO["r1"] + ":")
        for prefix in prefixes
        if prefix.startswith("[")
    )


def test_l2_and_l3_end_in_either_order(tgen):
    """zebra tells bgpd the end of a bridge domain and of the L3VNI: bgpd has
    the same after them, whichever came first."""
    r1 = tgen.gears["r1"]
    if r1.single:
        pytest.skip("the devices are what ends, one per VNI")
    declare(r1, [BD1, BD2])
    expect(check_seen, tgen, [101, 102])
    expect(check_l3vni, r1, "Up")
    left = []

    def gone(vni):
        entry = show(r1, "show evpn vni %d" % vni)
        if vni == L3VNI:
            return check_l3vni(r1, "Down")
        want = {"downReason": "no-vxlan-device", "instance": False}
        return topotest.json_cmp(entry, want)

    for order in ((101, L3VNI), (L3VNI, 101)):
        for vni in order:
            r1.cmd_raises("ip link del vxlan%d" % vni)
            expect(gone, vni)

        def bgpd_ended():
            routes = routes_of_r1(tgen)
            if not routes or any(host_mac("r1", 101) in r for r in routes):
                return "r2 has from r1: %s" % routes
            return None

        expect(bgpd_ended)
        left.append((show(r1, "show bgp l2vpn evpn vni"), routes_of_r1(tgen)))
        for vni in reversed(order):
            vxlan_add(r1, vni)
        expect(check_seen, tgen, [101, 102])
        expect(check_l3vni, r1, "Up")
    assert left[0] == left[1]


def test_shows_while_evpn_is_off(tgen):
    """Without a domain EVPN is off: every show answers, in text and in JSON,
    and names no VNI and no MAC but the VNIs of the kernel that nobody declares,
    the clear is taken. The domain is back and all is as before.
    """
    r1 = tgen.gears["r1"]
    edits_ok(r1, [("delete", L3VPN, None), ("delete", SERVICES, None)])
    expect(check_seen, tgen, [])
    failed = {}
    for cmd in SHOWS:
        # the text says no more than the JSON, and leaves zebra alive
        out = r1.vtysh_cmd(cmd)
        if cmd != "show evpn device" and host_mac("r2", 101) in out:
            failed[cmd] = out
        out = r1.vtysh_cmd(cmd + " json")
        try:
            answer = json.loads(out)
        except ValueError:
            failed[cmd] = "no JSON: %r" % out
            continue
        # the devices are told without EVPN
        if cmd == "show evpn device":
            continue
        if cmd == "show evpn":
            undeclared = {entry["vni"] for entry in answer.pop("undeclaredVnis", [])}
            if not {101, 102} <= undeclared:
                failed["undeclared VNIs"] = sorted(undeclared)
        answer = json.dumps(answer)
        if host_mac("r2", 101) in answer or '"vni": 101' in answer:
            failed[cmd] = answer
    r1.vtysh_cmd("clear evpn dup-addr vni all")
    assert not r1.check_router_running()
    declare(r1, [BD1, BD2])
    expect(check_seen, tgen, [101, 102])
    expect(check_l3vni, r1, "Up")
    assert failed == {}


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
