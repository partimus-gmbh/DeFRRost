#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
VRRP election of a redundancy-mode vrrp set, with vrrpd on both gateways.

vrrpd is a backend of mgmtd for the IRBs of frr-services: a restart of mgmtd
replaces the set with what mgmtd's file holds, a restart of vrrpd takes it
from mgmtd.

gw1 has priority 150, gw2 the default 100: gw1 is master of both
families, gw2 backup, in the set's oper state and in "show vrrp json".
Only the master's devices are out of protodown and only its routes of
the set's MACs reach the spine, static (sticky, sequence 0). The master
role moves with a priority change, with the master's device gone and
back, and with the master's vrrpd stopped and started again. A zebra
restart on the master ends gw1's virtual router with the zebra session
that bound it: gw2 takes over and gw1 comes back by preempt. A set removed
and a device made again under its name while zebra is down leave nothing
of the old binding. At equal priorities one node is master: the one that
was, or the one with the higher source address where both were. The macvlan
mode is read: private and source get no binding. The new memory types return to zero with the set gone.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config_loads_ok, config_subscribers
from lib.topogen import get_topogen

from vrrp_common import (
    FAMILIES,
    GATEWAYS,
    GROUP_ID,
    MODULE,
    ROOT,
    VNI,
    VPLS,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MAC4,
    VRRP_MAC6,
    VLL,
    VRRP_MODE,
    SVI,
    check_master,
    check_role,
    check_standby,
    vrrpd_router,
    add_macvlan,
    addr,
    bd,
    check_held,
    check_mem,
    check_type2,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    holds,
    node_dataplane,
    protodown,
    sample_roles,
    set_leaf,
    start,
    two_masters,
    vip,
    vip6,
    vrrp_oper,
    vrrp_set,
    vrrpd_instance,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

VRF = "/frr-vrf:vrf"
# what vrrpd takes of frr-services and of the vrf list
VRRPD_PATHS = {
    VRF + "/type",
    VRF + "/linux-vrf",
    ROOT + "/vpls/vrf",
    ROOT + "/vpls/irb",
}

PRIORITY = {"gw1": 150, "gw2": 100}
PRIO_PATH = "irb/anycast[name=gw]/vrrp/priority"

MEM_ZEBRA = "frr-services VRRP instance"
MEM_VRRPD = "frr-services vrrp set"


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# what vrrpd holds
#


def vrrpd_services(node):
    "The frr-services part of vrrpd's running configuration, {} without one."
    out = node.vtysh_cmd("show configuration running json vrrpd", isjson=True)
    return out.get(MODULE, {})


def vrrpd_sets(node):
    "{(vpls name, set name): set} of the anycast sets vrrpd holds."
    sets = {}
    for v in vrrpd_services(node).get("vpls", []):
        for a in v.get("irb", {}).get("anycast", []):
            sets[(v["name"], a["name"])] = a
    return sets


def check_vrrpd_set(node, leaf=None, value=None, present=True):
    """vrrpd holds the vrrp set "gw" of VNI 100 (present False: no set of
    VNI 100 at all), its vrrp container with leaf at value if given."""
    a = vrrpd_sets(node).get((bd(VNI), "gw"))
    if not present:
        return None if a is None else "%s: vrrpd still holds %s" % (node.name, a)
    if a is None or a.get("redundancy-mode") != "vrrp":
        return "%s: vrrpd holds no vrrp set: %s" % (node.name, vrrpd_services(node))
    vrrp = a.get("vrrp", {})
    if vrrp.get("group-id") != GROUP_ID:
        return "%s: group-id %s" % (node.name, vrrp)
    if leaf is not None and vrrp.get(leaf) != value:
        return "%s: vrrp %s is %s, expected %s" % (node.name, leaf, vrrp, value)
    return None


def check_backend(node):
    "mgmtd has vrrpd as a backend of its frr-services and vrf list paths."
    subs = config_subscribers(node)
    have = {x for x, names in subs.items() if "vrrpd" in names}
    services = {x for x in have if x.startswith(ROOT) or x.startswith(VRF)}
    if services != VRRPD_PATHS:
        return "%s: vrrpd subscribes %s, expected %s" % (
            node.name,
            sorted(services),
            sorted(VRRPD_PATHS),
        )
    return None


def services(gw):
    "The gateway's services, its vrrp set with the gateway's priority."
    return gateway_services(gw, sets=[vrrp_set({"priority": PRIORITY[gw]})])


#
# vrrpd as a backend of mgmtd
#


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_vrrpd_subscribes_the_irbs():
    """vrrpd is a backend of mgmtd for the IRBs and the vrf leaf of the
    vrf entries, and for no other path of frr-services."""
    tgen = _tgen()
    for gw in GATEWAYS:
        expect(check_backend, tgen.gears[gw])


def test_config():
    "Both gateways take the vrrp set, vrrpd holds it."
    tgen = _tgen()
    for gw in GATEWAYS:
        edit_ok(tgen.gears[gw], "merge", ROOT, services(gw))
    for gw in GATEWAYS:
        expect(check_vrrpd_set, tgen.gears[gw], "priority", PRIORITY[gw])


def test_vrrpd_holds_only_the_irbs():
    """vrrpd holds the vrf entries with their type and Linux VRF, and the
    bridge domains with their tenant and IRBs, nothing else."""
    tgen = _tgen()
    out = tgen.gears["gw1"].vtysh_cmd(
        "show configuration running json vrrpd", isjson=True
    )
    for entry in out.get("frr-vrf:vrf", []):
        assert set(entry) <= {"name", "type", "linux-vrf"}, entry
    svc = out.get(MODULE, {})
    assert set(svc) == {"vpls"}, svc
    for v in svc["vpls"]:
        assert set(v) <= {"name", "vrf", "irb"}, v


RELOAD = "/usr/lib/frr/frr-reload.py"
DIVIDER = "yang-config json"


def running_file(node, change):
    """A file of node's running configuration whose YANG section change(data)
    changed first."""
    out = node.vtysh_cmd("show running-config no-header")
    text, sep, section = out.partition("\n" + DIVIDER + "\n")
    assert sep, "no YANG section in:\n" + out
    data = json.loads(section)
    change(data)
    return topotest.get_file(
        text + "\n" + DIVIDER + "\n" + json.dumps(data, indent=2) + "\n"
    )


def set_priority(data, priority):
    "Every vrrp set of the section data gets priority."
    changed = False
    for v in data[MODULE].get("vpls", []):
        for s in v.get("irb", {}).get("anycast", []):
            if "vrrp" in s:
                s["vrrp"]["priority"] = priority
                changed = True
    assert changed, "no vrrp set in %s" % data


def set_router_id(data, router_id):
    "The BGP of the vrf entry default gets router_id."
    for entry in data["frr-vrf:vrf"]:
        if entry["name"] == "default":
            entry["frr-bgp:bgp"]["router-id"] = router_id
            return
    assert False, "no vrf default in %s" % data


def test_reload_of_vrrpd_names_its_sets():
    """A reload of vrrpd alone is refused, as preview and as reload,
    whatever the file changes: vrrpd takes configuration from mgmtd, and a
    reload replaces mgmtd's share of the file whole. Nothing changes."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    for change in (
        lambda d: set_priority(d, PRIORITY["gw1"] - 10),
        lambda d: set_router_id(d, "10.10.10.99"),
    ):
        fname = running_file(gw1, change)
        try:
            for mode in ("test", "reload"):
                cmd = "%s --%s %s --daemon vrrpd" % (RELOAD, mode, fname)
                status, out, err = gw1.net.cmd_status(cmd, warn=False)
                assert status == 1, (cmd, out, err)
                assert "--daemon vrrpd is refused" in err, (cmd, err)
                assert "without --daemon" in err, (cmd, err)
        finally:
            os.unlink(fname)
        expect(check_vrrpd_set, gw1, "priority", PRIORITY["gw1"])


#
# the election
#


def test_election():
    """gw1 (priority 150) is master of both families, gw2 backup: in the
    oper state and in show vrrp json, gw1's devices up, gw2's held, only
    gw1's routes of the set's MACs at the spine, static."""
    tgen = _tgen()
    expect(check_master, tgen, "gw1", count=60)
    for gw in GATEWAYS:
        a = vrrp_oper(tgen.gears[gw])
        assert a.get("ipv4-version") == 3, a
        assert "state-detail" not in a, a


def test_priority_moves_the_master():
    """gw2 at priority 200 preempts gw1, back at 100 gw1 preempts it
    again."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    set_leaf(gw2, VNI, PRIO_PATH, 200)
    expect(check_master, tgen, "gw2")
    set_leaf(gw2, VNI, PRIO_PATH, PRIORITY["gw2"])
    expect(check_master, tgen, "gw1")


def test_master_device_gone_and_back():
    """The master's IPv4 device goes: its IPv4 instance has no binding
    and reads initialize with the reason, gw2 takes IPv4 over, IPv6 stays
    on gw1. The device made again, gw1 takes IPv4 back."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    gw1.cmd_raises("ip link del %s" % VRRP_DEV4)

    def check():
        oper = vrrp_oper(gw1)
        if oper.get("ipv4-state") != "initialize":
            return "gw1 ipv4-state %s" % oper
        if "no device with MAC %s" % VRRP_MAC4 not in oper.get("state-detail", ""):
            return "gw1 state-detail %s" % oper
        return check_role(gw2, "master", ("ipv4",)) or check_role(
            gw1, "master", ("ipv6",)
        )

    expect(check)
    add_macvlan(gw1, VRRP_DEV4, SVI, VRRP_MAC4, mode=VRRP_MODE)
    addr(gw1, VRRP_DEV4, vip(VNI) + "/32")
    expect(check_master, tgen, "gw1")


def test_master_vrrpd_stopped_and_started():
    """vrrpd stops on the master: zebra drops its states, gw1 stands by
    with "vrrpd is not connected" and its devices held, gw2 becomes
    master. A new vrrpd takes the set from mgmtd and gw1 preempts."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    gw1.net.killRouterDaemons(["vrrpd"])
    expect(check_standby, gw1)
    expect(check_held, gw1)
    expect(check_role, tgen.gears["gw2"], "master")
    error = gw1.net.startRouterDaemons(["vrrpd"], replay_config=False)
    assert error == "", error
    expect(check_master, tgen, "gw1", count=60)


def gw1_back(sample):
    "gw1 is master of both families in vrrpd, gw2 backup."
    return all(sample["gw1"][f] == "Master" for f in FAMILIES) and all(
        sample["gw2"][f] == "Backup" for f in FAMILIES
    )


def test_master_zebra_restart():
    """zebra restarts on the master gw1: gw1's virtual router ends with the
    zebra session that bound it (priority 0), so gw2 is master of both
    families right after. The new zebra binds the set again and gw1 takes
    over by its priority and preempt. One master per family at every
    sample."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    expect(check_master, tgen, "gw1", count=60)
    gw1.net.killRouterDaemons(["zebra"])
    error = gw1.net.startRouterDaemons(["zebra"])
    assert error == "", error
    taken = []

    def back(sample):
        if all(sample["gw2"][f] == "Master" for f in FAMILIES):
            taken.append(sample)
        return bool(taken) and gw1_back(sample)

    # vrrpd may meet the new zebra after the first samples
    samples = sample_roles(tgen, back, count=400)
    assert taken, "gw2 never master of both families after the restart: %s" % (samples)
    assert gw1_back(samples[-1]), "gw1 not master again: %s" % samples[-1]
    assert not two_masters(samples), "two masters: %s" % two_masters(samples)
    expect(check_master, tgen, "gw1", count=60)


def stop_zebra(tgen, gw):
    tgen.gears[gw].net.killRouterDaemons(["zebra"])


def start_zebra(tgen, gw):
    error = tgen.gears[gw].net.startRouterDaemons(["zebra"])
    assert error == "", error


def test_set_removed_while_zebra_down():
    """zebra stopped on gw1, the set removed through mgmtd, zebra started:
    the binding of the old zebra does not keep the set in vrrpd, vrrpd
    holds no set. Back, gw1 is master again."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    stop_zebra(tgen, "gw1")
    try:
        edit_ok(gw1, "remove", VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']")
    finally:
        start_zebra(tgen, "gw1")
    expect(check_mem, gw1, MEM_ZEBRA, 0)
    expect(check_mem, gw1, MEM_VRRPD, 0, daemon="vrrpd")
    assert vrrpd_router(gw1) is None, vrrpd_router(gw1)
    expect(check_role, tgen.gears["gw2"], "master")
    edit_ok(gw1, "merge", ROOT, services("gw1"))
    expect(check_master, tgen, "gw1", count=60)


PLACEHOLDER = "vrhold"


def ifindex(node, dev):
    return json.loads(node.cmd_raises("ip -j link show dev %s" % dev))[0]["ifindex"]


def test_device_replaced_while_zebra_down():
    """zebra stopped on the master gw1, its IPv4 device deleted and made
    again under its name: the new zebra binds the instance to the new
    device and vrrpd makes the virtual router anew on it. gw1 sends from
    the new device and is master again, gw2 backup."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    expect(check_master, tgen, "gw1", count=60)
    old = ifindex(gw1, VRRP_DEV4)
    stop_zebra(tgen, "gw1")
    try:
        gw1.cmd_raises("ip link del %s" % VRRP_DEV4)
        # the kernel may give a new device the index just freed
        gw1.cmd_raises("ip link add %s type dummy" % PLACEHOLDER)
        add_macvlan(gw1, VRRP_DEV4, SVI, VRRP_MAC4, mode=VRRP_MODE)
        addr(gw1, VRRP_DEV4, vip(VNI) + "/32")
        gw1.cmd_raises("ip link del %s" % PLACEHOLDER)
    finally:
        start_zebra(tgen, "gw1")
    assert ifindex(gw1, VRRP_DEV4) != old, "%s keeps index %d" % (VRRP_DEV4, old)
    expect(check_master, tgen, "gw1", count=60)
    holds(check_master, tgen, "gw1", seconds=5)


def test_devices_appear_after_the_config():
    """The set configured on gw1 before its macvlans exist: both instances
    read initialize, no device with the VRRP MAC. The devices made, gw1 is
    master."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    edit_ok(gw1, "remove", VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']")
    expect(check_vrrpd_set, gw1, present=False)
    gw1.cmd_raises("ip link del %s" % VRRP_DEV4)
    gw1.cmd_raises("ip link del %s" % VRRP_DEV6)
    edit_ok(gw1, "merge", ROOT, services("gw1"))

    def check():
        oper = vrrp_oper(gw1)
        for fam in ("ipv4", "ipv6"):
            if oper.get("%s-state" % fam) != "initialize":
                return "gw1: %s" % oper
        if "no device with MAC" not in oper.get("state-detail", ""):
            return "gw1 state-detail %s" % oper
        return check_role(tgen.gears["gw2"], "master")

    expect(check)
    add_macvlan(gw1, VRRP_DEV4, SVI, VRRP_MAC4, mode=VRRP_MODE)
    addr(gw1, VRRP_DEV4, vip(VNI) + "/32")
    add_macvlan(gw1, VRRP_DEV6, SVI, VRRP_MAC6, mode=VRRP_MODE)
    addr(gw1, VRRP_DEV6, VLL + "/64")
    addr(gw1, VRRP_DEV6, vip6(VNI) + "/128")
    expect(check_master, tgen, "gw1", count=60)


@pytest.mark.parametrize("mode", ["private", "source"])
def test_macvlan_mode_without_binding(mode):
    """The master's IPv4 macvlan in mode private or source gets no
    binding: gw1's IPv4 instance reads initialize with the device and the
    mode in state-detail, gw1 advertises nothing for the IPv4 VRRP MAC
    and gw2 takes IPv4 over. Back in mode bridge, gw1 is master again."""
    tgen = _tgen()
    gw1, gw2, spine = tgen.gears["gw1"], tgen.gears["gw2"], tgen.gears["spine"]
    gw1.cmd_raises("ip link set %s type macvlan mode %s" % (VRRP_DEV4, mode))
    detail = (
        "%s is a macvlan in mode %s, %s cannot receive the master's advertisements"
        % (
            VRRP_DEV4,
            mode,
            SVI,
        )
    )

    def check():
        oper = vrrp_oper(gw1)
        if oper.get("ipv4-state") != "initialize" or oper.get("state-detail") != detail:
            return "gw1: %s" % oper
        r = check_held(gw1, devs=(VRRP_DEV4,))
        if r:
            return r
        r = check_type2(spine, gw1, VNI, absent=[(VRRP_MAC4, vip(VNI))])
        if r:
            return r
        return check_role(gw2, "master", ("ipv4",))

    try:
        expect(check)
    finally:
        gw1.cmd_raises("ip link set %s type macvlan mode %s" % (VRRP_DEV4, VRRP_MODE))
    expect(check_master, tgen, "gw1", count=60)


def test_running_config_has_no_line_of_the_set():
    "The set is in the YANG section of mgmtd's running-config, in no line."
    tgen = _tgen()
    out = tgen.gears["gw1"].vtysh_cmd("show running-config no-header")
    text, _, _ = out.partition("\n" + DIVIDER + "\n")
    assert "vrrp" not in text, text


@pytest.mark.parametrize("split", [False, True], ids=["together", "split"])
def test_equal_priorities_elect_one_master(split):
    """Both gateways at priority 100: one master per family, which the other
    one hears. Neither hears the other for a while (split) and both are
    master: once they do, the lower source address gives the role up."""
    tgen = _tgen()
    gws = [tgen.gears[gw] for gw in GATEWAYS]
    set_leaf(gws[0], VNI, PRIO_PATH, PRIORITY["gw2"])

    def one_master():
        for fam in FAMILIES:
            got = {gw.name: vrrpd_instance(gw, fam) for gw in gws}
            roles = sorted(inst.get("status", "") for inst in got.values())
            if roles != ["Backup", "Master"]:
                return "%s: roles %s" % (fam, roles)
            for name, inst in got.items():
                if inst["status"] == "Backup" and not inst["stats"]["adverRx"]:
                    return "%s: the %s backup has heard no master" % (name, fam)
        return None

    try:
        if split:
            for gw in gws:
                gw.cmd_raises("tc qdisc add dev vxlan0 clsact")
                for proto, pref, match in (
                    ("ip", 8, "ip protocol 112"),
                    ("ipv6", 9, "ip6 protocol 112"),
                ):
                    gw.cmd_raises(
                        "tc filter add dev vxlan0 ingress protocol %s pref %d"
                        " u32 match %s 0xff action drop" % (proto, pref, match)
                    )
            try:
                for gw in gws:
                    expect(check_role, gw, "master", count=20)
            finally:
                for gw in gws:
                    gw.cmd_raises("tc qdisc del dev vxlan0 clsact")
        expect(one_master, count=20)
        holds(one_master, seconds=6)
        winner = [gw.name for gw in gws if check_role(gw, "master") is None]
        # a master of equal priority is not preempted, of two masters the one
        # with the higher address on its SVI stays
        assert winner == (["gw2"] if split else ["gw1"]), winner
    finally:
        set_leaf(gws[0], VNI, PRIO_PATH, PRIORITY["gw1"])
    expect(check_master, tgen, "gw1", count=60)


def check_released(node, devs=(VRRP_DEV4, VRRP_DEV6)):
    "No device of the set has the reason of zebra's services engine."
    for dev in devs:
        _, _, reason = protodown(node, dev)
        if "services" in (reason or ""):
            return "%s %s: reasons %s, expected none of the set's" % (
                node.name,
                dev,
                reason,
            )
    return None


def test_memory_returns_to_zero():
    """The set gone from gw1: no VRRP instance in zebra, no set in vrrpd,
    its devices released. Back, gw1 is master again."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    edit_ok(gw1, "remove", VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']")
    expect(check_mem, gw1, MEM_ZEBRA, 0)
    expect(check_mem, gw1, MEM_VRRPD, 0, daemon="vrrpd")
    expect(check_released, gw1)
    edit_ok(gw1, "merge", ROOT, services("gw1"))
    expect(check_master, tgen, "gw1", count=60)


def test_mgmtd_restart_takes_the_set_away():
    """mgmtd restarts with the start file, which does not have the set:
    vrrpd drops it. A merge brings the set back. bgpd in model mode ends with
    its mgmtd and starts with the new one."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    gw1.net.killRouterDaemons(["mgmtd"])
    gw1.net.killRouterDaemons(["bgpd"])
    error = gw1.net.startRouterDaemons(["mgmtd", "bgpd"])
    assert error == "", error
    config_loads_ok(gw1)
    expect(check_backend, gw1)
    expect(check_vrrpd_set, gw1, present=False)
    edit_ok(gw1, "merge", ROOT, services("gw1"))
    expect(check_vrrpd_set, gw1)


def test_vrrpd_restart_takes_the_set_from_mgmtd():
    "A new vrrpd takes the set from mgmtd, without a load of a file."
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    gw1.net.killRouterDaemons(["vrrpd"])
    error = gw1.net.startRouterDaemons(["vrrpd"], replay_config=False)
    assert error == "", error
    expect(check_backend, gw1)
    expect(check_vrrpd_set, gw1)


@pytest.mark.parametrize(
    "order",
    [
        ("zebra", "bgpd", "vrrpd"),
        ("bgpd", "zebra", "vrrpd"),
        ("vrrpd", "zebra", "bgpd"),
    ],
    ids=["zebra-first", "bgpd-first", "vrrpd-first"],
)
def test_start_order(order):
    """zebra, bgpd and vrrpd stop on the master and start one by one in
    order, mgmtd running: gw2 takes over meanwhile, gw1 ends as master."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    gw1.net.killRouterDaemons(["vrrpd", "bgpd", "zebra"])
    expect(check_role, tgen.gears["gw2"], "master")
    for daemon in order:
        error = gw1.net.startRouterDaemons([daemon], replay_config=False)
        assert error == "", "starting %s: %s" % (daemon, error)
    expect(check_master, tgen, "gw1", count=90)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
