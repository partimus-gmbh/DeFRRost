#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The virtual MACs of a redundancy-mode vrrp set change while it runs, vrrpd
on both gateways, a dual-stack set, gw1 at priority 150 and gw2 at 100.

- A new MAC per family, by the commit and by the devices, one before the
  other: the MACs change in place or on new macvlans that replace the old
  ones. First on the backup, which stays backup and keeps the master's
  route, then on the master, which gives the role up. The other gateway is
  master at the new MACs, no sample shows two masters nor routes of the old
  and the new MACs, the hosts learn the new ones. The same way back.
- The commit before the devices of the new MACs exist: the set is not bound
  and names the MAC it lacks.
- The two devices of a set with one master become one, and two again.
- The device of a former MAC left behind with an address of the set is named
  in advertise-detail until it is gone.
- The group-id changes and the operator gives the set's macvlans the new
  VRRP MACs in place, the device first or the commit first. On a set that is
  disabled, whose devices are protodown, and on a master. The set elects at
  the new group-id with the new MACs, and back.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen
from lib.topolog import logger

from vrrp_common import (
    GATEWAYS,
    GROUP_ID,
    ROOT,
    SVI,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MODE,
    VrrpCapture,
    add_macvlan,
    addr,
    adver_tx,
    anycast_oper,
    check_remote_mac,
    check_set_state,
    check_vteps,
    device_addrs,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    link_local,
    node_dataplane,
    set_leaf,
    start,
    unique_ip,
    vip,
    vip6,
    vrrp_set,
    vrrpd_status,
)
from irb_edge_common import kernel_neigh, ping
from vrrp_mac_common import (
    MAC_M,
    MAC_N,
    SET_LEAF,
    Layout,
    Setting,
    check_node,
    check_set,
    configure,
    drop_devices,
    make_devices,
    set_admin,
    set_device_mac,
    set_routes,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
NEW_GROUP = 3
M = MAC_M
N = MAC_N
AUTO = Setting(Layout())
CUSTOM = Setting(Layout(M, N), mac4=M, mac6=N)
CUSTOM_NEW = Setting(Layout(M, N, dev4="new4", dev6="new6"), mac4=M, mac6=N)
# the master down interval of an instance at the backup's priority, seconds
MASTER_DOWN = 3 + (256 - PRIORITY["gw2"]) / 256


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane, vrrpd=GATEWAYS)
    for i, h in enumerate(("h1", "h2", "h3")):
        dev = "%s-eth0" % h
        host = tgen.gears[h]
        for knob in ("disable_ipv6=0", "accept_ra=0"):
            host.cmd_raises("sysctl -w net.ipv6.conf.%s.%s" % (dev, knob))
        addr(host, dev, "2001:db8:%d::%d/64" % (VNI, 21 + i))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def in_place(node, first, lay, commit):
    """The devices of lay get its MACs in place and commit() configures them,
    first (device, commit) before the other."""
    if first == "commit":
        commit()
    for dev, mac in lay.devices().items():
        set_device_mac(node, dev, mac)
    if first == "device":
        commit()


#
# tests
#


def test_evpn_convergence():
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    tgen = _tgen()
    for gw in GATEWAYS:
        edit_ok(
            tgen.gears[gw],
            "merge",
            ROOT,
            gateway_services(gw, sets=[vrrp_set({"priority": PRIORITY[gw]})]),
        )
    expect(check_set, tgen, "gw1", Layout(), count=60)


@pytest.mark.parametrize("first", ["device", "commit"])
@pytest.mark.parametrize("state", ["disabled", "master"])
def test_group_id_in_place(state, first):
    """gw1 alone runs the set. The group-id and the MACs of gw1's devices
    change in place, on the disabled set or on the master: gw1 is master at
    the new group-id under the new MACs. The same way back."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    group2 = Layout()
    set_admin(tgen.gears["gw2"], "disable")
    expect(check_set, tgen, "gw1", group2, other="initialize", count=60)

    for vrid in (NEW_GROUP, GROUP_ID):
        lay = Layout(vrid=vrid)
        old = Layout(vrid=GROUP_ID if vrid == NEW_GROUP else NEW_GROUP)
        if state == "disabled":
            set_admin(gw1, "disable")
            expect(check_node, gw1, old, "initialize", count=30)
        in_place(
            gw1,
            first,
            lay,
            lambda vrid=vrid: set_leaf(gw1, VNI, SET_LEAF + "vrrp/group-id", vrid),
        )
        if state == "disabled":
            expect(check_node, gw1, lay, "initialize", count=30)
            set_admin(gw1, "enable")
        expect(
            check_set,
            tgen,
            "gw1",
            lay,
            other="initialize",
            other_lay=group2,
            count=60,
        )

    set_admin(tgen.gears["gw2"], "enable")
    expect(check_set, tgen, "gw1", group2, count=60)


def commit_setting(tgen, gw, setting):
    "The set of gw with setting. No preemption: only a loss moves the role."
    configure(tgen, gw, [setting.set(PRIORITY[gw], preempt=False)])


def change(tgen, gw, old, new, how, first):
    """gw goes from the setting old to new, how (in-place, replaced) its
    devices get the new MACs, first (device, commit) before the other. The
    devices replaced go at the end."""
    node = tgen.gears[gw]

    def devices():
        if how == "in-place":
            for dev, mac in new.lay.devices().items():
                set_device_mac(node, dev, mac)
        else:
            make_devices(node, new.lay)

    if first == "device":
        devices()
    commit_setting(tgen, gw, new)
    if first == "commit":
        devices()
    if how == "replaced":
        drop_devices(node, old.lay.devices())


def check_users(tgen, lay):
    "Every host reaches the set's addresses at the MACs of lay."
    for h in ("h1", "h2", "h3"):
        for fam, a in (("ipv4", vip(VNI)), ("ipv6", vip6(VNI))):
            r = ping(tgen.gears[h], a)
            n = kernel_neigh(tgen.gears[h], "%s-eth0" % h, a) or {}
            if r or n.get("lladdr") != lay.mac[fam]:
                return "%s: %s at %s, expected %s, %s" % (h, a, n, lay.mac[fam], r)
    return None


def watch(tgen, to, count=200):
    """Samples of both gateways' roles in vrrpd and of the set's MACs in each
    one's routes at the spine, until to is master of both families and
    advertises, or count samples. to is read first: the other one still
    master after it is an overlap, not a handover between the two reads."""
    samples = []
    order = sorted(GATEWAYS, key=lambda gw: gw != to)
    for _ in range(count):
        roles = {gw: vrrpd_status(tgen.gears[gw]) for gw in order}
        routes = {
            gw: {m for m, _ in set_routes(tgen.gears["spine"], tgen.gears[gw])}
            for gw in GATEWAYS
        }
        samples.append((roles, routes))
        if set(roles[to].values()) == {"Master"} and len(routes[to]) == 2:
            break
    return samples


def check_samples(samples, old, new):
    """No sample has two masters of a family, and none has a gateway's routes
    of a family at the old and the new MAC."""
    for roles, routes in samples:
        for fam in ("ipv4", "ipv6"):
            assert not all(roles[gw][fam] == "Master" for gw in GATEWAYS), (
                "two masters: %s" % roles
            )
            pair = {old.lay.mac[fam], new.lay.mac[fam]}
            for gw in GATEWAYS:
                assert not pair <= routes[gw], "%s advertises %s" % (gw, routes[gw])


def sources(node):
    "The addresses node's advertisements leave from: the SVI's."
    return [unique_ip(node.name, VNI)] + link_local(node)


def hand_over_gap(tgen, adverts, master, backup):
    """Per family the seconds from master's last advertisement in the role to
    backup's first, and whether master left with priority 0."""
    out = {}
    for fam in ("ipv4", "ipv6"):
        mine = [a for a in adverts if a["family"] == fam]
        left = [a for a in mine if a["src"] in sources(tgen.gears[master])]
        took = [a for a in mine if a["src"] in sources(tgen.gears[backup])]
        said = [a for a in left if a["priority"]]
        assert said and took, "%s: %s" % (fam, mine)
        out[fam] = (
            took[0]["time"] - said[-1]["time"],
            any(a["priority"] == 0 for a in left),
        )
    return out


def check_sent(tgen, before):
    "The master sent an advertisement of each family since before."
    for fam, n in before.items():
        if adver_tx(tgen, fam) <= n:
            return "%s: %d sent since" % (fam, adver_tx(tgen, fam) - n)
    return None


@pytest.mark.parametrize("first", ["device", "commit"])
@pytest.mark.parametrize("how", ["in-place", "replaced"])
def test_new_macs(how, first):
    """The backup gets the new MACs, then the master, which gives the role up
    to the backup. Then the same back, from the new master."""
    tgen = _tgen()
    custom = CUSTOM if how == "in-place" else CUSTOM_NEW
    for gw in GATEWAYS:
        commit_setting(tgen, gw, AUTO)
    if check_set(tgen, "gw1", AUTO.lay):
        # without preemption the role is where the last test left it
        set_admin(tgen.gears["gw2"], "disable")
        expect(check_set, tgen, "gw1", AUTO.lay, other="initialize", count=60)
        set_admin(tgen.gears["gw2"], "enable")
    expect(check_set, tgen, "gw1", AUTO.lay, count=60)
    expect(check_users, tgen, AUTO.lay)

    for master, backup, old, new in (
        ("gw1", "gw2", AUTO, custom),
        ("gw2", "gw1", custom, AUTO),
    ):
        change(tgen, backup, old, new, how, first)
        expect(check_node, tgen.gears[backup], new.lay, "backup", count=60)
        expect(check_node, tgen.gears[master], old.lay, "master")
        # no device of the backup has the old MACs: the master's routes install
        for mac in sorted(old.lay.macs()):
            expect(check_remote_mac, tgen.gears[backup], mac, master)
        expect(check_users, tgen, old.lay)

        cap = VrrpCapture(tgen.gears["h3"], "h3-eth0")
        try:
            # counted once the capture is open: it can take longer than two of them
            before = {fam: adver_tx(tgen, fam) for fam in ("ipv4", "ipv6")}
            expect(check_sent, tgen, before)
            change(tgen, master, old, new, how, first)
            samples = watch(tgen, backup)
            expect(check_set, tgen, backup, new.lay, count=60)
        finally:
            adverts = cap.stop()
        check_samples(samples, old, new)
        for fam, (gap, said) in hand_over_gap(tgen, adverts, master, backup).items():
            logger.info(
                "%s %s first, %s: %s silent for %.2f s, priority 0 %s",
                how,
                first,
                fam,
                master,
                gap,
                "seen" if said else "not seen",
            )
            # a second for the runner on top of the election's own bound
            assert gap <= MASTER_DOWN + 1, "%s: %.2f s" % (fam, gap)
        expect(check_users, tgen, new.lay)


def test_commit_before_the_devices_exist():
    """The backup has no device of the new MACs: the set is in initialize and
    names what it lacks. With the devices it is backup."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    master = (
        "gw1" if check_node(tgen.gears["gw1"], AUTO.lay, "master") is None else "gw2"
    )
    if master == "gw2":
        set_admin(gw2, "disable")
        expect(check_set, tgen, "gw1", AUTO.lay, other="initialize", count=60)
        set_admin(gw2, "enable")
    expect(check_set, tgen, "gw1", AUTO.lay, count=60)
    drop_devices(gw2, AUTO.lay.devices())
    commit_setting(tgen, "gw2", CUSTOM)
    expect(
        check_set_state,
        gw2,
        VNI,
        "no-device",
        "anycast",
        "gw",
        detail="no device with MAC %s is stacked on %s" % (M, SVI),
    )
    make_devices(gw2, CUSTOM.lay)
    expect(check_node, gw2, CUSTOM.lay, "backup", count=60)
    expect(check_node, tgen.gears["gw1"], AUTO.lay, "master")
    commit_setting(tgen, "gw2", AUTO)
    for dev, mac in AUTO.lay.devices().items():
        set_device_mac(gw2, dev, mac)
    expect(check_set, tgen, "gw1", AUTO.lay, count=60)


def check_detail(node, want):
    "advertise-detail of the set is want (None: absent)."
    got = anycast_oper(node, VNI).get("advertise-detail")
    return None if got == want else "%s: %r, expected %r" % (node.name, got, want)


def test_one_device_and_two():
    """A set with advertisement-family ipv6 has two devices, then one for both
    families, then two again, both gateways in one step each. The one device
    stays as the IPv6 one: on the master with the IPv4 address, which the set
    names until it is gone."""
    tgen = _tgen()
    two = Setting(Layout(M, N, over6=True), mac4=M, mac6=N)
    one = Setting(Layout(N, N, over6=True), mac4="ipv6", mac6=N)
    for gw in GATEWAYS:
        for dev, mac in two.lay.devices().items():
            set_device_mac(tgen.gears[gw], dev, mac)
        configure(tgen, gw, [two.set(PRIORITY[gw])])
    expect(check_set, tgen, "gw1", two.lay, count=60)
    expect(check_users, tgen, two.lay)
    for gw in ("gw2", "gw1"):
        configure(tgen, gw, [one.set(PRIORITY[gw])])
        drop_devices(tgen.gears[gw], [VRRP_DEV4])
    expect(check_set, tgen, "gw1", one.lay, count=60)
    expect(check_users, tgen, one.lay)
    for gw in ("gw2", "gw1"):
        add_macvlan(tgen.gears[gw], VRRP_DEV4, SVI, M, mode=VRRP_MODE)
        configure(tgen, gw, [two.set(PRIORITY[gw])])
    # gw1 was master: its shared device keeps the IPv4 address, gw2's has none
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    expect(
        check_detail,
        gw1,
        "%s (%s) has the set's address %s, which is for %s: remove the address"
        % (VRRP_DEV6, N, vip(VNI), M),
        count=60,
    )
    expect(check_detail, gw2, None)
    addr(
        gw1,
        VRRP_DEV6,
        "%s/%d" % (vip(VNI), device_addrs(gw1, VRRP_DEV6)[vip(VNI)]),
        False,
    )
    expect(check_detail, gw1, None)
    expect(check_set, tgen, "gw1", two.lay, count=60)
    expect(check_users, tgen, two.lay)


def test_former_device_left_behind():
    """The master gets new devices and the old ones stay: the set names the
    one that still has an address of the set, until that one is gone. The
    backup, whose old devices have none, names nothing."""
    tgen = _tgen()
    old = Setting(Layout(M, N, over6=True), mac4=M, mac6=N)
    new = Setting(
        Layout("02:aa:00:00:01:03", N, over6=True, dev4="new4"),
        mac4="02:aa:00:00:01:03",
        mac6=N,
    )
    for gw in GATEWAYS:
        for dev, mac in old.lay.devices().items():
            set_device_mac(tgen.gears[gw], dev, mac)
        configure(tgen, gw, [old.set(PRIORITY[gw])])
    expect(check_set, tgen, "gw1", old.lay, count=60)
    for gw in ("gw2", "gw1"):
        add_macvlan(tgen.gears[gw], "new4", SVI, new.lay.mac["ipv4"], mode=VRRP_MODE)
        configure(tgen, gw, [new.set(PRIORITY[gw])])
    expect(check_set, tgen, "gw1", new.lay, count=60)
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    assert vip(VNI) in device_addrs(gw1, VRRP_DEV4)
    expect(
        check_detail,
        gw1,
        "%s (%s) has the set's address %s and is not a device of the set: remove it"
        % (VRRP_DEV4, M, vip(VNI)),
    )
    expect(check_detail, gw2, None)
    # the address goes and comes, then the device
    addr(
        gw1,
        VRRP_DEV4,
        "%s/%d" % (vip(VNI), device_addrs(gw1, VRRP_DEV4)[vip(VNI)]),
        False,
    )
    expect(check_detail, gw1, None)
    addr(gw1, VRRP_DEV4, vip(VNI) + "/32")
    expect(
        check_detail,
        gw1,
        "%s (%s) has the set's address %s and is not a device of the set: remove it"
        % (VRRP_DEV4, M, vip(VNI)),
    )
    drop_devices(gw1, [VRRP_DEV4])
    drop_devices(gw2, [VRRP_DEV4])
    expect(check_detail, gw1, None)
    expect(check_set, tgen, "gw1", new.lay, count=60)
    assert VRRP_DEV6 in new.lay.devices()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
