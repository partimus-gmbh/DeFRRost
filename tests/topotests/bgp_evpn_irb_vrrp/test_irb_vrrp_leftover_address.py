#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The addresses zebra put on a device of a vrrp set, after the set no longer
has them there, on the master gw1 and on the backup gw2.

- A set with one MAC for both families gets a second one: the addresses of
  the family that moves leave the device that stays. It stays as the device of
  IPv6, as the device of IPv4, or as the carrier of a set without IPv6
  addresses.
- One MAC again: all addresses are on the one device.
- An address removed from the configuration of the set leaves its device.
- An address the operator put on such a device stays.
- A second tenant has the same gateway address on a device of its own: what
  happens to the first tenant's set takes nothing off it.
- The bridge domain of the serving node loses its SVI: no device has an address
  of the set.
- The set gets another MAC before a device with it exists: the device with the
  old MAC, which is no set's any more, has no address of the set.
- Two addresses change places: each one is on its new device alone.
- The kernel refuses to take the address off the old device: the new one does
  not get it before, and the set names the refusal.
- The same while the SVI, with the devices that are on it, goes to another bridge
  domain, over one without a set, and back.
- Somebody puts an address of the set on the set's other device, on the master
  and on the backup, or with a second length on the device it is to leave: zebra
  takes it off.
- An address of the set is in the interface configuration of one of its devices: the
  set decides whether it is there, and the two do not take turns.
- Such an address leaves the interface configuration while the set serves with it: it
  stays without a gap, and goes with the set.
- A second set of the bridge domain, all-active or external-vrrp: its address on the
  vrrp set's device stays, and so does the vrrp set's on its device.
- The set gets a second MAC while zebra and vrrpd do not run: zebra finds the
  address on the device that is not for it any more and takes it off.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import config
from lib.topogen import get_topogen
from lib.topolog import logger

from vrrp_common import (
    GATEWAYS,
    ROOT,
    ROUTED_VNI,
    SVI,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MODE,
    add_macvlan,
    add_svi,
    anycast_oper,
    check_vteps,
    device_addrs,
    edit_ok,
    expect,
    fault_library,
    gateway_dataplane,
    holds,
    irb_routed,
    irb_vrrp,
    node_dataplane,
    protodown,
    services,
    start,
    vip,
    vip6,
    vpls,
    vrrp_set,
    vrrpd_instance,
)
from irb_edge_common import keep_bgp, vni_map
from vrrp_group_common import arp_replies
from vrrp_mac_common import (
    ADDRS,
    MAC_M,
    MAC_N,
    Layout,
    Setting,
    check_node,
    check_set,
    configure,
    set_device_mac,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
BOTH = ("ipv4", "ipv6")
OPERATOR_IP = "10.0.%d.77" % VNI
# a MAC no device has at first
MAC_NEW = "02:aa:00:00:01:03"
# the bridge domain of the second tenant: vrf entry T11, Linux VRF t11
OTHER_VNI = 101
OTHER_SVI = "vlan%d" % OTHER_VNI
OTHER_DEV = "other4"
OTHER_MAC = "02:aa:00:00:01:04"
# the kernel refuses zebra's request to take an address off while FAULT exists: it
# names a device that there is not
FAULT = "/tmp/no_address_delete"
FAULT_C = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
	static ssize_t (*next)(int, const struct msghdr *, int);
	const struct sockaddr *to = msg->msg_name;
	struct nlmsghdr *h;
	int len;

	if (!next)
		next = dlsym(RTLD_NEXT, "sendmsg");
	if (to && to->sa_family == AF_NETLINK && msg->msg_iovlen && !access("%s", F_OK)) {
		h = msg->msg_iov[0].iov_base;
		len = msg->msg_iov[0].iov_len;
		for (; NLMSG_OK(h, len); h = NLMSG_NEXT(h, len))
			if (h->nlmsg_type == RTM_DELADDR)
				((struct ifaddrmsg *)NLMSG_DATA(h))->ifa_index = 0x7ffffff0;
	}
	return next(fd, msg, flags);
}
"""
EX_ID = 20
EX_MAC = "00:00:5e:00:01:%02x" % EX_ID
EX_DEV = "ex%d" % VNI
EX_IP = "10.0.%d.4" % VNI
EXTRA = {"ipv4": "10.0.%d.88" % VNI, "ipv6": "2001:db8:%d::88" % VNI}


def one(families=BOTH):
    "One MAC and one device, VRRP_DEV6, for both families."
    return Setting(Layout(MAC_N, MAC_N, families, over6=True), mac4="ipv6", mac6=MAC_N)


def two(stays, families=BOTH):
    "VRRP_DEV6 stays the device of one family, the other one has VRRP_DEV4."
    if stays == "ipv6":
        lay = Layout(MAC_M, MAC_N, families, over6=True)
    else:
        lay = Layout(MAC_N, MAC_M, families, over6=True, dev4=VRRP_DEV6, dev6=VRRP_DEV4)
    return Setting(lay, mac4=lay.mac["ipv4"], mac6=lay.mac["ipv6"])


# the case: the setting with one MAC, the one with two, the family that moves
SPLITS = {
    "ipv4-moves": (one(), two("ipv6"), "ipv4"),
    "ipv6-moves": (one(), two("ipv4"), "ipv6"),
    "carrier": (one(("ipv4",)), two("ipv6", ("ipv4",)), "ipv4"),
}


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
    "The topology. Each test sets up its own state: one that failed skips no other."
    return get_topogen()


def begin(tgen, setting):
    "Both gateways have the set new, on devices without addresses."
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        configure(tgen, gw, [])
        for dev, mac in ((VRRP_DEV4, MAC_M), (VRRP_DEV6, MAC_N)):
            node.cmd_raises("ip addr flush dev %s" % dev)
            set_device_mac(node, dev, mac)
    for gw in GATEWAYS:
        configure(tgen, gw, [setting.set(PRIORITY[gw])])
    expect(check_set, tgen, "gw1", setting.lay, count=60)


def check_gone(node, dev, addrs):
    "None of addrs is on dev."
    left = sorted(set(addrs) & set(device_addrs(node, dev)))
    if left:
        return "%s %s: still has %s" % (node.name, dev, left)
    return None


def check_there(node, lay, family):
    "node is master of family with its addresses on the device of family."
    have = device_addrs(node, lay.dev[family])
    missing = set(ADDRS[family]) - set(have)
    return (
        "%s: %s lacks %s" % (node.name, lay.dev[family], missing) if missing else None
    )


def test_evpn_convergence():
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


@pytest.mark.parametrize("case", list(SPLITS))
def test_split_on_the_backup(case):
    "The backup has no address of the set on any device, before and after."
    tgen = _tgen()
    single, double, family = SPLITS[case]
    begin(tgen, single)
    gw2 = tgen.gears["gw2"]
    configure(tgen, "gw2", [double.set(PRIORITY["gw2"])])
    expect(check_node, gw2, double.lay, "backup", count=60)
    holds(lambda: check_gone(gw2, VRRP_DEV6, ADDRS[family]), seconds=3)


@pytest.mark.parametrize("case", list(SPLITS))
def test_split_on_the_master(case):
    """The master serves with two devices, the one that stays has the
    addresses of its own family only, and a host learns one MAC for the IPv4
    address."""
    tgen = _tgen()
    single, double, family = SPLITS[case]
    begin(tgen, single)
    gw1 = tgen.gears["gw1"]
    for gw in ("gw2", "gw1"):
        configure(tgen, gw, [double.set(PRIORITY[gw])])
    expect(check_there, gw1, double.lay, family, count=60)
    logger.info(
        "h1: replies for %s from %s, expected %s",
        ADDRS["ipv4"][0],
        arp_replies(tgen.gears["h1"], ADDRS["ipv4"][0]),
        double.lay.mac["ipv4"],
    )
    expect(check_gone, gw1, VRRP_DEV6, ADDRS[family], count=10)
    expect(check_set, tgen, "gw1", double.lay, count=60)
    replies = set(arp_replies(tgen.gears["h1"], ADDRS["ipv4"][0]))
    assert replies == {double.lay.mac["ipv4"]}, "h1: replies from %s" % replies


def test_two_become_one():
    "The addresses of both families are on the one device."
    tgen = _tgen()
    begin(tgen, two("ipv6"))
    for gw in ("gw2", "gw1"):
        configure(tgen, gw, [one().set(PRIORITY[gw])])
    expect(check_set, tgen, "gw1", one().lay, count=60)


@pytest.mark.parametrize("family", BOTH)
def test_address_removed_from_the_set(family):
    """The set has one more address and loses it: the address leaves the device
    of the master, which serves the others."""
    tgen = _tgen()
    setting = two("ipv6")
    gw1, h1 = tgen.gears["gw1"], tgen.gears["h1"]
    begin(tgen, setting)
    dev = setting.lay.dev[family]
    extra = EXTRA[family]
    for gw in GATEWAYS:
        s = setting.set(PRIORITY[gw])
        if family == "ipv4":
            s["ipv4"] = s["ipv4"] + [extra]
        else:
            s["ipv6"] = {
                "link-local": s["ipv6"]["link-local"],
                "address": [vip6(VNI), extra],
            }
        configure(tgen, gw, [s])
    expect(
        lambda: None if extra in device_addrs(gw1, dev) else "gw1: no %s" % extra,
        count=60,
    )
    for gw in ("gw2", "gw1"):
        configure(tgen, gw, [setting.set(PRIORITY[gw])])
    expect(check_set, tgen, "gw1", setting.lay, count=60)
    if family == "ipv4":
        logger.info("h1: replies for %s from %s", extra, arp_replies(h1, extra))
    expect(check_gone, gw1, dev, [extra], count=10)


def test_address_of_the_operator_stays():
    "An address the set never had is not zebra's, also when a family moves."
    tgen = _tgen()
    begin(tgen, one())
    gw1 = tgen.gears["gw1"]
    gw1.cmd_raises("ip addr add %s/32 dev %s" % (OPERATOR_IP, VRRP_DEV6))
    double = two("ipv6")
    for gw in ("gw2", "gw1"):
        configure(tgen, gw, [double.set(PRIORITY[gw])])
    expect(check_there, gw1, double.lay, "ipv4", count=60)
    holds(
        lambda: None
        if OPERATOR_IP in device_addrs(gw1, VRRP_DEV6)
        else "gw1: %s is gone" % OPERATOR_IP,
        seconds=5,
    )


def other_tenant(node):
    """The tenant T11 on node: its VRF, and a bridge domain whose SVI and macvlan
    are its own, with the subnet of the first tenant's."""
    for cmd in (
        "ip link add t11 type vrf table 11",
        "ip link set t11 up",
        "bridge vlan add vid %d dev bridge self" % OTHER_VNI,
    ):
        node.cmd_raises(cmd)
    vni_map(node, OTHER_VNI)
    add_svi(node, OTHER_VNI, "02:be:ef:00:0b:%02x" % OTHER_VNI, vrf="t11")
    node.cmd_raises("ip addr add 10.0.%d.11/24 dev %s" % (VNI, OTHER_SVI))
    add_macvlan(node, OTHER_DEV, OTHER_SVI, OTHER_MAC, mode=VRRP_MODE)
    node.cmd_raises("ip link set %s master t11" % OTHER_DEV)
    edit_ok(
        node,
        "merge",
        "/frr-vrf:vrf[name='T11']",
        {"frr-vrf:vrf": [{"name": "T11", "type": "tenant", "linux-vrf": "t11"}]},
    )


def no_other_tenant(tgen, node):
    configure(tgen, node.name, [])
    node.cmd("ip link del dev %s" % OTHER_SVI)
    vni_map(node, OTHER_VNI, add=False)
    node.cmd("ip link del dev t11")
    edit_ok(node, "delete", "/frr-vrf:vrf[name='T11']")


def configure_both(node, setting, priority):
    "Both tenants' bridge domains in one commit, the first one's set by setting."
    sets = [setting.set(priority)]
    other = vrrp_set(
        {"group-id": 7, "priority": 150, "ipv4": {"mac": OTHER_MAC}}, v6=False
    )
    second = dict(
        vpls(OTHER_VNI, irb_vrrp(node.name, sets=[other])),
        vrf="T11",
    )
    del second["irb"]["unique"]["ipv6"]
    edit_ok(
        node,
        "replace",
        ROOT,
        keep_bgp(
            node,
            services(
                vpls(VNI, irb_vrrp(node.name, sets=sets)),
                vpls(ROUTED_VNI, irb_routed(node.name)),
                second,
            ),
        ),
    )


def check_other_serves(node):
    "The second tenant's set is master, its device is up with its address."
    have = device_addrs(node, OTHER_DEV)
    kernel = protodown(node, OTHER_DEV)[0]
    state = anycast_oper(node, OTHER_VNI)
    if vip(VNI) in have and not kernel:
        return None
    return "%s %s: %s, protodown %s, the set %s" % (
        node.name,
        OTHER_DEV,
        have,
        kernel,
        state,
    )


@pytest.mark.parametrize("case", list(SPLITS))
def test_same_address_in_two_tenants(case):
    """The sets of two tenants have the same IPv4 address, gw1 is master of both.
    The first one splits its MACs, goes back to one, and loses its set: at no
    moment is the second one's device down or without the address."""
    tgen = _tgen()
    single, double, family = SPLITS[case]
    begin(tgen, single)
    gw1 = tgen.gears["gw1"]
    other_tenant(gw1)
    try:
        configure_both(gw1, single, PRIORITY["gw1"])
        expect(check_other_serves, gw1, count=60)
        expect(check_there, gw1, single.lay, family, count=60)
        for setting in (double, single):
            configure_both(gw1, setting, PRIORITY["gw1"])
            holds(lambda: check_other_serves(gw1), seconds=5)
            expect(check_there, gw1, setting.lay, family, count=60)
            holds(lambda: check_other_serves(gw1), seconds=3)
        assert check_gone(gw1, OTHER_DEV, ADDRS["ipv6"]) is None
    finally:
        no_other_tenant(tgen, gw1)


def test_serving_node_loses_its_svi():
    """VNI 100 is on no VLAN of gw1, which was master: the bridge domain has no
    SVI. Both devices lose the addresses of the set, the other gateway serves."""
    tgen = _tgen()
    setting = two("ipv6")
    begin(tgen, setting)
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    everything = ADDRS["ipv4"] + ADDRS["ipv6"]

    def check_none():
        return check_gone(gw1, VRRP_DEV4, everything) or check_gone(
            gw1, VRRP_DEV6, everything
        )

    vni_map(gw1, VNI, add=False)
    try:
        expect(check_none, count=20)
        holds(check_none, seconds=5)
        for family in BOTH:
            expect(check_there, gw2, setting.lay, family, count=60)
        holds(check_none, seconds=3)
    finally:
        vni_map(gw1, VNI)
    expect(check_set, tgen, "gw1", setting.lay, count=60)


def test_new_mac_before_its_device():
    """The set of both gateways gets another MAC. gw2 has a device with it, gw1,
    the master, has none yet: gw2 serves, and gw1's device with the old MAC, no
    set's now, has no address of the set. Then gw1 gets its new device."""
    tgen = _tgen()
    begin(tgen, one())
    gw1, gw2, h1 = (tgen.gears[n] for n in ("gw1", "gw2", "h1"))
    new = Setting(
        Layout(MAC_NEW, MAC_NEW, BOTH, over6=True, dev6="new6"),
        mac4="ipv6",
        mac6=MAC_NEW,
    )
    add_macvlan(gw2, "new6", SVI, MAC_NEW, mode=VRRP_MODE)
    try:
        for gw in ("gw2", "gw1"):
            configure(tgen, gw, [new.set(PRIORITY[gw])])
        expect(check_node, gw2, new.lay, "master", count=60)
        logger.info(
            "gw1 %s: %s, protodown %s, h1: replies for %s from %s",
            VRRP_DEV6,
            device_addrs(gw1, VRRP_DEV6),
            protodown(gw1, VRRP_DEV6),
            vip(VNI),
            arp_replies(h1, vip(VNI)),
        )
        expect(check_gone, gw1, VRRP_DEV6, ADDRS["ipv4"] + ADDRS["ipv6"], count=10)
        replies = set(arp_replies(h1, vip(VNI)))
        assert replies == {MAC_NEW}, "h1: replies from %s" % replies

        add_macvlan(gw1, "new6", SVI, MAC_NEW, mode=VRRP_MODE)
        expect(check_set, tgen, "gw1", new.lay, count=60)
        assert check_gone(gw1, VRRP_DEV6, ADDRS["ipv4"] + ADDRS["ipv6"]) is None
    finally:
        for node in (gw1, gw2):
            configure(tgen, node.name, [])
            node.cmd("ip link del dev new6")


def test_two_macs_change_places():
    "The addresses of each family are on the device that had the other's."
    tgen = _tgen()
    begin(tgen, two("ipv6"))
    for gw in ("gw2", "gw1"):
        configure(tgen, gw, [two("ipv4").set(PRIORITY[gw])])
    expect(check_set, tgen, "gw1", two("ipv4").lay, count=60)


@pytest.mark.parametrize("gw", GATEWAYS)
@pytest.mark.parametrize("family", BOTH)
def test_address_put_on_the_other_device(family, gw):
    """The set's address of family is put on the set's device of the other family,
    by hand: it goes within seconds, and the one that is in its place stays."""
    tgen = _tgen()
    setting = two("ipv6")
    begin(tgen, setting)
    node = tgen.gears[gw]
    other = setting.lay.dev["ipv6" if family == "ipv4" else "ipv4"]
    for ip in ADDRS[family]:
        node.cmd_raises("ip addr add %s dev %s" % (ip, other))
    topotest.expect_within(
        lambda: check_gone(node, other, ADDRS[family]), None, 10, "the address goes"
    )
    expect(check_set, tgen, "gw1", setting.lay, count=60)


class AddressWatch:
    """What the kernel says of its addresses on a device: how often one came and went.
    A list read now and then does not see an address that is there for a moment."""

    def __init__(self, node, dev):
        self.dev = dev
        self.path = os.path.join(node.gearlogdir, "addresses-%s.txt" % dev)
        self.log = open(self.path, "w", encoding="utf-8")
        self.proc = node.popen(
            ["ip", "-o", "monitor", "address", "dev", dev], stdout=self.log
        )

    def came(self, ip):
        with open(self.path, encoding="utf-8") as log:
            return sum(
                " %s/" % ip in line and not line.startswith("Deleted") for line in log
            )

    def went(self, ip):
        with open(self.path, encoding="utf-8") as log:
            return sum(
                " %s/" % ip in line and line.startswith("Deleted") for line in log
            )

    def end(self):
        self.proc.terminate()
        self.proc.wait()
        self.log.close()


@pytest.mark.parametrize("gw", GATEWAYS)
@pytest.mark.parametrize("family", BOTH)
@pytest.mark.parametrize("place", ("other", "own"))
def test_address_configured_on_a_device(place, family, gw):
    """The set's address of family is in the interface configuration too, of the set's
    device of the other family or of its own one. The set alone decides whether it is
    there: the configuration brings it once at most, also when messages about the
    device come. Without the set the address is there as configured."""
    tgen = _tgen()
    setting = two("ipv6")
    begin(tgen, setting)
    expect(check_set, tgen, "gw1", setting.lay, count=60)
    node = tgen.gears[gw]
    other = "ipv6" if family == "ipv4" else "ipv4"
    dev = setting.lay.dev[other if place == "other" else family]
    ip = ADDRS[family][0]
    line = "%s address %s/%d" % (
        "ip" if family == "ipv4" else "ipv6",
        ip,
        32 if family == "ipv4" else 128,
    )
    watch = AddressWatch(node, dev)

    def is_there(there):
        found = ip in device_addrs(node, dev)
        if found != there:
            return "%s %s: %s is there: %s" % (gw, dev, ip, found)
        return None

    def rests():
        came = watch.came(ip)
        return "%s %s: %s came %d times" % (gw, dev, ip, came) if came > 1 else None

    def comes():
        "A message about the device is what makes zebra ask again."
        node.cmd_raises("ip link set dev %s alias without" % dev)
        return is_there(True)

    try:
        config(node, "configure terminal\ninterface %s\n%s\n" % (dev, line))
        holds(rests, seconds=5)
        for i in range(10):
            node.cmd_raises("ip link set dev %s alias message%d" % (dev, i))
            holds(rests, seconds=1)
        topotest.expect_within(
            lambda: is_there(place == "own" and gw == "gw1"),
            None,
            5,
            "the address is where the set has it",
        )
        expect(check_set, tgen, "gw1", setting.lay, count=60)

        configure(tgen, gw, [])
        expect(comes, count=20)
    finally:
        watch.end()
        config(node, "configure terminal\ninterface %s\nno %s\n" % (dev, line))


@pytest.mark.parametrize("family", BOTH)
def test_address_leaves_the_configuration(family):
    """The set serves with its address, which is in the interface configuration of the
    same device too. It is removed there: the kernel has it all the time. Without the
    set it goes."""
    tgen = _tgen()
    setting = two("ipv6")
    begin(tgen, setting)
    expect(check_set, tgen, "gw1", setting.lay, count=60)
    node = tgen.gears["gw1"]
    dev = setting.lay.dev[family]
    ip = ADDRS[family][0]
    # as the set has it: with another length it would be another address of the kernel
    length = device_addrs(node, dev)[ip]
    line = "%s address %s/%d" % ("ip" if family == "ipv4" else "ipv6", ip, length)
    watch = AddressWatch(node, dev)

    def stays():
        went = watch.went(ip)
        return "%s: %s went %d times" % (dev, ip, went) if went else None

    try:
        config(node, "configure terminal\ninterface %s\n%s\n" % (dev, line))
        holds(stays, seconds=2)
        config(node, "configure terminal\ninterface %s\nno %s\n" % (dev, line))
        holds(stays, seconds=5)
        expect(check_set, tgen, "gw1", setting.lay, count=60)
        configure(tgen, "gw1", [])
        expect(check_gone, node, dev, [ip], count=20)
    finally:
        watch.end()


@pytest.mark.parametrize("mode", ["external-vrrp", "all-active"])
def test_address_beside_a_set_of_another_kind(mode):
    """The bridge domain has a second set, with devices that zebra does not hold. Its
    address on a device of the vrrp set stays, no vrrp set has it. The vrrp set's
    address on the device of the second set stays, and the vrrp set names it. When the
    second set goes, both stay."""
    tgen = _tgen()
    setting = two("ipv6")
    begin(tgen, setting)
    gw1 = tgen.gears["gw1"]
    second = {
        "name": "ex",
        "redundancy-mode": mode,
        "auto-mac-id": EX_ID,
        "ipv4": [EX_IP],
    }
    add_macvlan(gw1, EX_DEV, SVI, EX_MAC, mode=VRRP_MODE)
    try:
        configure(tgen, "gw1", [setting.set(PRIORITY["gw1"]), second])
        for ip, dev in ((EX_IP, EX_DEV), (EX_IP, VRRP_DEV6), (vip(VNI), EX_DEV)):
            gw1.cmd_raises("ip addr add %s/32 dev %s" % (ip, dev))

        def stay():
            for dev, want in (
                (EX_DEV, {EX_IP, vip(VNI)}),
                (VRRP_DEV6, {EX_IP}),
                (VRRP_DEV4, {vip(VNI)}),
            ):
                missing = want - set(device_addrs(gw1, dev))
                if missing:
                    return "gw1 %s: lacks %s" % (dev, missing)
            return None

        def named():
            detail = anycast_oper(gw1, VNI).get("advertise-detail") or ""
            want = "%s (%s) has the set's address %s" % (EX_DEV, EX_MAC, vip(VNI))
            return None if want in detail else repr(detail)

        expect(named)
        holds(stay, seconds=5)
        configure(tgen, "gw1", [setting.set(PRIORITY["gw1"])])
        holds(stay, seconds=5)
    finally:
        gw1.cmd("ip link del dev %s" % EX_DEV)
    expect(check_set, tgen, "gw1", setting.lay, count=60)


def test_address_with_two_lengths():
    "The address that moves is on the old device twice: both go."
    tgen = _tgen()
    begin(tgen, one())
    gw1 = tgen.gears["gw1"]
    gw1.cmd_raises("ip addr add %s/32 dev %s" % (vip(VNI), VRRP_DEV6))
    for gw in ("gw2", "gw1"):
        configure(tgen, gw, [two("ipv6").set(PRIORITY[gw])])
    expect(check_set, tgen, "gw1", two("ipv6").lay, count=60)


def restart(tgen, change=None, preload=None):
    """zebra and vrrpd of gw1 are killed, which leaves the kernel's addresses, and
    started again, change() in between. zebra has the libraries preload."""
    kill_router_daemons(tgen, "gw1", ["vrrpd", "zebra"], save_config=False)
    if change:
        change()
    with pytest.MonkeyPatch.context() as env:
        if preload:
            env.setenv("TOPOTEST_FRR_LTTNG_FORK_PRELOAD", preload)
        start_router_daemons(tgen, "gw1", ["zebra"])
    start_router_daemons(tgen, "gw1", ["vrrpd"])


@pytest.mark.parametrize("case", list(SPLITS))
def test_split_while_zebra_is_away(case):
    "The master's zebra finds the address on a device that is not for it any more."
    tgen = _tgen()
    single, double, family = SPLITS[case]
    begin(tgen, single)
    gw1 = tgen.gears["gw1"]
    configure(tgen, "gw2", [double.set(PRIORITY["gw2"])])

    def change():
        assert check_there(gw1, single.lay, family) is None
        configure(tgen, "gw1", [double.set(PRIORITY["gw1"])])

    restart(tgen, change)
    expect(check_there, gw1, double.lay, family, count=60)
    expect(check_gone, gw1, VRRP_DEV6, ADDRS[family], count=10)
    expect(check_set, tgen, "gw1", double.lay, count=60)


@pytest.mark.parametrize("case", list(SPLITS))
def test_old_device_keeps_the_address(case):
    """The kernel refuses to take the address off the old device of the master:
    at no moment does the new one have it too, a host gets one answer, and the
    set names the refusal. The kernel lets go: the address moves."""
    tgen = _tgen()
    single, double, family = SPLITS[case]
    gw1, h1 = tgen.gears["gw1"], tgen.gears["h1"]
    begin(tgen, single)
    restart(
        tgen,
        preload=fault_library(gw1.gearlogdir, "no_address_delete", FAULT_C % FAULT),
    )
    expect(check_set, tgen, "gw1", single.lay, count=90)
    new = double.lay.dev[family]

    def refused():
        detail = anycast_oper(gw1, VNI).get("advertise-detail") or ""
        ok = "the kernel refused" in detail and "off %s " % VRRP_DEV6 in detail
        return None if ok else repr(detail)

    def vrrpd_is_master():
        inst = vrrpd_instance(gw1, "ipv6")
        return None if inst.get("status") == "Master" else inst.get("status")

    gw1.cmd_raises("touch %s" % FAULT)
    try:
        for gw in ("gw2", "gw1"):
            configure(tgen, gw, [double.set(PRIORITY[gw])])
        expect(vrrpd_is_master, count=60)
        holds(lambda: check_gone(gw1, new, ADDRS[family]), seconds=12)
        expect(refused, count=5)
        if family == "ipv4":
            replies = set(arp_replies(h1, vip(VNI)))
            assert len(replies) == 1, "h1: replies from %s" % replies
    finally:
        gw1.cmd_raises("rm -f %s" % FAULT)
    expect(check_set, tgen, "gw1", double.lay, count=90)


def configure_named(node, name, sets):
    """The services configuration of node in one commit, the bridge domain of VNI
    named name. With no sets it has none, and its other addresses."""
    v = vpls(VNI, irb_vrrp(node.name, sets=sets))
    v["name"] = name
    edit_ok(
        node,
        "replace",
        ROOT,
        keep_bgp(node, services(v, vpls(ROUTED_VNI, irb_routed(node.name)))),
    )


# the bridge domains the SVI goes through
MOVES = {
    "one-commit": ("other",),
    "without-a-set-between": ("other-without-set", "other"),
    "and-back": ("other", "bd%d" % VNI),
    "back-from-one-without-a-set": ("other-without-set", "bd%d" % VNI),
}


@pytest.mark.parametrize("family", BOTH)
@pytest.mark.parametrize("how", list(MOVES))
def test_devices_go_to_another_bridge_domain(how, family):
    """The SVI of the master, with the set's devices on it, goes to another bridge
    domain, whose set has the same addresses with a second MAC, and the kernel
    refuses to take the address off the old device. At no moment do two devices have
    it. The kernel lets go: the address moves."""
    tgen = _tgen()
    single, double, family = SPLITS["%s-moves" % family]
    gw1 = tgen.gears["gw1"]
    begin(tgen, single)
    restart(
        tgen,
        preload=fault_library(gw1.gearlogdir, "no_address_delete", FAULT_C % FAULT),
    )
    expect(check_set, tgen, "gw1", single.lay, count=90)
    new = double.lay.dev[family]

    def vrrpd_is_master():
        inst = vrrpd_instance(gw1, "ipv6")
        return None if inst.get("status") == "Master" else inst.get("status")

    def one_has_it():
        have = [
            d
            for d in (VRRP_DEV4, VRRP_DEV6)
            if set(ADDRS[family]) & set(device_addrs(gw1, d))
        ]
        return None if have == [VRRP_DEV6] else "gw1: %s on %s" % (ADDRS[family], have)

    configure(tgen, "gw2", [double.set(PRIORITY["gw2"])])
    gw1.cmd_raises("touch %s" % FAULT)
    try:
        for name in MOVES[how]:
            bare = name.endswith("without-set")
            configure_named(gw1, name, [] if bare else [double.set(PRIORITY["gw1"])])
            if bare:
                holds(one_has_it, seconds=3)
                continue
            expect(vrrpd_is_master, count=60)
            holds(one_has_it, seconds=12)
        assert check_gone(gw1, new, ADDRS[family]) is None
    finally:
        gw1.cmd_raises("rm -f %s" % FAULT)
    expect(check_there, gw1, double.lay, family, count=60)
    expect(check_gone, gw1, VRRP_DEV6, ADDRS[family], count=10)
    configure(tgen, "gw1", [double.set(PRIORITY["gw1"])])
    expect(check_set, tgen, "gw1", double.lay, count=90)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
