#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Who has a macvlan of the SVI: a vrrp set or a classic group of vrrpd, and
who keeps it protodown.

- The set takes the VRID of a classic group that is backup on a device of
  its own, which the set does not have: the classic group stops, its
  device stays protodown, also after the set is gone. A commit of the
  group starts it again.
- A set whose IPv4 device is there and has the MAC of a classic group with
  another VRID, and whose IPv6 device is missing, is not bound. The device
  is the set's all the same: the classic group stays without it, before
  the set is bound, while it is, and when its other device goes again.
- The set lets such a device go, by another MAC or by its end, while the
  device is up and stays up: the classic group runs on it, also when the
  bridge domain has no SVI at that moment.
- zebra starts again on the master of a set with custom MACs, vrrpd is
  gone, and zebra cannot read the filters of the SVI: the set's devices
  are protodown while that lasts. With the filters read they lose the
  set's addresses behind the drop filter.
"""

import os
import subprocess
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

from vrrp_common import (
    GATEWAYS,
    SVI,
    VNI,
    VRRP_MODE,
    add_macvlan,
    check_addresses,
    check_protodown,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    holds,
    ingress_filters,
    node_dataplane,
    protodown,
    start,
    vrrpd_router,
)
from irb_edge_common import vni_map
from vrrp_mac_common import (
    ADDRS,
    MAC_M,
    MAC_N,
    Layout,
    Setting,
    check_mac_delivery,
    check_node,
    check_set,
    configure,
    drop_devices,
    group_mac,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
AUTO = Setting(Layout())
# the classic group on the SVI, with a macvlan of its own
CLASSIC_VRID = 10
CLASSIC_MAC = group_mac("ipv4", CLASSIC_VRID)
CLASSIC_DEV = "cl10"
CLASSIC_IP = "10.0.%d.99" % VNI
CLASSIC_PRIORITY = {"gw1": 50, "gw2": 200}
SET_VRID = 20

# a set on devices of its own with the classic group's VRID
SAME_VRID = Setting(
    Layout(MAC_M, MAC_N, vrid=CLASSIC_VRID, dev4="new4", dev6="new6"),
    mac4=MAC_M,
    mac6=MAC_N,
)
# a set whose IPv4 device has the classic group's MAC, one instance for both
ON_CLASSIC = Setting(
    Layout(
        CLASSIC_MAC, MAC_N, over6=True, vrid=SET_VRID, dev4=CLASSIC_DEV, dev6="new6"
    ),
    mac4=CLASSIC_MAC,
    mac6=MAC_N,
)
# the same set after its IPv4 MAC moved to a device of its own
MOVED = Setting(
    Layout(MAC_M, MAC_N, over6=True, vrid=SET_VRID, dev4="new4", dev6="new6"),
    mac4=MAC_M,
    mac6=MAC_N,
)
CUSTOM = Setting(Layout(MAC_M, MAC_N, dev4="new4", dev6="new6"), mac4=MAC_M, mac6=MAC_N)

# zebra's request for the filters of a device fails while FAULT exists
FAULT = "/tmp/no_tc_filter_dump"
FAULT_C = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
	static ssize_t (*next)(int, const struct msghdr *, int);
	const struct sockaddr *to = msg->msg_name;
	const struct nlmsghdr *h;

	if (!next)
		next = dlsym(RTLD_NEXT, "sendmsg");
	if (to && to->sa_family == AF_NETLINK && msg->msg_iovlen &&
	    msg->msg_iov[0].iov_len >= sizeof(*h)) {
		h = msg->msg_iov[0].iov_base;
		if (h->nlmsg_type == RTM_GETTFILTER && !access("%s", F_OK)) {
			errno = EIO;
			return -1;
		}
	}
	return next(fd, msg, flags);
}
"""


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
# the classic group
#


def group_lines(node, *lines):
    "One commit of lines under the SVI's interface entry of node."
    config(node, "\n".join(("configure terminal", "interface %s" % SVI) + lines) + "\n")


def group(node, priority):
    "The classic group on the SVI of node at priority."
    group_lines(
        node,
        " vrrp %d" % CLASSIC_VRID,
        " vrrp %d priority %d" % (CLASSIC_VRID, priority),
        " vrrp %d ip %s" % (CLASSIC_VRID, CLASSIC_IP),
    )


def no_group(node):
    group_lines(node, " no vrrp %d" % CLASSIC_VRID)


def classic_device(node):
    """The classic group's macvlan, with the address the operator puts
    there, if node has none yet."""
    if "does not exist" not in node.cmd("ip link show dev %s 2>&1" % CLASSIC_DEV):
        return
    add_macvlan(node, CLASSIC_DEV, SVI, CLASSIC_MAC, mode=VRRP_MODE)
    node.cmd_raises("ip addr add %s/32 dev %s" % (CLASSIC_IP, CLASSIC_DEV))


def check_classic(node, status, dev=CLASSIC_DEV):
    "The classic group's IPv4 instance on node has status and the device dev."
    vr = vrrpd_router(node, CLASSIC_VRID, services=False) or {}
    inst = vr.get("v4", {})
    if inst.get("status") != status or (inst.get("interface") or None) != dev:
        return "%s: classic IPv4 instance, expected %s on %s: %s" % (
            node.name,
            status,
            dev,
            vr,
        )
    return None


def check_classic_down(node, asked=True):
    """The classic group's device is protodown, for vrrpd's reason if a group
    has it (asked), for nobody any more if none has."""
    kernel, zebra, reason = protodown(node, CLASSIC_DEV)
    if not kernel or zebra != "on" or ("vrrp" in (reason or "")) != asked:
        return "%s %s: kernel %s, zebra %s %s, expected protodown for %s" % (
            node.name,
            CLASSIC_DEV,
            kernel,
            zebra,
            reason,
            "vrrp" if asked else "nobody",
        )
    return None


def check_not_classics(node):
    "The device is the set's: protodown for it, the classic group has none."
    return check_classic(node, "Initialize", None) or check_protodown(node, CLASSIC_DEV)


def classic_on_gw1(tgen):
    "gw1's classic group runs, alone: it is master."
    gw1 = tgen.gears["gw1"]
    classic_device(gw1)
    group(gw1, CLASSIC_PRIORITY["gw1"])
    expect(check_classic, gw1, "Master", count=60)
    return gw1


#
# tests
#


def test_evpn_convergence():
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "The set with the automatic MACs on both gateways, gw1 is master."
    tgen = _tgen()
    for gw in GATEWAYS:
        configure(tgen, gw, [AUTO.set(PRIORITY[gw])])
    expect(check_set, tgen, "gw1", AUTO.lay, count=60)


def test_set_takes_the_vrid_not_the_device():
    """The classic group is backup of gw2's on gw1. The set of gw1 takes its
    VRID with devices of its own: the classic group's device stays
    protodown, and is so when the set is gone. A commit of the group starts
    it again."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    for node in (gw1, gw2):
        classic_device(node)
        group(node, CLASSIC_PRIORITY[node.name])
    expect(check_classic, gw2, "Master", count=60)
    expect(check_classic, gw1, "Backup", count=60)
    expect(check_classic_down, gw1)
    for dev, mac in SAME_VRID.lay.devices().items():
        add_macvlan(gw1, dev, SVI, mac, mode=VRRP_MODE)
    configure(tgen, "gw1", [SAME_VRID.set(PRIORITY["gw1"])])

    def taken():
        if vrrpd_router(gw1, CLASSIC_VRID, services=True) is None:
            return "gw1: no router of the set on VRID %d" % CLASSIC_VRID
        return check_classic(gw1, "Initialize", None)

    expect(taken, count=60)
    holds(lambda: check_classic_down(gw1, asked=False), seconds=5)
    configure(tgen, "gw1", [])
    expect(
        lambda: None
        if vrrpd_router(gw1, CLASSIC_VRID, services=True) is None
        else "gw1: the set's router is there",
        count=30,
    )
    holds(lambda: check_classic_down(gw1, asked=False), seconds=3)
    group(gw1, CLASSIC_PRIORITY["gw1"] + 1)
    expect(check_classic, gw1, "Backup", count=30)
    no_group(gw2)
    drop_devices(gw2, [CLASSIC_DEV])
    classic_on_gw1(tgen)
    expect(check_protodown, gw1, CLASSIC_DEV, False)
    drop_devices(gw1, ["new4", "new6"])


def test_device_of_a_set_that_is_not_bound():
    """The set's IPv4 device is the one the classic group runs on, its IPv6
    device is missing. The classic group lets the device go although the set
    is not bound, and has none when the set is bound, when it is not bound
    again, and in between."""
    tgen = _tgen()
    gw1 = classic_on_gw1(tgen)
    lay = ON_CLASSIC.lay
    configure(tgen, "gw1", [ON_CLASSIC.set(PRIORITY["gw1"])])
    expect(check_not_classics, gw1, count=30)
    holds(lambda: check_not_classics(gw1), seconds=6)
    assert vrrpd_router(gw1, SET_VRID, services=True) is None
    add_macvlan(gw1, "new6", SVI, MAC_N, mode=VRRP_MODE)
    expect(check_node, gw1, lay, "master", count=60)
    assert check_classic(gw1, "Initialize", None) is None
    drop_devices(gw1, ["new6"])
    expect(check_not_classics, gw1, count=30)
    holds(lambda: check_not_classics(gw1), seconds=6)


@pytest.mark.parametrize("how", ["mac", "mac-no-svi", "gone"])
def test_device_let_go(how):
    """The set is master on the device with the classic group's MAC. It moves
    to a device of its own, or goes: the device was up and stays up, no
    interface event tells the classic group, which runs on it. With no-svi
    the VNI is on no VLAN while the set moves, so its bridge domain has no
    SVI: the set keeps the device until it moves, and no longer."""
    tgen = _tgen()
    configure(tgen, "gw1", [])
    gw1 = classic_on_gw1(tgen)
    configure(tgen, "gw1", [ON_CLASSIC.set(PRIORITY["gw1"])])
    add_macvlan(gw1, "new6", SVI, MAC_N, mode=VRRP_MODE)
    moves, mapped = how != "gone", True
    if moves:
        add_macvlan(gw1, "new4", SVI, MAC_M, mode=VRRP_MODE)

    def no_set_router():
        if vrrpd_router(gw1, SET_VRID, services=True) is not None:
            return "gw1: the set runs without an SVI"
        return check_not_classics(gw1)

    try:
        expect(check_node, gw1, ON_CLASSIC.lay, "master", count=60)
        assert check_classic(gw1, "Initialize", None) is None
        if how == "mac-no-svi":
            vni_map(gw1, VNI, add=False)
            mapped = False
            expect(no_set_router, count=30)
            holds(no_set_router, seconds=3)
        configure(tgen, "gw1", [MOVED.set(PRIORITY["gw1"])] if moves else [])
        expect(check_classic, gw1, "Master", count=30)
        expect(check_protodown, gw1, CLASSIC_DEV, False)
        if not mapped:
            vni_map(gw1, VNI)
            mapped = True
        if moves:
            # zebra takes the set's addresses off there
            expect(
                check_addresses,
                gw1,
                "ipv4",
                False,
                dev=CLASSIC_DEV,
                addrs=ADDRS["ipv4"],
            )
            expect(check_node, gw1, MOVED.lay, "master", count=60)
    finally:
        if not mapped:
            vni_map(gw1, VNI)
        configure(tgen, "gw1", [])
        drop_devices(gw1, ["new6"] + (["new4"] if moves else []))


def test_classic_group_removed():
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    no_group(gw1)
    drop_devices(gw1, [CLASSIC_DEV])
    configure(tgen, "gw1", [AUTO.set(PRIORITY["gw1"])])
    expect(check_set, tgen, "gw1", AUTO.lay, count=60)


#
# zebra cannot read the filters
#


def fault_library(logdir):
    """The libraries for LD_PRELOAD of a zebra whose requests for filters
    fail while FAULT exists: the sanitizer's own must come first."""
    source = os.path.join(logdir, "no_tc_filter_dump.c")
    library = os.path.join(logdir, "no_tc_filter_dump.so")
    with open(source, "w", encoding="ascii") as f:
        f.write(FAULT_C % FAULT)
    subprocess.check_call(["cc", "-shared", "-fPIC", "-o", library, source, "-ldl"])
    linked = subprocess.check_output(["ldd", "/usr/lib/frr/zebra"], text=True)
    asan = [line.split()[2] for line in linked.splitlines() if "libasan" in line]
    return ":".join(asan + [library])


def test_filters_not_read(monkeypatch):
    """gw1 is master of the set with custom MACs, zebra and vrrpd of gw1 are
    killed: the kernel keeps the devices up with the set's addresses. zebra
    starts and its requests for the SVI's filters fail: the devices are
    protodown, although no filter can be chosen, so the addresses stay. The
    requests succeed again: the filters are in and the addresses gone. vrrpd
    started, gw1 is master again."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    lay = CUSTOM.lay
    for gw in GATEWAYS:
        for dev, mac in lay.devices().items():
            add_macvlan(tgen.gears[gw], dev, SVI, mac, mode=VRRP_MODE)
        configure(tgen, gw, [CUSTOM.set(PRIORITY[gw])])
    expect(check_set, tgen, "gw1", lay, count=60)
    preload = fault_library(gw1.gearlogdir)
    kill_router_daemons(tgen, "gw1", ["vrrpd", "zebra"], save_config=False)
    for dev in lay.devices():
        link = gw1.cmd_raises("ip -d link show dev %s" % dev)
        assert "protodown on" not in link, link
    gw1.cmd_raises("touch %s" % FAULT)
    try:
        monkeypatch.setenv("TOPOTEST_FRR_LTTNG_FORK_PRELOAD", preload)
        start_router_daemons(tgen, "gw1", ["zebra"])
        monkeypatch.delenv("TOPOTEST_FRR_LTTNG_FORK_PRELOAD")

        def protected():
            for dev in lay.devices():
                r = check_protodown(gw1, dev)
                if r:
                    return r
            return None

        def waits():
            filters = [f for f in ingress_filters(gw1) if f[3] in lay.macs()]
            if filters:
                return "gw1: filters %s while they cannot be read" % filters
            for fam in lay.families:
                r = check_addresses(gw1, fam, True, lay.dev[fam], ADDRS[fam])
                if r:
                    return r
            return protected()

        expect(protected, count=60)
        holds(waits, seconds=5)
    finally:
        gw1.cmd_raises("rm -f %s" % FAULT)

    def behind_the_filter():
        for fam in lay.families:
            r = check_mac_delivery(gw1, lay.mac[fam], False)
            r = r or check_addresses(gw1, fam, False, lay.dev[fam], ADDRS[fam])
            if r:
                return r
        return protected()

    expect(behind_the_filter, count=60)
    start_router_daemons(tgen, "gw1", ["vrrpd"])
    expect(check_set, tgen, "gw1", lay, count=90)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
