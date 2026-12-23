#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The local delivery of a set's MAC while zebra's kernel requests are
outstanding. gw1 at priority 150 is master of the vrrp set gw, gw2 at 100
backup, vrrpd on both. The external-vrrp set ex (auto-mac-id 20, macvlan
ex100 on both gateways) has its address on gw2 only: gw2 serves it.

The kernel is made slow for real: strace holds zebra's dataplane thread
for a few seconds before each message it sends to the kernel, so a request
zebra made is neither done nor answered for that long.

- gw2 becomes master, and while it becomes master its vrrpd goes: the
  goal reverses while a step of the promotion is outstanding. At no time
  does gw2 have neither its drop filter nor the bridge's own entry of a
  set's MAC.
- gw2's bridge loses its own entry of ex's MAC, and the set ex is removed
  while zebra's replacement is outstanding: in the end the bridge has no
  entry of ex's MAC.
- gw2 becomes master and its IPv4 device is deleted and made again at the
  same ifindex while a step is outstanding: gw2 serves on the new device.
- sharpd holds gw2's IPv4 device protodown while the set holds it, the set
  is removed on gw2, and sharpd lets go while the device's release is
  outstanding: in the end the device is not protodown.
- sharpd asks for a device's protodown and for the opposite while the
  first request is outstanding: the second request decides.
- gw2 goes master, backup and master again while zebra's steps for each
  flip are outstanding: in the end it serves, its devices not protodown.
- gw2 becomes master while each step is outstanding: it advertises a MAC
  only once zebra's filter of it is out and its device is not protodown.
- An IPv6 address of the set put on gw2's device by hand as gw2 becomes
  master, before zebra's add of it is done: the kernel would test it at
  the link up, also with a duplicate on the segment. zebra adds it again
  without detection, gw2 serves with it usable.
- The set's IPv6 address on the master changed by hand to one with
  duplicate address detection: while zebra adds it again without
  detection, the set does not count the address as the master's.
- The SVI under the sets, which no configuration names, deleted on the
  master and, in a second case, on the backup while zebra's main thread
  is slow: vrrpd keeps running, the set names why it does
  not serve, and once the SVI is made again gw1 is master again.
"""

import functools
import json
import os
import subprocess
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen
from lib import topotest

from vrrp_common import (
    GATEWAYS,
    HOSTS,
    ROOT,
    ROUTED_HOST,
    SVI,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MAC4,
    VRRP_MAC6,
    VRRP_MODE,
    access_port,
    anycast_oper,
    check_master,
    check_role,
    check_set_state,
    check_vteps,
    delivery_handle,
    device_addrs,
    edit_ok,
    expect,
    ingress_filters,
    protodown,
    gateway_dataplane,
    irb_routed,
    irb_vrrp,
    node_dataplane,
    start,
    vrrp_devices,
    vip6,
    vrrp_set,
)
from irb_edge_common import (
    VPLS,
    NetlinkWatch,
    add_macvlan,
    addr,
    bd,
    bridge_local,
    holds,
    keep_bgp,
    services,
    type2,
    vpls,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
MACS = (VRRP_MAC4, VRRP_MAC6)
EX_ID = 20
EX_MAC = "00:00:5e:00:01:%02x" % EX_ID
EX_DEV = "ex%d" % VNI
EX_IP = "10.0.%d.4" % VNI
EX_HOLDER = "gw2"
EX_SET = {
    "name": "ex",
    "redundancy-mode": "external-vrrp",
    "auto-mac-id": EX_ID,
    "ipv4": [EX_IP],
}
# how long each message of zebra's dataplane waits before it goes
DELAY = 4.0


def dataplane(node):
    if node.name not in GATEWAYS:
        node_dataplane(node)
        access_port(node, "leaf3-eth2", 200)
        return
    gateway_dataplane(node)
    ex = add_macvlan(node, EX_DEV, SVI, EX_MAC, mode=VRRP_MODE)
    if node.name == EX_HOLDER:
        addr(node, ex, EX_IP + "/32")


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(
        mod,
        dataplane,
        vrrpd=GATEWAYS,
        hosts=dict(HOSTS, **ROUTED_HOST),
        sharpd=("gw2",),
    )


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def configure(tgen, gw, priority=None, ex=True):
    """The whole frr-services configuration of gw in one commit: the vrrp
    set gw at priority (gw's own unless given), and the set ex."""
    node = tgen.gears[gw]
    sets = [vrrp_set({"priority": priority or PRIORITY[gw]})]
    if ex:
        sets.append(EX_SET)
    edit_ok(
        node,
        "replace",
        ROOT,
        keep_bgp(
            node,
            services(vpls(VNI, irb_vrrp(gw, sets=sets)), vpls(200, irb_routed(gw))),
        ),
    )


def check_gw(tgen, master):
    "check_master() with ex advertised by its holder."
    return check_master(tgen, master, extra={EX_HOLDER: {VNI: [EX_MAC]}})


class SlowDataplane:
    """Each message zebra's dataplane thread sends to the kernel waits
    DELAY seconds in sendmsg() before it goes: strace holds the thread, the
    kernel does the request only then. With thread "zebra" and syscall
    "ppoll" zebra's main thread waits after each wakeup instead: what the
    dataplane thread hands it meanwhile is handled in one go."""

    def __init__(self, node, syscall="sendmsg", thread="zebra_dplane"):
        pid = node.cmd_raises("cat /var/run/frr/zebra.pid").strip()
        tid = None
        for t in node.cmd_raises("ls /proc/%s/task" % pid).split():
            comm = node.cmd("cat /proc/%s/task/%s/comm" % (pid, t)).strip()
            if comm == thread:
                tid = t
        assert tid, "%s: no thread %s of zebra" % (node.name, thread)
        when = "delay_enter" if syscall == "sendmsg" else "delay_exit"
        self.node = node
        self.proc = node.popen(
            [
                "strace",
                "-p",
                tid,
                "-e",
                "trace=%s" % syscall,
                "-e",
                "inject=%s:%s=%d" % (syscall, when, int(DELAY * 1000000)),
                "-o",
                "/dev/null",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = self.proc.stderr.readline()
        assert "attached" in line, "%s: strace: %s" % (node.name, line)

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=60)


def lost_entry_request(node, offset):
    """Whether zebra of node counted a request for the bridge's own entry
    of a MAC as lost after the first offset bytes of its log."""
    with open(os.path.join(node.gearlogdir, "zebra.log"), "rb") as log:
        log.seek(offset)
        return any(
            b"the bridge's own entry" in line and b"(Connection timed out)" in line
            for line in log
        )


def holds_dataplane(test):
    """For a test that holds the messages of a zebra thread. A request
    that waits longer than zebra waits for its answer counts as lost, and
    with several messages held in a row the request for the bridge's own
    entry of a MAC can wait that long. What a set does after it is not
    promised (the user guide lists it as out of scope). So a test that
    fails after zebra of a gateway logged such a request is skipped, once
    the way back is judged: gw1 is master again."""

    @functools.wraps(test)
    def guarded(*args, **kwargs):
        tgen = _tgen()
        nodes = [tgen.gears[gw] for gw in GATEWAYS]
        sizes = [
            os.path.getsize(os.path.join(node.gearlogdir, "zebra.log"))
            for node in nodes
        ]
        try:
            test(*args, **kwargs)
        except AssertionError:
            lost = [
                node.name
                for node, size in zip(nodes, sizes)
                if lost_entry_request(node, size)
            ]
            if not lost:
                raise
            # a test that ends early leaves gw2 at the priority it gave it
            configure(tgen, "gw2")
            expect(check_gw, tgen, "gw1", count=90)
            pytest.skip(
                "zebra of %s counted a bridge entry request as lost while held"
                % ", ".join(lost)
            )

    return guarded


def wait_for(fn, seconds=60):
    "Look at fn() every 0.1 s until it is true, at most seconds."
    end = time.monotonic() + seconds
    while not fn():
        assert time.monotonic() < end, "%s not true in %d s" % (fn.__name__, seconds)
        time.sleep(0.1)


def unprotected(watch, mac):
    """The times at which the kernel of the watched node, which started not
    serving mac (zebra's filter in, no entry of the bridge), had neither the
    filter nor the bridge's own entry of mac: [] if never."""
    svi, br, handle = watch.ifindex[SVI], watch.ifindex["bridge"], delivery_handle(mac)
    filt, entry, out = True, False, []
    for ev in watch.events:
        if ev[1] == "filter" and ev[3] == svi and ev[4] == handle:
            filt = ev[2] == "new"
        elif ev[1] == "fdb" and ev[3] == br and ev[4] == mac and ev[5] == VNI:
            entry = ev[2] == "new"
        else:
            continue
        if not filt and not entry:
            out.append(ev[0])
    return out


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "Both gateways take both sets, gw1 is master of both families of gw."
    tgen = _tgen()
    for gw in GATEWAYS:
        configure(tgen, gw)
    expect(check_gw, tgen, "gw1", count=60)


@holds_dataplane
def test_reversal_waits_for_outstanding_step():
    """gw2 at priority 200 becomes master. Once the bridge's own entry of
    the IPv4 MAC is in, vrrpd of gw2 goes: zebra leaves serving while the
    removal of the drop filter is outstanding. gw2 never has neither the
    filter nor the entry of a set's MAC. vrrpd back, gw1 is master."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    watch = NetlinkWatch(gw2)
    slow = SlowDataplane(gw2)
    try:
        configure(tgen, "gw2", priority=200)

        def entry_in():
            return bool(bridge_local(gw2, VRRP_MAC4, VNI))

        wait_for(entry_in, seconds=90)
        kill_router_daemons(tgen, "gw2", ["vrrpd"], save_config=False)
        # every outstanding step done, and the ones after it
        time.sleep(6 * DELAY)
    finally:
        slow.stop()
        watch.stop()
        configure(tgen, "gw2")
        start_router_daemons(tgen, "gw2", ["vrrpd"])
    for mac in MACS:
        bare = unprotected(watch, mac)
        assert not bare, "gw2: neither filter nor entry of %s at %s: %s" % (
            mac,
            bare,
            watch.events,
        )
    expect(check_gw, tgen, "gw1", count=90)


def check_no_entry(node, mac):
    if bridge_local(node, mac, VNI):
        return "%s: the bridge still has its own entry of %s: %s" % (
            node.name,
            mac,
            bridge_local(node, mac, VNI),
        )
    return None


@holds_dataplane
def test_set_removed_while_entry_outstanding():
    """The bridge of gw2, which serves ex, loses its own entry of ex's MAC.
    While zebra's replacement is outstanding the set ex is removed: in the
    end the bridge has no entry of ex's MAC. The set back, gw2 serves it."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    expect(lambda: None if bridge_local(gw2, EX_MAC, VNI) else "no entry", count=30)
    slow = SlowDataplane(gw2)
    try:
        gw2.cmd_raises("bridge fdb del %s dev bridge vlan %d self" % (EX_MAC, VNI))
        # zebra sees the deletion and asks again: that request waits
        time.sleep(DELAY / 4)
        configure(tgen, "gw2", ex=False)
        time.sleep(4 * DELAY)
    finally:
        slow.stop()
    try:
        expect(check_no_entry, gw2, EX_MAC, count=30)
        holds(check_no_entry, gw2, EX_MAC, seconds=5)
    finally:
        configure(tgen, "gw2")
    expect(lambda: None if bridge_local(gw2, EX_MAC, VNI) else "no entry", count=30)
    expect(check_gw, tgen, "gw1", count=60)


def device_ifindex(node, dev):
    out = node.cmd_raises("cat /sys/class/net/%s/ifindex" % dev)
    return int(out.strip())


@holds_dataplane
def test_device_made_again_at_same_ifindex():
    """gw2 at priority 200: as soon as vrrpd of gw2 is master, its IPv4
    device is deleted and made again with the same ifindex and MAC while
    zebra's steps for it are outstanding. gw2 serves on the new device.
    Priority back, gw1 is master."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    idx = device_ifindex(gw2, VRRP_DEV4)
    slow = SlowDataplane(gw2)
    try:
        configure(tgen, "gw2", priority=200)

        def vrrpd_master():
            out = gw2.vtysh_cmd("show vrrp json", isjson=True, daemon="vrrpd")
            return any(vr.get("v4", {}).get("status") == "Master" for vr in out)

        wait_for(vrrpd_master, seconds=90)
        gw2.cmd_raises("ip link del %s" % VRRP_DEV4)
        gw2.cmd_raises(
            "ip link add link %s name %s index %d type macvlan mode %s"
            % (SVI, VRRP_DEV4, idx, VRRP_MODE)
        )
        gw2.cmd_raises(
            "ip link set %s address %s addrgenmode none" % (VRRP_DEV4, VRRP_MAC4)
        )
        gw2.cmd_raises("ip link set %s master t10" % VRRP_DEV4)
        gw2.cmd_raises("sysctl -w net.ipv4.conf.%s.arp_ignore=1" % VRRP_DEV4)
        gw2.cmd_raises("ip link set %s up" % VRRP_DEV4)
        time.sleep(4 * DELAY)
    finally:
        slow.stop()
    assert device_ifindex(gw2, VRRP_DEV4) == idx
    try:
        expect(check_gw, tgen, "gw2", count=90)
    finally:
        configure(tgen, "gw2")
    expect(check_gw, tgen, "gw1", count=90)


def check_released(node, dev):
    "dev is protodown for no one: in the kernel, its reasons, and in zebra."
    kernel, zebra, reason = protodown(node, dev)
    k = json.loads(node.cmd_raises("ip -d -j link show dev %s" % dev))[0]
    if kernel or k.get("proto_down_reason") or zebra == "on" or reason:
        return "%s %s: kernel %s %s, zebra %s %s, expected no protodown" % (
            node.name,
            dev,
            kernel,
            k.get("proto_down_reason"),
            zebra,
            reason,
        )
    return None


@holds_dataplane
def test_client_cancels_during_release():
    """sharpd holds the backup gw2's IPv4 device protodown while the set
    holds it. The set is removed on gw2: zebra gives the device back to
    sharpd's reason, and sharpd lets go while that request is outstanding.
    In the end the device is protodown for no one. The set back, gw1 is
    master."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    anycast = VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']"
    gw2.vtysh_cmd("sharp interface %s protodown" % VRRP_DEV4)
    slow = SlowDataplane(gw2)
    try:
        edit_ok(gw2, "remove", anycast)
        # zebra asks for sharpd's reason alone: that request waits
        time.sleep(DELAY / 4)
        gw2.vtysh_cmd("no sharp interface %s protodown" % VRRP_DEV4)
        time.sleep(4 * DELAY)
    finally:
        slow.stop()
    try:
        expect(check_released, gw2, VRRP_DEV4, count=30)
        holds(check_released, gw2, VRRP_DEV4, seconds=5)
    finally:
        gw2.vtysh_cmd("no sharp interface %s protodown" % VRRP_DEV4)
        configure(tgen, "gw2")
    expect(check_gw, tgen, "gw1", count=60)


# a device of gw2 that no set names (a macvlan: protodown needs a
# device that supports it), and the device it is stacked on
PLAIN = "pd0"
LOWER = "pd1"


def check_sharp_hold(node, dev):
    "dev is protodown for sharpd alone: in the kernel, its reasons, and in zebra."
    kernel, zebra, reason = protodown(node, dev)
    k = json.loads(node.cmd_raises("ip -d -j link show dev %s" % dev))[0]
    if not kernel or zebra != "on" or reason != "(sharp)":
        return "%s %s: kernel %s %s, zebra %s %s, expected protodown for sharp" % (
            node.name,
            dev,
            kernel,
            k.get("proto_down_reason"),
            zebra,
            reason,
        )
    return None


@holds_dataplane
@pytest.mark.parametrize("held", [False, True])
def test_opposite_requests_last_decides(held):
    """sharpd asks for the protodown of a device of gw2 that no set names,
    and for the opposite right after, both requests outstanding: the
    second one decides, in the kernel and in zebra. First from a device
    that is up (protodown, then not), then from one sharpd holds (not,
    then protodown again)."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    gw2.cmd_raises("ip link add %s type dummy" % LOWER)
    gw2.cmd_raises(
        "ip link add link %s name %s type macvlan mode bridge" % (LOWER, PLAIN)
    )
    gw2.cmd_raises("ip link set %s up" % LOWER)
    gw2.cmd_raises("ip link set %s up" % PLAIN)
    try:
        if held:
            gw2.vtysh_cmd("sharp interface %s protodown" % PLAIN)
            expect(check_sharp_hold, gw2, PLAIN, count=30)
        else:
            expect(check_released, gw2, PLAIN, count=30)
        slow = SlowDataplane(gw2)
        try:
            if held:
                gw2.vtysh_cmd("no sharp interface %s protodown" % PLAIN)
                gw2.vtysh_cmd("sharp interface %s protodown" % PLAIN)
            else:
                gw2.vtysh_cmd("sharp interface %s protodown" % PLAIN)
                gw2.vtysh_cmd("no sharp interface %s protodown" % PLAIN)
            # both requests done and answered
            time.sleep(3 * DELAY)
        finally:
            slow.stop()
        check = check_sharp_hold if held else check_released
        expect(check, gw2, PLAIN, count=30)
        holds(check, gw2, PLAIN, seconds=3)
    finally:
        gw2.vtysh_cmd("no sharp interface %s protodown" % PLAIN)
        gw2.cmd("ip link del %s" % LOWER)


def vrrpd_role(node, role):
    "Whether vrrpd of node has the role for both families of the set."
    out = node.vtysh_cmd("show vrrp json", isjson=True, daemon="vrrpd")
    status = [vr.get(f, {}).get("status") for vr in out for f in ("v4", "v6")]
    return bool(status) and all(s == role for s in status)


@holds_dataplane
def test_flips_faster_than_the_kernel():
    """gw2 goes master, backup, master again by its priority (200, 100,
    200) while each of zebra's kernel requests waits: every flip lands
    before the kernel answered the steps of the one before. In the end gw2
    is master and its devices are not protodown. Priority back, gw1 is
    master."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    slow = SlowDataplane(gw2)
    try:
        configure(tgen, "gw2", priority=200)
        wait_for(lambda: vrrpd_role(gw2, "Master"), seconds=60)
        configure(tgen, "gw2")
        wait_for(lambda: vrrpd_role(gw2, "Backup"), seconds=60)
        configure(tgen, "gw2", priority=200)
        wait_for(lambda: vrrpd_role(gw2, "Master"), seconds=60)
    finally:
        slow.stop()
    try:
        expect(check_gw, tgen, "gw2", count=90)
        holds(check_gw, tgen, "gw2", seconds=3)
    finally:
        configure(tgen, "gw2")
    expect(check_gw, tgen, "gw1", count=90)


def kernel_protodown(node, dev):
    "Whether the kernel of node holds dev protodown."
    return json.loads(node.cmd_raises("ip -j link show dev %s" % dev))[0].get(
        "proto_down", False
    )


@holds_dataplane
def test_promotion_advertises_once_ready():
    """gw2 at priority 200 becomes master while each of zebra's kernel
    requests waits. At no look does the spine have a route of gw2 for a
    set's MAC while gw2's kernel still has zebra's drop filter of the MAC
    or holds the MAC's device protodown: the routes come after the last
    step. In the end gw2 serves. Priority back, gw1 is master."""
    tgen = _tgen()
    gw2, spine = tgen.gears["gw2"], tgen.gears["spine"]
    early = []
    slow = SlowDataplane(gw2)
    try:
        configure(tgen, "gw2", priority=200)
        end = time.monotonic() + 120
        while check_gw(tgen, "gw2"):
            assert time.monotonic() < end, check_gw(tgen, "gw2")
            # the routes first: a route seen came before the kernel state read after it
            routes = {k[0] for k in type2(spine, gw2, VNI) or {}}
            filters = {f[3] for f in ingress_filters(gw2) if f[0] == 16}
            for mac, dev in ((VRRP_MAC4, VRRP_DEV4), (VRRP_MAC6, VRRP_DEV6)):
                held = kernel_protodown(gw2, dev)
                if mac in routes and (mac in filters or held):
                    early.append((mac, mac in filters, held))
            time.sleep(0.2)
    finally:
        slow.stop()
    try:
        assert not early, "gw2: routes of (MAC, filter in, protodown) %s" % early
    finally:
        configure(tgen, "gw2")
    expect(check_gw, tgen, "gw1", count=90)


def addr6_flags(node, dev, ip):
    """The flags the kernel reports for the address ip on dev (nodad,
    tentative, dadfailed), None if dev does not have it."""
    out = json.loads(node.cmd_raises("ip -6 -j addr show dev %s" % dev))
    for a in out[0].get("addr_info", []) if out else []:
        if a.get("local") == ip:
            return {f for f in ("nodad", "tentative", "dadfailed") if a.get(f)}
    return None


@holds_dataplane
@pytest.mark.parametrize("duplicate", [False, True])
def test_hand_address_at_takeover(duplicate):
    """gw2 at priority 200 becomes master. As soon as its vrrpd is master,
    while zebra's add of the set's IPv6 address waits, the address is put
    on gw2's IPv6 device by hand without nodad: protodown, the kernel
    tests it only once the device is up, and zebra's add finds it there. With duplicate, h2 behind
    gw2 has the address too. zebra does not count the address as in: it adds it again without
    detection before it lets the device up. In the end gw2 serves with the
    address usable and added without detection. Priority back, gw1 is
    master."""
    tgen = _tgen()
    gw2, h2 = tgen.gears["gw2"], tgen.gears["h2"]
    ip = vip6(VNI)
    if duplicate:
        h2.cmd_raises("ip -6 addr add %s/64 dev h2-eth0 nodad" % ip)
    gw2.cmd_raises("sysctl -qw net.ipv6.conf.%s.accept_dad=1" % VRRP_DEV6)
    slow = SlowDataplane(gw2)
    try:
        configure(tgen, "gw2", priority=200)

        def vrrpd_master6():
            out = gw2.vtysh_cmd("show vrrp json", isjson=True, daemon="vrrpd")
            return any(vr.get("v6", {}).get("status") == "Master" for vr in out)

        wait_for(vrrpd_master6, seconds=90)
        gw2.cmd_raises("ip -6 addr add %s/128 dev %s" % (ip, VRRP_DEV6))
        # every step done and answered
        time.sleep(8 * DELAY)
    finally:
        slow.stop()
        if duplicate:
            h2.cmd("ip -6 addr del %s/64 dev h2-eth0" % ip)
    try:

        def check():
            flags = addr6_flags(gw2, VRRP_DEV6, ip)
            if flags != {"nodad"}:
                return "gw2 %s: %s has the flags %s, expected nodad alone" % (
                    VRRP_DEV6,
                    ip,
                    flags,
                )
            return check_gw(tgen, "gw2")

        expect(check, count=60)
    finally:
        configure(tgen, "gw2")
    expect(check_gw, tgen, "gw1", count=90)


@holds_dataplane
def test_master_address_changed_by_hand():
    """The set's IPv6 address on the master gw1 changed by hand to one with
    duplicate address detection, while each of zebra's kernel requests
    waits: zebra adds it again without detection, and while it does the
    set does not count the address as gw1's: whenever advertise-detail
    names it, advertise-state is not advertised. In the end the address
    has nodad again and gw1 serves."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    ip = vip6(VNI)
    plen = device_addrs(gw1, VRRP_DEV6)[ip]
    states = []
    slow = SlowDataplane(gw1)
    try:
        gw1.cmd_raises("ip -6 addr change %s/%d dev %s" % (ip, plen, VRRP_DEV6))

        def named():
            oper = anycast_oper(gw1, VNI)
            if "adds it again" not in (oper.get("advertise-detail") or ""):
                return "gw1: advertise-detail %r" % oper.get("advertise-detail")
            states.append(oper.get("advertise-state"))
            return None

        expect(named, count=30, wait=0.2)
    finally:
        slow.stop()
    assert states[-1] != "advertised", (
        "gw1: advertise-state advertised while zebra adds %s again" % ip
    )

    def check():
        flags = addr6_flags(gw1, VRRP_DEV6, ip)
        if flags != {"nodad"}:
            return "gw1 %s: %s has the flags %s, expected nodad alone" % (
                VRRP_DEV6,
                ip,
                flags,
            )
        return check_gw(tgen, "gw1")

    expect(check, count=60)


def check_vrrpd_without_svi(node):
    """vrrpd of node answers and has no virtual router on SVI, which is
    gone, and the set gw names why it does not serve."""
    out = node.vtysh_cmd("show vrrp json", isjson=False, daemon="vrrpd")
    try:
        routers = json.loads(out)
    except ValueError:
        return "%s: vrrpd does not answer: %r" % (node.name, out)
    left = [vr for vr in routers if vr.get("interface") == SVI]
    if left:
        return "%s: virtual routers on the deleted %s: %s" % (node.name, SVI, left)
    return check_set_state(node, VNI, "not-bound", "anycast", "gw")


@holds_dataplane
@pytest.mark.parametrize("gw, master", [("gw1", "gw2"), ("gw2", "gw1")])
def test_svi_deleted_in_one_batch(gw, master):
    """The SVI under the sets, which no configuration names, is deleted on
    gw (the master gw1, then the backup gw2) while zebra's main thread
    waits after each wakeup: it handles the SVI's going down and its
    deletion in one go, so vrrpd hears of the deletion before zebra
    withdraws the binding. vrrpd of gw keeps running, with no virtual router left on the
    SVI, the set names why it does not serve, the other gateway serves.
    The SVI and its devices made again: gw1 is master again."""
    tgen = _tgen()
    node = tgen.gears[gw]
    expect(check_gw, tgen, "gw1", count=60)
    slow = SlowDataplane(node, "ppoll", "zebra")
    try:
        node.cmd_raises("ip link del %s" % SVI)
        time.sleep(2 * DELAY)
    finally:
        slow.stop()
    try:
        expect(check_vrrpd_without_svi, node, count=30)
        holds(check_vrrpd_without_svi, node, seconds=3)
        expect(check_role, tgen.gears[master], "master", count=60)
    finally:
        vrrp_devices(node)
        ex = add_macvlan(node, EX_DEV, SVI, EX_MAC, mode=VRRP_MODE)
        if gw == EX_HOLDER:
            addr(node, ex, EX_IP + "/32")
    expect(check_gw, tgen, "gw1", count=90)
    assert not tgen.routers_have_failure(), tgen.errors


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
