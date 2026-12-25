#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A takeover while zebra has much to write. gw1 at priority 150 is master of the
vrrp set gw, gw2 at 100 backup, vrrpd on both. A speaker on the spine gives gw2
the routes of many MACs of the other bridge domain, all behind leaf3.

gw2 stops hearing gw1's advertisements and becomes master, hears them again and
is backup, several times: while the routes load and are withdrawn, and while
all the rows of these MACs have to be written again because their VLAN lost its
VNI and got it back. Each time the bridge's own entry of the set's MAC comes
and the row to gw1 comes back within a short time from vrrpd's word on, however
many rows of others wait, and also while zebra takes no routes since its queue
is full.
"""

import json
import os
import re
import subprocess
import sys
import time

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
    HOSTS,
    NODE_LO,
    ROOT,
    ROUTED_VNI,
    VNI,
    VRRP_MAC4,
    check_master,
    check_role,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    node_dataplane,
    start,
    vrrp_set,
)
from irb_edge_common import vni_map

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
AS = 65000
SPEAKER = "10.20.1.254"
MACS = 20000
TAKEOVERS = 5
# an advertisement each 0.2 s: gw2 is master 0.7 s after the last one it hears
INTERVAL = 20
# from vrrpd's word to the row in the kernel. In its turn behind the rows of
# the others it would take as long as they do
LIMIT = 0.5
# the messages zebra takes before it waits for its meta queue (rib zapi-packets)
QUEUE = 1000

DROP_ADVERTS = "protocol ip pref 8 u32 match ip protocol 112 0xff action drop"
DROP_ADVERTS6 = "protocol ipv6 pref 9 u32 match ip6 protocol 112 0xff action drop"

SPEAKER_CODE = r"""
import struct, sys, threading
import bgp_evpn_inject as bgp

local, peer, local_as, vtep, vni, count = sys.argv[1:7]
bgp.MATCH_VNI = int(vni)
# a keepalive each 3 s: gw2's own hold time is 9 s
bgp.HOLD = 9
communities = struct.pack("!BBHI", 0, 2, int(local_as), int(vni))
communities += struct.pack("!BBIH", 3, 0x0C, 0, 8)
lock = threading.Lock()
sock = bgp.establish_with_retry(local, peer, int(local_as), bgp.time.time() + 60)


def drain():
    while sock.recv(1 << 16):
        pass


threading.Thread(target=drain, daemon=True).start()
threading.Thread(target=bgp.keepalives, args=(sock, lock), daemon=True).start()
print("ready", flush=True)
for line in sys.stdin:
    for at in range(0, int(count), 90):
        routes = [
            bgp.mac_only(local, 1, mac="02:aa:00:%02x:%02x:%02x" % (i >> 16, i >> 8 & 255, i & 255))
            for i in range(at, min(at + 90, int(count)))
        ]
        if line.strip() == "announce":
            message = bgp.update_message(vtep, routes, communities)
        else:
            message = bgp.withdraw_message(routes)
        with lock:
            sock.sendall(message)
    print("sent", flush=True)
"""

# the times of the kernel's messages about the rows of one MAC, and how many
# there were of others in each 10 ms
WATCH_CODE = r"""
import json, select, socket, struct, sys, time

mac = bytes.fromhex(sys.argv[1].replace(":", ""))
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
s.setsockopt(socket.SOL_SOCKET, 33, 1 << 28)
s.bind((0, 0x4))
events, others = [], {}
print("ready", flush=True)
while True:
    r, _, _ = select.select([s, sys.stdin], [], [])
    if s not in r:
        break
    data = s.recv(1 << 16)
    now = time.time()
    if data[16] != socket.AF_BRIDGE:
        continue
    if data[32:38] != mac:
        others[int(now * 100)] = others.get(int(now * 100), 0) + 1
        continue
    state, flags = struct.unpack("HB", data[24:27])
    vlan, at = 0, 28
    while at + 4 <= len(data):
        length, kind = struct.unpack("HH", data[at : at + 4])
        if length < 4:
            break
        if kind == 5:
            vlan = struct.unpack("H", data[at + 4 : at + 6])[0]
        at += (length + 3) & ~3
    new = struct.unpack("H", data[4:6])[0] == 28
    events.append([now, vlan, new, bool(state & 0x80), flags])
print(json.dumps([events, others]))
"""


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    def dataplane(node):
        if node.name in GATEWAYS:
            gateway_dataplane(node)
        else:
            node_dataplane(node)

    start(mod, dataplane, vrrpd=GATEWAYS, hosts=HOSTS)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def python(node, code, *args):
    "Run code in node's namespace until its input ends, once it says ready."
    proc = node.popen(
        ["python3", "-c", code] + [str(a) for a in args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=dict(os.environ, PYTHONPATH=os.path.join(CWD, "../lib")),
    )
    line = proc.stdout.readline().strip()
    assert line == "ready", "%s: %s %s" % (node.name, line, proc.stderr.read())
    return proc


def hears(gw, on):
    "Whether gw hears the advertisements of the other gateway."
    if on:
        gw.cmd_raises("tc filter del dev vxlan0 ingress")
        return
    for f in (DROP_ADVERTS, DROP_ADVERTS6):
        gw.cmd_raises("tc filter add dev vxlan0 ingress %s" % f)


def words(gw, offset):
    "[(time, master or not)] of the IPv4 virtual router, by vrrpd's log after offset."
    found = []
    with open(os.path.join(gw.gearlogdir, "vrrpd.log"), "rb") as log:
        log.seek(offset)
        text = log.read().decode(errors="replace")
    for m in re.finditer(
        r"^(\d+/\d+/\d+ \d+:\d+:\d+)\.(\d{6}) [^\n]*IPv4[^\n]* -> (\w+)$",
        text,
        re.MULTILINE,
    ):
        at = time.mktime(time.strptime(m.group(1), "%Y/%m/%d %H:%M:%S"))
        found.append((at + int(m.group(2)) / 1e6, m.group(3) == "Master"))
    return found


def rows_there(node):
    "The rows of the many MACs on node's bridge."
    out = node.cmd_raises(
        "bridge fdb show br bridge | grep -c '^02:aa:.* vlan ' || true"
    )
    return int(out)


def row_follows(gw, to_peer):
    "The bridge's row of the set's MAC is the one to the peer, or its own entry."
    out = gw.cmd("bridge fdb get %s br bridge vlan %d" % (VRRP_MAC4, VNI))
    if ("dev vxlan0" in out) != to_peer or "dev" not in out:
        return "%s: the row of %s: %s" % (gw.name, VRRP_MAC4, out.strip())
    return None


def all_there(node, count):
    got = rows_there(node)
    return None if got == count else "%s has %d rows of %d" % (node.name, got, count)


def test_config():
    "gw1 is master, gw2 has a session with the speaker."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for gw in GATEWAYS:
        vrrp = {"priority": PRIORITY[gw], "advertisement-interval": INTERVAL}
        edit_ok(
            tgen.gears[gw],
            "merge",
            ROOT,
            gateway_services(gw, sets=[vrrp_set(vrrp)]),
        )
    expect(check_master, tgen, "gw1", count=60)
    gw2 = tgen.gears["gw2"]
    edit_ok(
        gw2,
        "merge",
        "/frr-vrf:vrf[name='default']/frr-bgp:bgp",
        {
            "frr-bgp:bgp": {
                "neighbor": [
                    {
                        "address": SPEAKER,
                        "remote-as": AS,
                        "address-family": {"l2vpn-evpn": {"admin-state": "enable"}},
                    }
                ]
            }
        },
    )
    gw2.cmd_raises("tc qdisc add dev vxlan0 clsact")
    # a line for each row is no work of a node in use
    gw2.vtysh_cmd("no debug zebra vxlan\nno debug zebra events\nno debug bgp zebra")
    edit_ok(
        gw2,
        "merge",
        "/frr-system:system",
        {"frr-system:system": {"logging": {"timestamp-precision": 6}}},
    )


def takeovers(gw2, busy):
    """gw2 becomes master and backup again while busy() begins something, until
    there were TAKEOVERS of them. {what: [(seconds from vrrpd's word to the row,
    messages about rows of others around it)]}"""
    log = os.path.join(gw2.gearlogdir, "vrrpd.log")
    offset = os.path.getsize(log)
    watch = python(gw2, WATCH_CODE, VRRP_MAC4)
    for i in range(TAKEOVERS):
        for role, on in (("master", False), ("backup", True)):
            if on:
                busy(2 * i + 1)
            hears(gw2, on)
            if not on:
                # shortly before gw2 misses the third advertisement
                time.sleep(3 * INTERVAL / 100.0 - 0.1)
                busy(2 * i)
            expect(check_role, gw2, role, count=30)
            # each word has its row before the next one comes
            expect(row_follows, gw2, on, count=30)
            time.sleep(0.3)
    out, err = watch.communicate(timeout=60)
    assert watch.returncode == 0, err
    events, others = json.loads(out)
    found = {"master": [], "backup": []}
    for at, master in words(gw2, offset):
        # on: the bridge's own entry. off: any row that is not. vrrpd tells
        # zebra shortly before it writes the line
        row = [
            ev[0]
            for ev in events
            if ev[1] == VNI and ev[2] and ev[3] == master and ev[0] >= at - 0.02
        ]
        near = sum(
            n for ms, n in others.items() if at - 0.05 <= int(ms) / 100.0 <= at + 0.25
        )
        took = row[0] - at if row else None
        found["master" if master else "backup"].append((took, near))
    return found


def judged(name, found, alone=False):
    "Each word had its row in time. alone: no rows of others are written then."
    for what, seen in found.items():
        logger.info(
            "%s, %s: %s"
            % (
                name,
                what,
                ", ".join(
                    "none (%d)" % n if t is None else "%.1f ms (%d)" % (t * 1000, n)
                    for t, n in seen
                ),
            )
        )
    for what, seen in found.items():
        assert len(seen) == TAKEOVERS, "%s, %s: %s" % (name, what, seen)
        # one that met no other work says nothing
        assert alone or any(n for _, n in seen), "%s, %s: nothing else to do" % (
            name,
            what,
        )
        late = [s for s in seen if s[0] is None or s[0] > LIMIT]
        assert not late, "%s, %s: %s" % (name, what, late)


def test_takeover_quiet():
    "The same with nothing else to do: the row is there soon."
    tgen = _tgen()
    found = takeovers(tgen.gears["gw2"], lambda _i: None)
    for what, seen in found.items():
        logger.info(
            "quiet, %s: %s", what, ["%.1f ms" % ((t or -1) * 1000) for t, _ in seen]
        )
        assert len(seen) == TAKEOVERS, (what, seen)
        assert all(t is not None and t < LIMIT for t, _ in seen), (what, seen)


def test_takeover_while_routes_load():
    "The routes of many MACs come and go again."
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    speaker = python(
        tgen.gears["spine"],
        SPEAKER_CODE,
        SPEAKER,
        "10.20.1.2",
        AS,
        NODE_LO["leaf3"],
        ROUTED_VNI,
        MACS,
    )
    tgen.speaker = speaker

    def load(i):
        speaker.stdin.write("withdraw\n" if i % 2 else "announce\n")
        speaker.stdin.flush()

    judged("routes load", takeovers(gw2, load))
    load(0)
    expect(all_there, gw2, MACS, count=120)


def queue_is_full(node):
    "zebra's meta queue has no room for another message of bgpd."
    size = json.loads(node.vtysh_cmd("show zebra metaq json"))["currentSize"]
    return None if size >= QUEUE else "%s: %d items queued" % (node.name, size)


def test_takeover_while_the_queue_is_full():
    """zebra's meta queue is full of bgpd's words and does not get shorter, and
    bgpd waits with more. vrrpd's word puts nothing there and does not wait."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    gw2.vtysh_cmd("zebra test metaq disable")
    try:
        tgen.speaker.stdin.write("withdraw\n")
        tgen.speaker.stdin.flush()
        expect(queue_is_full, gw2, count=60)
        judged("the queue is full", takeovers(gw2, lambda _i: None), alone=True)
        # it was full all the time
        assert queue_is_full(gw2) is None
        assert rows_there(gw2) > 0
    finally:
        gw2.vtysh_cmd("no zebra test metaq disable")
    expect(all_there, gw2, 0, count=120)
    tgen.speaker.stdin.write("announce\n")
    tgen.speaker.stdin.flush()
    expect(all_there, gw2, MACS, count=120)


def test_takeover_while_rows_are_due():
    "Their VLAN loses its VNI and gets it back: all their rows are due at once."
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    expect(all_there, gw2, MACS, count=120)

    def remap(i):
        vni_map(gw2, ROUTED_VNI, add=bool(i % 2))

    judged("rows are due", takeovers(gw2, remap))
    expect(all_there, gw2, MACS, count=120)
    tgen.speaker.communicate(timeout=60)


def test_memory_leaks():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
