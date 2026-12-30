#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A node with 10,000 hosts gets its first Ethernet segment, at a port that has none of
them. It is no news for the hosts: zebra tells bgpd nothing of them, and the other
leaf has every route all the time.

leaf1 of bgp_evpn_l3vni_way_out has 5,000 MACs at a port without a segment, each with
an IPv4 and an IPv6 address. None has answered for a while (STALE).
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_l3vni_way_out"))
sys.path.append(CWD)

# pylint: disable=C0413
import way_out as wo
from lib import topotest
from lib.evpn_segment import segment_ok, type3
from lib.topolog import logger
from neigh_rows_common import kind, rows

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the bridge of the bridge domain and its SVI
BRIDGE = "vb100"
SVI = "br100"
MACS = 5000


def host(n):
    high, low = divmod(n + 256, 256)
    # not that of an SVI, 02:00:00:0N:01:00
    mac = "02:00:00:0a:%02x:%02x" % (high, low)
    return mac, "10.101.%d.%d" % (high, low), "fd00:100::1:%x" % (n + 1)


ADDRESSES = {ip for n in range(MACS) for ip in host(n)[1:]}


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    # from gc_thresh2 on the kernel deletes rows that were not written for 5 s
    for family in ("ipv4", "ipv6"):
        for number, count in ((2, 4 * MACS), (3, 8 * MACS)):
            name = "net.%s.neigh.default.gc_thresh%d" % (family, number)
            topotest.sysctl_atleast(None, name, count, raises=True)
    tgen = wo.start(request.module.__name__)
    for name in ("leaf1", "leaf2"):
        topotest.neigh_gc_stale_time(tgen.gears[name], devs=[SVI])
    wo.run(
        tgen.gears["leaf1"],
        "ip link add hosts type dummy",
        f"ip link set hosts master {BRIDGE} up",
        "ip link add member type dummy",
        "ip link add hostbond1 type bond mode active-backup miimon 100",
        "ip link set member master hostbond1",
        "ip link set member up",
        f"ip link set hostbond1 master {BRIDGE} up",
    )
    yield tgen
    tgen.stop_topology()


def batch(leaf, tool, lines):
    path = os.path.join(leaf.gearlogdir, "batch")
    with open(path, "w", encoding="ascii") as out:
        out.write("\n".join(lines) + "\n")
    leaf.cmd_raises("%s -batch %s" % (tool, path))


def missing(tgen):
    "how many of the hosts leaf2 has no row for"
    found = rows(tgen.gears["leaf2"], SVI)
    return sum(kind(found.get(ip)) != "remote" for ip in ADDRESSES)


def said(leaf):
    "how often zebra has told bgpd of one of the hosts"
    log = os.path.join(leaf.gearlogdir, "zebra.log")
    out = leaf.cmd_raises(
        "grep -cE 'Send MACIP (Add|Del).* MAC 02:00:00:0a:' %s || true" % log
    )
    return int(out)


def test_hosts(tgen):
    leaf = tgen.gears["leaf1"]
    batch(
        leaf,
        "bridge",
        [
            "fdb replace %s dev hosts master static vlan 1" % host(n)[0]
            for n in range(MACS)
        ],
    )
    batch(
        leaf,
        "ip",
        [
            "neigh replace %s lladdr %s dev %s nud stale" % (ip, host(n)[0], SVI)
            for n in range(MACS)
            for ip in host(n)[1:]
        ],
    )
    _, left = topotest.run_and_expect(lambda: missing(tgen), 0, count=60, wait=5)
    assert left == 0, "leaf2 lacks %d hosts" % left


def test_first_segment(tgen):
    leaf = tgen.gears["leaf1"]
    before = said(leaf)
    begin = time.monotonic()
    segment_ok(leaf, "hostbond1", type3("44:38:39:ff:ee:01", 1))
    out = leaf.vtysh_cmd("show evpn es json", isjson=True)
    took = time.monotonic() - begin
    lost = [missing(tgen) for _ in range(10) if not topotest.sleep(1)]
    more = said(leaf) - before
    logger.info(
        "RESULT the segment and zebra's next answer: %.2f s, %d words to bgpd on the "
        "hosts, missing at leaf2 in ten looks: %s",
        took,
        more,
        lost,
    )
    assert out, "zebra shows no segment"
    assert not more, "zebra told bgpd %d times of a host" % more
    assert not any(lost), "leaf2 lacked so many hosts: %s" % lost


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
