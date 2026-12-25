#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A row of the bridge that zebra reads names the bridge it is in.

zebra asks the kernel for the rows of a bridge while it still has messages of
the kernel to handle. The answer is of now: it can hold the row of a port that
moved into the bridge, and zebra has the message of the move still to come. The
host belongs to the bridge domain of the bridge the row is in, never to the
one of the bridge the port was in.

leaf2 has a second bridge br2 with bridge domain 300, on VLAN 100 as bridge
domain 100 is on the bridge "bridge". The port of a host moves from br2 to
"bridge". zebra is stopped meanwhile, and the messages between the one that
makes it read and the one of the move are many.
"""

import os
import re
import signal
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413,W0611
from lib.topolog import logger

from irb_receive_common import FRAME, leaf_python
from owned_macs_common import (
    LEAF_LO,
    ROOT,
    add_dummy,
    check_link,
    check_ready,
    edit_ok,
    expect,
    fdb_rows,
    running,
    services,
    setup_module,
    teardown_module,
    vpls,
    zebra_log,
    zebra_mac,
)

# more than zebra takes off its socket at once
MESSAGES = 8000


def second_bridge(leaf):
    "br2 with bridge domain 300 in VLAN 100."
    for cmd in (
        "ip link add br2 type bridge stp_state 0 vlan_filtering 1 mcast_snooping 0",
        "ip link set br2 addrgenmode none",
        "ip link set br2 up",
        "ip link add vxlan300 type vxlan id 300 dstport 4790 local %s nolearning"
        % LEAF_LO[leaf.name],
        "ip link set vxlan300 master br2 addrgenmode none",
        "bridge vlan del vid 1 dev vxlan300",
        "bridge vlan add vid 100 dev vxlan300 pvid untagged",
        "bridge link set dev vxlan300 learning off",
        "ip link set vxlan300 up",
    ):
        leaf.cmd_raises(cmd)
    edit_ok(leaf, "merge", ROOT, services(vpls(300)))


def port_to(leaf, port, bridge):
    leaf.cmd_raises("ip link set %s master %s" % (port, bridge))
    leaf.cmd_raises("bridge vlan add vid 100 dev %s pvid untagged" % port)


def check_learned(leaf, vni, mac, port):
    m = zebra_mac(leaf, vni, mac) or {}
    if m.get("type") == "local" and m.get("intf") == port:
        return None
    return "%s vni %d %s: %s, expected local on %s" % (leaf.name, vni, mac, m, port)


def check_unknown(leaf, vni, mac):
    m = zebra_mac(leaf, vni, mac)
    return "%s vni %d %s: %s, expected none" % (leaf.name, vni, mac, m) if m else None


def host_sends(leaf, mac):
    leaf_python(leaf, FRAME, mac, "hostp")


def test_evpn_convergence():
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    expect(check_ready, tgen)
    second_bridge(leaf2)
    leaf2.cmd_raises("ip link add hostp type veth peer name hostb")
    for dev in ("hostp", "hostb"):
        leaf2.cmd_raises("ip link set %s addrgenmode none up" % dev)
    port_to(leaf2, "hostb", "br2")

    def vni300():
        out = leaf2.vtysh_cmd("show evpn vni 300 json", isjson=True)
        ok = out.get("vlan") == 100 and out.get("bridge") == "br2"
        return None if ok else "leaf2 vni 300: %s" % out

    expect(vni300)


def test_host_of_a_port_that_moves():
    """A host is learned where its port is, and moves with the port to the
    other bridge: the plain case, one message behind the other."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:06:01"
    host_sends(leaf2, mac)
    expect(check_learned, leaf2, 300, mac, "hostb")
    port_to(leaf2, "hostb", "bridge")
    host_sends(leaf2, mac)
    expect(check_learned, leaf2, 100, mac, "hostb")
    expect(check_unknown, leaf2, 300, mac)
    port_to(leaf2, "hostb", "br2")


def test_row_read_ahead_of_the_move():
    """zebra reads the row of the host in "bridge" while it has the port in
    br2: the host is never learned in bridge domain 300."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:06:02"
    add_dummy(leaf2, "filler", "02:aa:00:00:06:10")
    batch = os.path.join(tgen.logdir, "filler.txt")
    with open(batch, "w") as f:
        for i in range(MESSAGES):
            f.write("link set filler alias n%d\n" % i)
    expect(check_link, leaf2, "hostb", None, "br2")
    since = len(zebra_log(leaf2))
    zebra = leaf2.claim_locked_pidfile("/var/run/frr/zebra.pid")
    assert zebra is not None, "zebra does not run on leaf2"
    assert zebra.signal(signal.SIGSTOP), "zebra on leaf2 exited"
    try:
        # makes zebra read VLAN 100 of "bridge"
        leaf2.cmd_raises("bridge vlan del vid 100 dev vxlan0")
        leaf2.cmd_raises("bridge vlan add vid 100 dev vxlan0")
        leaf2.cmd_raises("bridge vlan add vid 100 dev vxlan0 tunnel_info id 100")
        leaf2.cmd_raises("ip -batch %s" % batch)
        port_to(leaf2, "hostb", "bridge")
        host_sends(leaf2, mac)
        assert [r for r in fdb_rows(leaf2, mac) if r.get("master") == "bridge"]
    finally:
        assert zebra.signal(signal.SIGCONT), "zebra on leaf2 exited"
    expect(check_learned, leaf2, 100, mac, "hostb")
    lines = [x for x in zebra_log(leaf2)[since:] if mac in x]
    logger.info("what zebra did with the MAC:\n%s", "\n".join(lines[:40]))
    assert check_unknown(leaf2, 300, mac) is None
    wrong = [x for x in lines if re.search(r"VNI 300\b|L2-VNI 300\b", x)]
    assert not wrong, "learned in bridge domain 300 first: %s" % wrong[:5]
