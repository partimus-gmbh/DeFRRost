#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A protodown macvlan whose lower device flaps, without FRR.

No daemon runs. Node kb has what a backup of a vrrp set has: a VLAN-aware
bridge br0 with the ports p1 (host h1) and p2, the SVI vlan100 on it, and on
the SVI the bridge mode macvlans gw4 and gw6 with the VRRP MACs, protodown.
What flaps is the SVI, the bridge, or all ports of the bridge.

- Protodown takes the carrier when it is set. Whether a flap below gives the
  macvlan its carrier back while it is protodown depends on the kernel: 7.0
  and 7.1 do, 7.4 does not. The module measures it, logs it, and expects the
  same of each kind of flap.
- With its carrier back and the gateway's addresses on it, the macvlan
  answers ARP and neighbor solicitations for them, as if not protodown.
- With its carrier back and no address it answers nothing, but it sends: the
  kernel reports the device's multicast groups again, with the VRRP MAC as
  source.
- Protodown set once more, though it is on, takes the carrier again.
"""

import json
import os
import sys

from functools import partial

import pytest

from scapy.layers.l2 import Ether

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen
from lib.topolog import logger

from flap_common import (
    SentWatch,
    answers_for,
    carrier,
    check_carrier,
    flap,
    reports,
    sent_with,
    summary,
)

pytestmark = [pytest.mark.mgmtd]

V4 = "00:00:5e:00:01:02"
V6 = "00:00:5e:00:02:02"
GW4 = "10.0.0.254"
GW6 = "2001:db8:100::254"
DEVS = ("gw4", "gw6")

FLAPS = {"svi": ("vlan100",), "bridge": ("br0",), "ports": ("p1", "p2")}


def build_topo(tgen):
    for name in ("kb", "h1", "h2"):
        tgen.add_router(name)
    tgen.add_link(tgen.gears["kb"], tgen.gears["h1"], "p1", "eth0")
    tgen.add_link(tgen.gears["kb"], tgen.gears["h2"], "p2", "eth0")


def setup_kb(kb):
    for cmd in (
        "sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1",
        "sysctl -qw net.ipv6.conf.default.accept_dad=0",
        "ip link add red type vrf table 10",
        "ip link set red up",
        "ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0"
        " stp_state 0 mcast_snooping 0",
        "ip link set br0 address 02:00:00:00:00:01 addrgenmode none",
        "bridge vlan add dev br0 vid 100 self",
        "ip link set br0 up",
    ):
        kb.cmd_raises(cmd)
    for port in ("p1", "p2"):
        kb.cmd_raises("ip link set %s master br0" % port)
        kb.cmd_raises("bridge vlan add dev %s vid 100 pvid untagged" % port)
        kb.cmd_raises("ip link set %s up" % port)
    for cmd in (
        "ip link add link br0 name vlan100 address 02:00:00:00:00:02 type vlan id 100",
        "ip link set vlan100 master red",
        "sysctl -qw net.ipv4.conf.vlan100.arp_ignore=1",
        "sysctl -qw net.ipv6.conf.vlan100.keep_addr_on_down=1",
        "ip addr add 10.0.0.2/24 dev vlan100",
        "ip addr add 2001:db8:100::2/64 dev vlan100 nodad",
        "ip link set vlan100 up",
    ):
        kb.cmd_raises(cmd)
    for dev, vmac in (("gw4", V4), ("gw6", V6)):
        kb.cmd_raises("ip link add link vlan100 name %s type macvlan mode bridge" % dev)
        kb.cmd_raises("ip link set %s address %s addrgenmode none" % (dev, vmac))
        kb.cmd_raises("ip link set %s master red" % dev)
        kb.cmd_raises("sysctl -qw net.ipv4.conf.%s.arp_ignore=1" % dev)
        kb.cmd_raises("ip link set %s up" % dev)


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    setup_kb(tgen.gears["kb"])
    for i, name in enumerate(("h1", "h2")):
        host = tgen.gears[name]
        host.cmd_raises("ip link set eth0 up")
        host.cmd_raises("ip addr add 10.0.0.%d/24 dev eth0" % (10 + i))
        host.cmd_raises("ip addr add 2001:db8:100::%d/64 dev eth0 nodad" % (10 + i))
    logger.info("kernel under test: %s", tgen.gears["kb"].cmd_raises("uname -r"))
    yield tgen
    tgen.stop_topology()


def hold(kb, addresses):
    "The devices protodown and without carrier, with the addresses or without."
    for dev in DEVS:
        kb.cmd_raises("ip addr flush dev %s" % dev)
        kb.cmd_raises("ip link set %s protodown off" % dev)
        kb.cmd_raises("ip link set %s protodown on" % dev)
    if addresses:
        kb.cmd_raises("ip addr add %s/32 dev gw4" % GW4)
        kb.cmd_raises("ip addr add %s/128 dev gw6 nodad" % GW6)
    wait_carrier(kb, False)


def wait_carrier(kb, want):
    _, result = topotest.run_and_expect(
        partial(check_carrier, kb, DEVS, want), None, count=50, wait=0.1
    )
    assert result is None, result


def resolved(h1):
    "The MACs h1 resolves the gateway's addresses to, None for no answer."
    out = []
    for fam, address in (("-4", GW4), ("-6", GW6)):
        h1.cmd_raises("ip %s neigh flush dev eth0" % fam)
        h1.net.cmd_status("ping %s -q -c 2 -i 0.2 -W 1 %s" % (fam, address), warn=False)
        entries = json.loads(
            h1.cmd_raises("ip -j %s neigh show dev eth0" % fam) or "[]"
        )
        macs = [e.get("lladdr") for e in entries if e.get("dst") == address]
        out.append(macs[0] if macs else None)
    return tuple(out)


def reporters(watch):
    "The VRRP MACs a multicast listener report was sent with so far."
    return {p[Ether].src for _, p in reports(sent_with(watch.frames(), (V4, V6)))}


@pytest.fixture(scope="module")
def regains(tgen):
    """Whether the kernel under test gives a protodown macvlan its carrier
    back in a flap of the SVI."""
    kb = tgen.gears["kb"]
    hold(kb, addresses=False)
    flap(kb, FLAPS["svi"], "vlan100")
    topotest.run_and_expect(
        partial(check_carrier, kb, DEVS, True), None, count=20, wait=0.1
    )
    got = {carrier(kb, dev) for dev in DEVS}
    assert got in ({(True, True)}, {(False, True)}), got
    logger.info("carrier back while protodown: %s", (True, True) in got)
    return (True, True) in got


def flap_held(kb, cause, regains):
    """Flap below the held devices: they are protodown still, with or
    without carrier as the kernel under test does it."""
    flap(kb, FLAPS[cause], "vlan100")
    if regains:
        wait_carrier(kb, True)
    result = check_carrier(kb, DEVS, regains)
    assert result is None, result


@pytest.mark.parametrize("cause", FLAPS)
def test_addresses_answered_with_carrier(tgen, regains, cause):
    """A device that got its carrier back answers for the addresses on it,
    though it is protodown, one that did not stays silent. Protodown set
    once more silences both, protodown off lets both answer."""
    kb, h1 = tgen.gears["kb"], tgen.gears["h1"]
    hold(kb, addresses=True)
    assert resolved(h1) == (None, None), "a protodown device answers before the flap"
    flap_held(kb, cause, regains)
    assert resolved(h1) == ((V4, V6) if regains else (None, None))
    for dev in DEVS:
        kb.cmd_raises("ip link set %s protodown on" % dev)
    wait_carrier(kb, False)
    assert resolved(h1) == (None, None), "protodown set again: a device still answers"
    for dev in DEVS:
        kb.cmd_raises("ip link set %s protodown off" % dev)
    assert resolved(h1) == (V4, V6), "a device without protodown does not answer"


@pytest.mark.parametrize("cause", FLAPS)
def test_reports_sent_with_carrier(tgen, regains, cause):
    """Without addresses the devices answer nothing after the flap. With
    their carrier back the kernel sends multicast listener reports with
    their MACs as source, without it nothing."""
    kb, h1 = tgen.gears["kb"], tgen.gears["h1"]
    hold(kb, addresses=False)
    watch = SentWatch(kb, "vlan100")
    assert resolved(h1) == (None, None)
    before = sent_with(watch.stop(), (V4, V6))
    assert not before, "sent before the flap: %s" % summary(before)

    watch = SentWatch(kb, "vlan100")
    flap_held(kb, cause, regains)
    assert resolved(h1) == (None, None), "a device without the address answers"
    want = {V4, V6} if regains else set()
    topotest.run_and_expect(partial(reporters, watch), want, count=100, wait=0.1)
    frames = watch.stop()
    assert not answers_for(frames, (GW4, GW6)), summary(frames)
    sent = sent_with(frames, (V4, V6))
    logger.info("%s: sent with a VRRP MAC: %s", cause, summary(sent))
    assert {p[Ether].src for _, p in sent} == want, summary(sent)
    assert [carrier(kb, dev) for dev in DEVS] == [(regains, True)] * 2
