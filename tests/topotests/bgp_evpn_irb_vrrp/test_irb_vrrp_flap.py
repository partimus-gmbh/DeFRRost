#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The backup of a redundancy-mode vrrp set after a flap below its devices.

vrrpd on both gateways, gw1 at priority 150 (master), gw2 at 100 (backup).
zebra holds gw2's macvlans protodown. A flap of the SVI, of the bridge or of
all ports of the bridge, shorter than vrrpd's master down interval, never
makes gw2 master and gives the macvlans their carrier back.

After the flap gw2 is the backup it was: roles, protodown with zebra's
reason, the drop filters, no address of the set on a device, gw1's routes.
It answers no ARP request, neighbor solicitation or echo request for the
set's addresses, and routes nothing sent to the set's MAC. The set's IPv6
side is the bridge domain's router advertisement source: gw2 sends none.
What gw2 sends is taken from its SVI (flap_common), what a host behind it
gets from the host's port. A failover to gw2 and back holds the macvlans
anew: they have no carrier once gw2 is backup again.
"""

import os
import sys
import time

from functools import partial

import pytest

from scapy.all import rdpcap
from scapy.layers.inet6 import ICMPv6MLReport2
from scapy.layers.l2 import Ether

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import get_topogen
from lib.topolog import logger

from flap_common import (
    SentWatch,
    answers_for,
    carrier,
    check_carrier,
    flap,
    sent_with,
    summary,
)
from irb_edge_common import echo_routers, keep_bgp, ping
from vrrp_common import (
    GATEWAYS,
    HOSTS,
    ROOT,
    ROUTED_HOST,
    ROUTED_VNI,
    SVI,
    VLL,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MAC4,
    VRRP_MAC6,
    access_port,
    check_master,
    check_role,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    irb_routed,
    irb_vrrp,
    node_dataplane,
    services,
    start,
    unique_mac,
    vip,
    vip6,
    vpls,
    vrrp_set,
    vrrpd_status,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
H4 = ROUTED_HOST["h4"]["ip"]
HOST6 = {"h1": "2001:db8:100::21", "h2": "2001:db8:100::22"}
DEVS = (VRRP_DEV4, VRRP_DEV6)
MACS = (VRRP_MAC4, VRRP_MAC6)
FLAPS = {
    "svi": (SVI,),
    "bridge": ("bridge",),
    "ports": ("gw2-eth1", "vxlan0"),
}
# the kernel reports the groups of a device that has its carrier back for this long
REPORTS = 1.0
# what gw2 did in and after each flap, by its cause
SEEN = {}


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
        # an SVI keeps its IPv6 addresses through the flap, as an operator's
        # network configuration would put them back
        for dev in (SVI, "vlan%d" % ROUTED_VNI):
            node.cmd_raises("sysctl -w net.ipv6.conf.%s.keep_addr_on_down=1" % dev)
    else:
        node_dataplane(node)
        access_port(node, "leaf3-eth2", ROUTED_VNI)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane, vrrpd=GATEWAYS, hosts=dict(HOSTS, **ROUTED_HOST))
    for h, address in HOST6.items():
        dev = "%s-eth0" % h
        host = tgen.gears[h]
        host.cmd_raises("sysctl -w net.ipv6.conf.%s.disable_ipv6=0" % dev)
        host.cmd_raises("ip -6 addr add %s/64 dev %s nodad" % (address, dev))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def configure(node, priority):
    """The vrrp set at priority as the source of router advertisements. An
    advertisement every 3 seconds: no flap here lasts for three of them."""
    irb = irb_vrrp(
        node.name,
        sets=[vrrp_set({"priority": priority, "advertisement-interval": 300})],
    )
    irb["router-advertisement"] = {"max-interval": 4, "min-interval": 3}
    irb["advertise-router-flag"] = "enable"
    config = services(vpls(VNI, irb), vpls(ROUTED_VNI, irb_routed(node.name)))
    edit_ok(node, "replace", ROOT, keep_bgp(node, config))


def test_convergence():
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for gw in GATEWAYS:
        configure(tgen.gears[gw], PRIORITY[gw])
    expect(check_master, tgen, "gw1", count=60)
    expect(check_carrier, tgen.gears["gw2"], DEVS, False)


def reach(tgen):
    "h2 resolves the set's addresses anew, reaches them and h4 through them."
    h2 = tgen.gears["h2"]
    h2.cmd_raises("ip neigh flush dev h2-eth0")
    for target in (vip(VNI), vip6(VNI), H4):
        r = ping(h2, target)
        if r:
            return "h2 -> %s: %s" % (target, r)
    return None


def through_flap(cause):
    """gw2 through one flap of cause, once per module: the frames it sent
    out of its SVI and those h2 got with a MAC of the set, what gw2 routed
    of h2's requests, vrrpd's states and the carriers of the devices."""
    if cause in SEEN:
        return SEEN[cause]
    tgen = get_topogen()
    gw2, h2 = tgen.gears["gw2"], tgen.gears["h2"]
    # the flap before may have left the devices with a carrier
    for dev in DEVS:
        gw2.cmd_raises("ip link set %s protodown on" % dev)
    expect(check_carrier, gw2, DEVS, False)
    expect(check_master, tgen, "gw1", count=60)
    expect(reach, tgen)

    path = os.path.join(tgen.logdir, "flap-%s-h2.pcap" % cause)
    capture = start_capture(
        h2, "h2-eth0", path, " or ".join("ether src %s" % m for m in MACS)
    )
    watch = SentWatch(gw2, SVI)
    begin = time.time()
    try:
        flap(gw2, FLAPS[cause], SVI)
        back = time.time() - begin
        roles = [vrrpd_status(gw2)]
        returned = carrier(gw2, VRRP_DEV4), carrier(gw2, VRRP_DEV6)
        expect(check_master, tgen, "gw1", count=60)
        expect(reach, tgen)
        routed = echo_routers(tgen, "h2", H4, "h4")
        roles.append(vrrpd_status(gw2))
        _, held = topotest.run_and_expect(
            partial(check_carrier, gw2, DEVS, False), None, count=30, wait=1
        )
        show = gw2.vtysh_cmd("show interface %s json" % VRRP_DEV4, isjson=True)
    finally:
        sent = watch.stop()
        stop_capture(h2, capture, path)
    SEEN[cause] = {
        "begin": begin,
        "back": back,
        "sent": sent,
        "host": [bytes(p[Ether]) for p in rdpcap(path)],
        "roles": roles,
        "returned": returned,
        "routed": routed,
        "held": held,
    }
    logger.info(
        "%s: back after %.2f s, roles %s, carrier %s, held again %s,"
        " sent with a set's MAC %s, show %s",
        cause,
        back,
        roles,
        returned,
        held,
        ["%.2f s %s" % (t - begin, p.summary()) for t, p in sent_with(sent, MACS)],
        {k: v for k, v in show.get(VRRP_DEV4, {}).items() if not isinstance(v, list)},
    )
    return SEEN[cause]


@pytest.mark.parametrize("cause", FLAPS)
def test_backup_serves_nothing_after_flap(cause):
    """gw2 does not become master, answers for none of the set's addresses
    and routes none of h2's requests. An SVI that was down has no IPv6
    link-local for a moment: the IPv6 instance waits for it."""
    tgen = _tgen()
    seen = through_flap(cause)
    for roles in seen["roles"]:
        assert "Master" not in roles.values(), "gw2 became master: %s" % seen["roles"]
    answered = answers_for(seen["sent"], (vip(VNI), vip6(VNI), VLL))
    assert not answered, "gw2 answered for the set: %s" % summary(answered)
    assert not seen["routed"].get(unique_mac("gw2", ROUTED_VNI)), seen["routed"]
    assert seen["routed"].get(unique_mac("gw1", ROUTED_VNI)), seen["routed"]
    r = check_role(tgen.gears["gw2"], "backup")
    assert r is None, r


def test_role_change_holds_again():
    "gw2 master and backup again after a flap: its devices have no carrier."
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    flap(gw2, FLAPS["svi"], SVI)
    expect(check_master, tgen, "gw1", count=60)
    configure(gw2, 200)
    expect(check_master, tgen, "gw2", count=60)
    configure(gw2, PRIORITY["gw2"])
    expect(check_master, tgen, "gw1", count=60)
    expect(check_carrier, gw2, DEVS, False)


@pytest.mark.parametrize("cause", FLAPS)
def test_backup_sends_nothing_with_the_sets_macs(cause):
    """No frame leaves gw2 with a MAC of the set as source: a switch between
    the gateways and a host would learn the MAC toward the backup. The kernel's
    reports of its multicast groups are not zebra's to stop: they go with the
    carrier, before anybody hears of it."""
    seen = through_flap(cause)
    sent = [
        (t, p)
        for t, p in sent_with(seen["sent"], MACS)
        if not (ICMPv6MLReport2 in p and t - seen["begin"] < seen["back"] + REPORTS)
    ]
    at_host = [p for p in sent if bytes(p[1]) in seen["host"]]
    assert not sent, "gw2 sent %d frames, %d of them seen by h2: %s" % (
        len(sent),
        len(at_host),
        summary(sent),
    )


@pytest.mark.parametrize("cause", FLAPS)
def test_backup_devices_held_again(cause):
    "The devices that zebra holds protodown have no carrier after the flap."
    seen = through_flap(cause)
    assert seen["held"] is None, "30 seconds after the flap: %s" % seen["held"]
