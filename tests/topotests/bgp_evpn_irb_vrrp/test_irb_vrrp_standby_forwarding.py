#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
standby-forwarding of a vrrp set: a backup that routes what is sent to the
virtual MAC itself.

The topology is that of test_irb_vrrp_standby.py: gw1 at priority 150
(master), gw2 at 100 (backup), an L3VNI on both, h1 behind gw1, h2 behind gw2,
h3 behind leaf3, and h4 in the other subnet. Who routed a packet to h4 is told
by its source MAC.

- Unset and off, the backup drops its copy and the master routes, for the
  hosts behind the backup too. On, the backup routes for them, once.
- The backup has none of the set's addresses, its devices are protodown, and
  the master alone announces the MACs. The master's routes are taken in.
- A change of the role between two nodes that forward takes the bridge's own
  entry out on neither and writes no filter, and hosts lose next to nothing.
- The setting is each node's own, and each family follows its own instance.
- It ends with the backup's state: without vrrpd the node drops again.
- Reverse path filtering would drop IPv4 on a device without an address: such
  a backup stays closed and says why. It gives the bridge's own entry up also
  when the kernel refuses the filter, and closed is a backup whose entry the
  kernel refuses.
- It is refused where it has no meaning or would make packets twice: with
  another redundancy-mode, and on a set whose MACs are not advertised.
"""

import json
import os
import re
import signal
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen
from lib.topolog import logger

from lib.mgmt_edit import edits_refused
from vrrp_common import (
    DELIVERY_PREF,
    FAMILIES,
    FAMILY_DEV,
    FAMILY_MAC,
    GATEWAYS,
    HOSTS,
    NODE_LO,
    ROOT,
    ROUTED_HOST,
    ROUTED_VNI,
    SVI,
    VNI,
    VPLS,
    VRRP_DEV4,
    VRRP_MAC4,
    bd,
    bridge_local,
    check_addresses,
    check_delivery,
    check_master,
    check_protodown,
    check_remote_mac,
    check_role,
    check_vteps,
    delivery_handle,
    edit_ok,
    edit_refused,
    edits_ok,
    expect,
    gateway_services,
    holds,
    ingress_filters,
    start,
    type2,
    unique_ip,
    unique_mac,
    vip,
    vpls_merge,
    vrrp_oper,
    vrrp_set,
)
from irb_edge_common import (
    NetlinkWatch,
    Pinger,
    echo_routers,
    ip_vrf,
    loss_window,
    ping,
)
from test_irb_vrrp_standby import H4, L3VNI, PRIORITY, ZEBRA_PID, dataplane

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SET = VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']"
LEAF = SET + "/vrrp/standby-forwarding"
DROP_ADVERTS6 = "protocol ipv6 pref 9 u32 match ip6 protocol 112 0xff action drop"


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS, hosts=dict(HOSTS, **ROUTED_HOST))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    # each test puts back what it changed: one that failed stops none after it
    return get_topogen()


def set_vrrp(node, **leaves):
    "Leaves of the vrrp container of the set on node"
    anycast = {"name": "gw", "vrrp": leaves}
    edit_ok(node, "merge", ROOT, vpls_merge(VNI, {"irb": {"anycast": [anycast]}}))


def forwarding(node, value):
    "standby-forwarding on node: True, False or None for unset"
    if value is None:
        edit_ok(node, "remove", LEAF)
    else:
        set_vrrp(node, **{"standby-forwarding": value})


@pytest.fixture
def both_on():
    "standby-forwarding on both gateways, unset again behind the test"
    tgen = _tgen()
    try:
        for name in GATEWAYS:
            forwarding(tgen.gears[name], True)
        yield tgen
    finally:
        for name in GATEWAYS:
            unset(tgen.gears[name])
    expect(check_master, tgen, "gw1", count=60)


def unset(node):
    "The leaf goes, also in a build that does not know it"
    running = node.vtysh_cmd(
        "show mgmt get-data %s datastore running only-config json" % SET, isjson=True
    )
    if "standby-forwarding" in json.dumps(running):
        forwarding(node, None)


def routed_by(tgen, host):
    "{gateway: requests} of the five that host sends to h4, by who routed them"
    names = {unique_mac(gw, ROUTED_VNI): gw for gw in GATEWAYS}
    return {
        names.get(mac, mac): count
        for mac, count in echo_routers(tgen, host, H4, "h4").items()
    }


def check_forwarding(tgen, node, master, families=FAMILIES):
    """node is a backup that routes for the MACs of families: the bridge's own
    entry is in and the filter out, the device is held and has none of the
    set's addresses, zebra has the master's route, and node announces nothing"""
    r = check_role(node, "backup", families)
    if r:
        return r
    for fam in families:
        mac, dev = FAMILY_MAC[fam], FAMILY_DEV[fam]
        for r in (
            check_delivery(node, mac, True),
            check_protodown(node, dev, True),
            check_addresses(node, fam, False),
            check_remote_mac(node, mac, master),
        ):
            if r:
                return r
        state = vrrp_oper(node).get("%s-standby-state" % fam)
        if state != "forwarding":
            return "%s: %s-standby-state %s" % (node.name, fam, state)
        if any(k[0] == mac for k in type2(tgen.gears["spine"], node, VNI) or {}):
            return "%s announces %s" % (node.name, mac)
    return None


def check_closed(node, families=FAMILIES, state=None):
    "node drops its copy of what is sent to the MACs of families"
    for fam in families:
        r = check_delivery(node, FAMILY_MAC[fam], False)
        if r:
            return r
        got = vrrp_oper(node).get("%s-standby-state" % fam)
        if state and got != state:
            return "%s: %s-standby-state %s, expected %s" % (node.name, fam, got, state)
    return None


#
# tests
#


def test_config():
    "Both gateways take the set and the L3VNI, gw1 is master of both families"
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in GATEWAYS:
        node = tgen.gears[name]
        ip_vrf(node, L3VNI, NODE_LO[name], ("ipv4",))
        sets = [vrrp_set({"priority": PRIORITY[name]})]
        edit_ok(node, "merge", ROOT, gateway_services(name, sets=sets))
    expect(check_master, tgen, "gw1", count=60)
    for host in ("h1", "h2", "h3"):
        expect(ping, tgen.gears[host], H4)


@pytest.mark.parametrize("value", [None, False], ids=["unset", "off"])
def test_master_routes_for_all(value):
    "Unset and off are one: the master routes, for the host behind the backup too"
    tgen = _tgen()
    if value is not None:
        for name in GATEWAYS:
            forwarding(tgen.gears[name], value)
    try:
        expect(check_master, tgen, "gw1", count=60)
        expect(check_closed, tgen.gears["gw2"])
        for host in ("h1", "h2", "h3"):
            expect(ping, tgen.gears[host], H4)
            assert routed_by(tgen, host) == {"gw1": 5}, host
    finally:
        for name in GATEWAYS:
            unset(tgen.gears[name])


def test_backup_routes_for_its_hosts(both_on):
    """The host behind the backup is routed there, once. Those behind the
    master and behind the leaf are routed by the master, who alone announces"""
    tgen = both_on
    expect(check_forwarding, tgen, tgen.gears["gw2"], "gw1", count=60)
    for host, gateway in (("h1", "gw1"), ("h2", "gw2"), ("h3", "gw1")):
        expect(ping, tgen.gears[host], H4)
        assert routed_by(tgen, host) == {gateway: 5}, host


def test_gateway_answers_behind_a_forwarding_backup(both_on):
    """The gateway's own address is reached over the host route in the L3VNI.
    A direct question to the virtual MAC has no answer, the host then asks
    everybody. Its traffic to the other subnet goes on"""
    tgen = both_on
    h2 = tgen.gears["h2"]
    expect(check_forwarding, tgen, tgen.gears["gw2"], "gw1", count=60)
    expect(ping, h2, vip(VNI))
    expect(ping, h2, H4)
    h2.cmd_raises(
        "ip neigh replace %s lladdr %s dev h2-eth0 nud probe" % (vip(VNI), VRRP_MAC4)
    )

    def lost():
        out = h2.run("ping -c 10 -i 0.1 -W 1 %s" % H4)
        return 10 - int(out.split(" received")[0].split()[-1])

    def state():
        out = h2.cmd_raises("ip -j neigh show %s dev h2-eth0" % vip(VNI))
        return [row["state"] for row in json.loads(out)]

    assert sum(lost() for _ in range(6)) <= 1
    topotest.expect_within(state, [["REACHABLE"]], 15)


@pytest.mark.parametrize("back", [False, None], ids=["off", "unset"])
def test_switched_while_it_runs(back):
    "On and back on the backup alone, the master's setting has no part in it"
    tgen = _tgen()
    gw2, h2 = tgen.gears["gw2"], tgen.gears["h2"]
    expect(check_closed, gw2)
    try:
        forwarding(gw2, True)
        expect(check_forwarding, tgen, gw2, "gw1", count=60)
        expect(ping, h2, H4)
        assert routed_by(tgen, "h2") == {"gw2": 5}
        forwarding(gw2, back)
        expect(check_closed, gw2, state="closed")
        expect(check_master, tgen, "gw1", count=60)
        expect(ping, h2, H4)
        assert routed_by(tgen, "h2") == {"gw1": 5}
    finally:
        unset(gw2)


def test_role_changes_without_a_write(both_on):
    """gw2 becomes master and backup again: on neither gateway the kernel tells
    that the bridge's own entry goes, or anything of the filter. A second put of
    the same entry takes nothing away"""
    tgen = both_on
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    expect(check_forwarding, tgen, gw2, "gw1", count=60)
    watches = {name: NetlinkWatch(tgen.gears[name]) for name in GATEWAYS}
    try:
        set_vrrp(gw1, priority=50)
        expect(check_role, gw2, "master", count=60)
        expect(check_forwarding, tgen, gw1, "gw2", count=60)
        set_vrrp(gw1, priority=PRIORITY["gw1"])
        expect(check_role, gw1, "master", count=60)
        expect(check_forwarding, tgen, gw2, "gw1", count=60)
    finally:
        set_vrrp(gw1, priority=PRIORITY["gw1"])
        for watch in watches.values():
            watch.stop()
    handles = {delivery_handle(mac) for mac in FAMILY_MAC.values()}
    for name, watch in watches.items():
        for mac in FAMILY_MAC.values():
            assert watch.entry_out(mac, VNI) is None, "%s: %s" % (name, watch.events)
        filters = [ev for ev in watch.events if ev[1] == "filter" and ev[4] in handles]
        assert not filters, "%s: %s" % (name, filters)


def test_role_changes_lose_little(both_on):
    """Pings of the host behind gw2 to the other subnet go on while gw2 becomes
    master and backup again: less than a second of them is lost"""
    tgen = both_on
    gw1, gw2, h2 = (tgen.gears[name] for name in ("gw1", "gw2", "h2"))
    expect(check_forwarding, tgen, gw2, "gw1", count=60)
    expect(ping, h2, H4)
    pings = h2.popen(
        ["ping", "-i", "0.05", "-W", "1", H4], stdout=subprocess.PIPE, text=True
    )
    try:
        set_vrrp(gw1, priority=50)
        expect(check_role, gw2, "master", count=60)
        expect(check_forwarding, tgen, gw1, "gw2", count=60)
        set_vrrp(gw1, priority=PRIORITY["gw1"])
        expect(check_role, gw1, "master", count=60)
        expect(check_forwarding, tgen, gw2, "gw1", count=60)
    finally:
        set_vrrp(gw1, priority=PRIORITY["gw1"])
        pings.send_signal(signal.SIGINT)
        out = pings.communicate(timeout=30)[0]
    sent, received = map(
        int, re.search(r"(\d+) packets transmitted, (\d+) received", out).groups()
    )
    lost = sent - received
    logger.info("pings lost in two changes of the role: %d of %d", lost, sent)
    assert sent > 100 and lost < 20, out[-300:]


def test_families_with_a_master_each(both_on):
    """gw2 does not hear gw1 over IPv6 and is master there, and backup for
    IPv4: it serves the one MAC and forwards for the other"""
    tgen = both_on
    gw2 = tgen.gears["gw2"]
    expect(check_forwarding, tgen, gw2, "gw1", count=60)
    gw2.cmd_raises("tc qdisc add dev vxlan0 clsact")
    try:
        gw2.cmd_raises("tc filter add dev vxlan0 ingress " + DROP_ADVERTS6)
        expect(check_role, gw2, "master", ("ipv6",), count=60)
        expect(check_forwarding, tgen, gw2, "gw1", ("ipv4",), count=60)
        expect(check_addresses, gw2, "ipv6", True)
        assert "ipv6-standby-state" not in vrrp_oper(gw2)
    finally:
        gw2.cmd("tc qdisc del dev vxlan0 clsact")
    expect(check_forwarding, tgen, gw2, "gw1", count=60)


@pytest.mark.parametrize("own_mac", [True, False], ids=["two-macs", "one-mac"])
def test_ipv4_over_ipv6(both_on, own_mac):
    """The IPv6 instance elects for both families, IPv4 with a MAC of its own or
    with the same one. The backup forwards for each MAC. Reverse path filtering
    on the device of the IPv4 addresses closes its MAC, whatever family elects"""
    tgen = both_on
    gw2 = tgen.gears["gw2"]
    ipv4 = {"advertisement-family": "ipv6"}
    if not own_mac:
        ipv4["mac"] = "ipv6"
    macs = [VRRP_MAC4, FAMILY_MAC["ipv6"]] if own_mac else [FAMILY_MAC["ipv6"]]
    dev = VRRP_DEV4 if own_mac else FAMILY_DEV["ipv6"]

    def states(want):
        for mac in macs:
            closed = want == "blocked" and mac == macs[0]
            r = check_delivery(gw2, mac, not closed)
            if r:
                return r
        got = vrrp_oper(gw2)
        if got.get("ipv4-standby-state") != want:
            return "gw2: %s, expected %s" % (got, want)
        want6 = "forwarding" if own_mac else want
        if got.get("ipv6-standby-state") != want6:
            return "gw2: %s, expected %s for IPv6" % (got, want6)
        return None

    try:
        for name in GATEWAYS:
            set_vrrp(tgen.gears[name], ipv4=ipv4)
        expect(states, "forwarding", count=60)
        gw2.cmd_raises("sysctl -qw net.ipv4.conf.%s.rp_filter=1" % dev)
        expect(states, "blocked")
        gw2.cmd_raises("sysctl -qw net.ipv4.conf.%s.rp_filter=0" % dev)
        expect(states, "forwarding")
    finally:
        gw2.cmd("sysctl -qw net.ipv4.conf.%s.rp_filter=0" % dev)
        for name in GATEWAYS:
            edit_ok(tgen.gears[name], "remove", SET + "/vrrp/ipv4")
    expect(check_forwarding, tgen, gw2, "gw1", count=60)


def test_without_vrrpd_it_drops(both_on):
    "Nobody says any more that there is a master: closed, and back with vrrpd"
    tgen = both_on
    gw2 = tgen.gears["gw2"]
    expect(check_forwarding, tgen, gw2, "gw1", count=60)
    kill_router_daemons(tgen, "gw2", ["vrrpd"], save_config=False)
    try:
        expect(check_closed, gw2, count=30)
        assert "ipv4-standby-state" not in vrrp_oper(gw2)
    finally:
        start_router_daemons(tgen, "gw2", ["vrrpd"])
    expect(check_forwarding, tgen, gw2, "gw1", count=60)


@pytest.mark.parametrize("what", ["domain", "bgpd"])
def test_without_evpn_it_drops(both_on, what):
    """Nothing announces the MACs where the domain is down or bgpd is away: the
    set has no instance then, the node drops and says why"""
    tgen = both_on
    gw2 = tgen.gears["gw2"]
    path = "/frr-services:services/domain[name='dc']/transport/vxlan/admin-state"
    down = {"name": "dc", "transport": {"vxlan": {"admin-state": "disable"}}}
    says = {
        "domain": ("domain dc is down",),
        "bgpd": ("EVPN is not ready", "bgpd is not connected"),
    }[what]

    def closed_and_told():
        oper = vrrp_oper(gw2)
        if any(oper.get("%s-state" % fam) != "initialize" for fam in FAMILIES):
            return oper
        if oper.get("state-detail") not in says:
            return oper
        return check_closed(gw2)

    expect(check_forwarding, tgen, gw2, "gw1", count=60)
    if what == "domain":
        edit_ok(gw2, "merge", ROOT, {"frr-services:services": {"domain": [down]}})
    else:
        kill_router_daemons(tgen, "gw2", ["bgpd"], save_config=False)
    try:
        expect(closed_and_told, count=60)
    finally:
        if what == "domain":
            edit_ok(gw2, "remove", path)
        else:
            start_router_daemons(tgen, "gw2", ["bgpd"])
    expect(check_vteps, tgen, count=60)
    expect(check_forwarding, tgen, gw2, "gw1", count=90)


def test_zebra_restarts_on_the_backup(both_on):
    "The kernel goes on while zebra is away, and the backup forwards again"
    tgen = both_on
    gw2 = tgen.gears["gw2"]
    expect(check_forwarding, tgen, gw2, "gw1", count=60)
    kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
    try:
        assert check_delivery(gw2, VRRP_MAC4, True) is None
    finally:
        start_router_daemons(tgen, "gw2", ["zebra"])
    expect(check_forwarding, tgen, gw2, "gw1", count=90)


def test_set_goes_while_zebra_is_away(both_on):
    """The set has gone when zebra is back: the bridge's own entry, which the zebra
    before has written down, goes, and no filter is left"""
    tgen = both_on
    gw2 = tgen.gears["gw2"]
    expect(check_forwarding, tgen, gw2, "gw1", count=60)
    try:
        kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
        try:
            edit_ok(gw2, "remove", SET)
        finally:
            start_router_daemons(tgen, "gw2", ["zebra"])
        expect(check_vteps, tgen, count=60)

        def nothing_left():
            if bridge_local(gw2, VRRP_MAC4, VNI):
                return "the entry is still there"
            return [f for f in ingress_filters(gw2) if f[3] == VRRP_MAC4] or None

        expect(nothing_left, count=30)
        holds(nothing_left, seconds=3)
    finally:
        sets = [vrrp_set({"priority": PRIORITY["gw2"]})]
        edit_ok(gw2, "merge", ROOT, gateway_services("gw2", sets=sets))
    expect(check_closed, gw2, state="closed", count=60)


@pytest.mark.parametrize("value", [1, 2])
@pytest.mark.parametrize("where", ["all", VRRP_DEV4])
def test_reverse_path_filter_keeps_it_closed(both_on, where, value):
    """IPv4 is closed and names the setting, IPv6 forwards, and h2 loses next to
    nothing while gw2 closes. It opens by itself when the value is 0 again.

    The strict filter on all devices is one on the SVI too, where gw2 hears
    gw1's advertisements. Its route to gw1's address is the one of gw1's MAC/IP
    route, over the L3VNI: gw2 would hear nothing any more and be a second
    master 2.6 to 3.6 s later, which is not what this is about. A route over
    the SVI keeps gw1 heard."""
    tgen = both_on
    gw2, h2 = tgen.gears["gw2"], tgen.gears["h2"]
    path = "net.ipv4.conf.%s.rp_filter" % where
    heard = "%s/32 dev %s vrf t10" % (unique_ip("gw1", VNI), SVI)
    expect(check_forwarding, tgen, gw2, "gw1", count=60)
    expect(ping, h2, H4)
    gw2.cmd_raises("ip route add " + heard)
    pings = Pinger(h2, H4, 0.02)
    try:
        gw2.cmd_raises("sysctl -qw %s=%d" % (path, value))
        expect(check_closed, gw2, ("ipv4",), state="blocked")
        detail = vrrp_oper(gw2).get("state-detail", "")
        assert "%s.rp_filter is %d" % (path[: -len(".rp_filter")], value) in detail
        expect(check_forwarding, tgen, gw2, "gw1", ("ipv6",))
        res, pings = pings.stop(), None
        loss = loss_window(res)
        # The way changes in about 1 ms. The address sanitizer stops a thread of
        # zebra for up to 0.2 s now and then, when it gives freed memory back
        assert loss["window"] <= 0.3, loss
        assert routed_by(tgen, "h2") == {"gw1": 5}
        assert check_role(gw2, "backup") is None
    finally:
        if pings:
            pings.stop()
        gw2.cmd_raises("sysctl -qw %s=0" % path)
        gw2.cmd("ip route del " + heard)
    expect(check_forwarding, tgen, gw2, "gw1", count=30)


def svi_warnings(node):
    "How many lines of zebra's log say that the filter of the SVI is strict."
    log = node.cmd_raises("cat %s/zebra.log" % node.gearlogdir)
    return log.count("virtual router: %s drops IPv4 packets" % SVI)


@pytest.mark.parametrize("where", ["all", SVI])
def test_strict_filter_on_the_svi_gives_two_masters(where):
    """Not what anybody wants, and no fault of the backup: with symmetric IRB
    gw2's route to gw1's address is gw1's MAC/IP route, over the L3VNI. The
    strict filter on the SVI drops gw1's advertisements, which come over the
    VNI of the bridge domain, so gw2 becomes master beside gw1 and stays it.
    IPv6 has no such filter. The manual asks for 0 or 2 on the SVI, and the
    route that the test above adds is there because of this. FRR says so in the
    state and once in the log, and leaves the value as it is."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    path = "net.ipv4.conf.%s.rp_filter" % where
    says = "%s is 1, set net.ipv4.conf.%s.rp_filter to 2" % (path, SVI)
    begin = svi_warnings(gw2)
    expect(check_master, tgen, "gw1", count=60)
    route = gw2.cmd_raises("ip route get %s vrf t10" % unique_ip("gw1", VNI))
    assert " dev %s " % SVI not in route, route
    try:
        gw2.cmd_raises("sysctl -qw %s=2" % path)
        holds(check_role, gw2, "backup", seconds=6)
        assert svi_warnings(gw2) == begin
        gw2.cmd_raises("sysctl -qw %s=1" % path)
        # the kernel tells of it, nobody has to ask
        expect(lambda: None if svi_warnings(gw2) == begin + 1 else "no line")
        assert says in vrrp_oper(gw2).get("state-detail", "")
        expect(check_role, gw2, "master", ("ipv4",))

        def two_ipv4_masters():
            return check_role(gw1, "master") or check_role(gw2, "master", ("ipv4",))

        holds(two_ipv4_masters, seconds=6)
        assert check_role(gw2, "backup", ("ipv6",)) is None
        assert says in vrrp_oper(gw2).get("state-detail", "")
        assert svi_warnings(gw2) == begin + 1
        assert gw2.cmd_raises("sysctl -n %s" % path).strip() == "1"
        # what the line says is enough, whichever of the two has the 1
        gw2.cmd_raises("sysctl -qw net.ipv4.conf.%s.rp_filter=2" % SVI)
        expect(check_role, gw2, "backup")
        assert "rp_filter" not in vrrp_oper(gw2).get("state-detail", "")
        assert svi_warnings(gw2) == begin + 1
    finally:
        gw2.cmd_raises("sysctl -qw %s=0" % path)
        gw2.cmd_raises("sysctl -qw net.ipv4.conf.%s.rp_filter=0" % SVI)
    expect(check_master, tgen, "gw1", count=60)


def test_strict_filter_of_a_set_that_does_not_run():
    "The value counts once it does: the state has the reason, and the setting behind it."
    gw2 = _tgen().gears["gw2"]
    path = "net.ipv4.conf.%s.rp_filter" % SVI

    def detail_is_not(end):
        got = vrrp_oper(gw2).get("state-detail", "")
        if got.startswith("admin-state disable") and got.endswith(end):
            return None
        return "gw2: %r, expected %r at the end" % (got, end)

    set_vrrp(gw2, **{"admin-state": "disable"})
    try:
        expect(detail_is_not, "admin-state disable")
        gw2.cmd_raises("sysctl -qw %s=1" % path)
        expect(detail_is_not, "%s is 1, set %s to 2" % (path, path))
        gw2.cmd_raises("sysctl -qw %s=2" % path)
        expect(detail_is_not, "admin-state disable")
    finally:
        gw2.cmd_raises("sysctl -qw %s=0" % path)
        set_vrrp(gw2, **{"admin-state": "enable"})
    expect(check_master, _tgen(), "gw1", count=60)


def test_refused_filter_gives_the_entry_up(both_on):
    """A node that forwards and cannot any more, and the kernel refuses the
    filter: the entry goes all the same, and the hosts are routed by the master"""
    tgen = both_on
    gw2, h2 = tgen.gears["gw2"], tgen.gears["h2"]
    path = "net.ipv4.conf.%s.rp_filter" % VRRP_DEV4
    # one of another protocol holds the preference
    other = "dev %s ingress pref %d protocol ip" % (SVI, DELIVERY_PREF)

    def given_up():
        if bridge_local(gw2, VRRP_MAC4, VNI):
            return "gw2 has the bridge's own entry"
        oper = vrrp_oper(gw2)
        detail = oper.get("state-detail", "")
        if oper.get("ipv4-standby-state") != "blocked" or "refused" not in detail:
            return "gw2: %s" % oper
        return None

    expect(check_forwarding, tgen, gw2, "gw1", count=60)
    gw2.cmd_raises(
        "tc filter add %s flower dst_mac 02:00:00:00:00:99 action pass" % other
    )
    try:
        gw2.cmd_raises("sysctl -qw %s=1" % path)
        expect(given_up)
        expect(check_remote_mac, gw2, VRRP_MAC4, "gw1")
        expect(ping, h2, H4)
        assert routed_by(tgen, "h2") == {"gw1": 5}
        gw2.cmd_raises("tc filter del " + other)
        expect(check_closed, gw2, ("ipv4",), state="blocked")
    finally:
        gw2.cmd("tc filter del " + other)
        gw2.cmd_raises("sysctl -qw %s=0" % path)
    expect(check_forwarding, tgen, gw2, "gw1", count=30)


def test_refused_entry_keeps_it_closed():
    """The bridge itself is not in the VLAN, so the kernel refuses its own entry:
    the filter stays, the reason is shown, and it opens once the VLAN is back"""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    vlan = "bridge vlan %%s vid %d dev bridge self" % VNI

    def refused():
        r = check_closed(gw2, ("ipv4",), state="blocked")
        detail = vrrp_oper(gw2).get("state-detail", "")
        return r or (None if "own entry" in detail else "gw2: %s" % detail)

    expect(check_closed, gw2)
    gw2.cmd_raises(vlan % "del")
    try:
        forwarding(gw2, True)
        expect(refused)
        holds(refused, seconds=3)
        gw2.cmd_raises(vlan % "add")
        expect(check_forwarding, tgen, gw2, "gw1", count=60)
    finally:
        gw2.cmd(vlan % "add")
        unset(gw2)
    expect(check_closed, gw2)


def test_deleted_by_hand(both_on):
    "The bridge's own entry and the filter: zebra puts the pair back"
    tgen = both_on
    gw2 = tgen.gears["gw2"]
    expect(check_forwarding, tgen, gw2, "gw1", count=60)
    gw2.cmd_raises("bridge fdb del %s dev bridge self local vlan %d" % (VRRP_MAC4, VNI))
    expect(check_forwarding, tgen, gw2, "gw1", count=30)
    holds(check_forwarding, tgen, gw2, "gw1", seconds=3)


def test_other_mode_and_back(both_on):
    """The set becomes all-active, without the vrrp container: neither node
    has an entry or a filter of zebra's for it. Back in vrrp the setting is
    unset, and the backup drops"""
    tgen = both_on
    gw2 = tgen.gears["gw2"]
    expect(check_forwarding, tgen, gw2, "gw1", count=60)
    mode = {"name": "gw", "redundancy-mode": "all-active", "auto-mac-id": 2}
    irb = vpls_merge(VNI, {"irb": {"anycast": [mode]}})
    edits_ok(gw2, [("remove", SET + "/vrrp", None), ("merge", ROOT, irb)])

    def nothing_left():
        found = [f for f in ingress_filters(gw2) if f[3] == VRRP_MAC4]
        found += bridge_local(gw2, VRRP_MAC4, VNI)
        return found or None

    try:
        expect(nothing_left)
    finally:
        sets = [vrrp_set({"priority": PRIORITY["gw2"]})]
        edit_ok(gw2, "merge", ROOT, gateway_services("gw2", sets=sets))
    expect(check_closed, gw2, state="closed", count=60)


@pytest.mark.parametrize("mode", ["all-active", "external-vrrp"])
def test_refused_with_another_mode(mode):
    "The leaf is one of the vrrp container, which needs redundancy-mode vrrp"
    other = {
        "name": "other",
        "redundancy-mode": mode,
        "auto-mac-id": 77,
        "ipv4": ["10.0.%d.77" % VNI],
        "vrrp": {"group-id": 77, "standby-forwarding": True},
    }
    edit_refused(
        _tgen().gears["gw2"],
        "merge",
        ROOT,
        vpls_merge(VNI, {"irb": {"anycast": [other]}}),
        "When condition",
        ROOT,
    )


@pytest.mark.parametrize("first", ["setting", "switch", "one-commit"])
@pytest.mark.parametrize("switch", ["routes", "mac-ip"])
def test_refused_without_advertised_routes(switch, first):
    """A set whose MACs are in no route: every other node floods what is sent
    to them, and master and backup would both route it. Either switch withholds
    them, and the commit that brings the second of the two or both is refused"""
    gw2 = _tgen().gears["gw2"]
    none = {
        "routes": {
            "irb": {"anycast": [{"name": "gw", "advertise": {"routes": "none"}}]}
        },
        "mac-ip": {
            "domain": [{"name": "dc", "evpn": {"mac-ip": {"advertise": "disable"}}}]
        },
    }[switch]
    path = {
        "routes": SET + "/advertise/routes",
        "mac-ip": VPLS.format(bd(VNI)) + "/domain[name='dc']/evpn/mac-ip/advertise",
    }[switch]
    on = {"irb": {"anycast": [{"name": "gw", "vrrp": {"standby-forwarding": True}}]}}
    edits = [none, on] if first == "switch" else [on, none]
    merges = [("merge", ROOT, vpls_merge(VNI, e)) for e in edits]
    try:
        if first != "one-commit":
            edits_ok(gw2, [merges.pop(0)])
        edits_refused(
            gw2,
            merges,
            "standby-forwarding needs the set's MACs advertised: "
            + {"routes": "advertise routes", "mac-ip": "domain evpn mac-ip"}[switch],
            [ROOT],
        )
    finally:
        unset(gw2)
        if first == "switch":
            edit_ok(gw2, "remove", path)


@pytest.mark.parametrize("routes", ["mac", "mac-ip"])
def test_taken_with_advertised_macs(routes):
    "Any other value of the set's switch has the MACs in a route"
    gw2 = _tgen().gears["gw2"]
    anycast = {
        "name": "gw",
        "vrrp": {"standby-forwarding": True},
        "advertise": {"routes": routes},
    }
    try:
        edit_ok(gw2, "merge", ROOT, vpls_merge(VNI, {"irb": {"anycast": [anycast]}}))
    finally:
        unset(gw2)
        edit_ok(gw2, "remove", SET + "/advertise/routes")


def test_flooded_frame_is_routed_twice():
    """What two nodes that take the MAC make of a frame that a leaf floods.
    gw1's set is in no route, so leaf3 has no entry for the MAC. gw2's zebra
    stands still, and its entry and filter are as on a backup that forwards"""
    tgen = _tgen()
    gw1, gw2, leaf3 = (tgen.gears[name] for name in ("gw1", "gw2", "leaf3"))
    routes = SET + "/advertise/routes"
    advertise = {"name": "gw", "advertise": {"routes": "none"}}
    edit_ok(gw1, "merge", ROOT, vpls_merge(VNI, {"irb": {"anycast": [advertise]}}))

    def no_entry():
        rows = json.loads(leaf3.cmd_raises("bridge -j fdb show br bridge") or "[]")
        return [row for row in rows if row["mac"] == VRRP_MAC4] or None

    entry = "%s dev bridge self local vlan %d" % (VRRP_MAC4, VNI)
    drop = "dev %s ingress pref %d protocol all handle %#x flower" % (
        SVI,
        DELIVERY_PREF,
        delivery_handle(VRRP_MAC4),
    )
    try:
        expect(no_entry)
        expect(ping, tgen.gears["h3"], H4)
        assert routed_by(tgen, "h3") == {"gw1": 5}
        assert gw2.signal_locked_pidfile(ZEBRA_PID, signal.SIGSTOP)
        try:
            gw2.cmd_raises("bridge fdb replace " + entry)
            gw2.cmd_raises("tc filter del " + drop)
            assert no_entry() is None
            assert routed_by(tgen, "h3") == {"gw1": 5, "gw2": 5}
            assert routed_by(tgen, "h2") == {"gw2": 5}
        finally:
            gw2.signal_locked_pidfile(ZEBRA_PID, signal.SIGCONT)
        expect(check_closed, gw2)
    finally:
        edit_ok(gw1, "remove", routes)
    expect(check_master, tgen, "gw1", count=60)


def test_memory_leaks():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
