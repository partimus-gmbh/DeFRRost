#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a graceful start of zebra (-K) leaves in the kernel.

r1 and r2 are VTEPs with the L3VNI 4001 of the tenant RED and bridge domains
with a traditional VXLAN device each. r2 announces one host per bridge domain.
r1's zebra and bgpd die, and while they are down the kernel of r1 also gets the
rows a VTEP 10.0.0.9 would have left, in the form zebra writes them: a flood
entry, a MAC, a neighbor, a router MAC and an L3 next hop. No VTEP has that
address, so nobody says these rows again.

- bgpd is back before the grace ends: the rows of 10.0.0.9 stay until its end,
  then they go;
- bgpd is back after the grace: they go once zebra has read them;
- a bridge domain is declared, or its device comes, after the grace: the same
  for the rows its device has;
- bgpd stays away: they go with the end of the grace, also where the kernel has
  so many routes that zebra has its configuration before it has read them all.

What r2 announces stays in each case. A route of protocol bgp nobody claims
shows that the grace is over: its end removes the route.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../bgp_evpn_neigh_rows"))

# pylint: disable=C0413
from neigh_rows_common import put_row

SERVICES = "/frr-services:services"
L3VNI = 4001
LIVE = "10.0.0.2"
DEAD = "10.0.0.9"
DEAD_RMAC = "02:00:00:00:09:ff"
ZERO = "00:00:00:00:00:00"
MARKER = "198.51.100.9"


def host(vni, vtep):
    "The MAC and the address of the host of bridge domain vni behind vtep."
    n = int(vtep.rsplit(".", 1)[1])
    third = vni // 100
    return "02:00:00:00:%02x:%02x" % (n, third), "10.1.%d.%d" % (third, 20 + n)


def add_bridge(router, vni, vrf_address=None):
    "The bridge br<vni> in RED, with vrf_address the SVI of its subnet."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    router.cmd_raises("ip link set br%d addrgenmode none" % vni)
    # an address of its own: one taken from a port changes with the ports, and
    # the kernel drops the neighbors of the bridge then
    router.cmd_raises(
        "ip link set br%d address 02:01:%02x:00:%02x:%02x"
        % (vni, int(router.name[1:]), vni >> 8, vni & 0xFF)
    )
    router.cmd_raises("ip link set br%d master RED" % vni)
    if vrf_address:
        router.cmd_raises("ip addr add %s dev br%d" % (vrf_address, vni))
    router.cmd_raises("ip link set br%d up" % vni)


def add_vxlan(router, vni):
    "The VXLAN device vxlan<vni>, in no bridge and down."
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local 10.0.0.%s nolearning"
        % (vni, vni, router.name[1:])
    )
    router.cmd_raises("ip link set vxlan%d addrgenmode none" % vni)


def attach_vxlan(router, vni):
    router.cmd_raises("ip link set vxlan%d master br%d" % (vni, vni))
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_host(router, vni):
    "The host of bridge domain vni at router: on a port, with its neighbor entry."
    mac, address = host(vni, "10.0.0.%s" % router.name[1:])
    router.cmd_raises("ip link add h%d type dummy" % vni)
    router.cmd_raises("ip link set h%d master br%d up" % (vni, vni))
    router.cmd_raises("bridge fdb add %s dev h%d master static" % (mac, vni))
    router.cmd_raises(
        "ip neigh add %s lladdr %s dev br%d nud permanent" % (address, mac, vni)
    )


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.cmd_raises("ip link add RED type vrf table 1010")
        router.cmd_raises("ip link set RED up")
        add_bridge(router, L3VNI)
        add_vxlan(router, L3VNI)
        attach_vxlan(router, L3VNI)
        for vni in (100, 200, 300):
            add_bridge(router, vni, "10.1.%d.%s/24" % (vni // 100, name[1:]))
            if name == "r1" and vni == 300:
                continue
            add_vxlan(router, vni)
            attach_vxlan(router, vni)
    for vni in (100, 200, 300):
        add_host(tgen.gears["r2"], vni)
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(fn, *args, count=60, wait=1):
    "Run fn(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=count, wait=wait)
    assert result is None, result


#
# the kernel's rows
#


def fdb_rows(router, dev):
    "The entries of the VXLAN device dev."
    return json.loads(router.cmd_raises("bridge -j fdb show dev %s" % dev))


def neigh_rows(router, dev):
    return json.loads(router.cmd_raises("ip -j neigh show dev %s" % dev))


def rows_of(router, vtep, vni):
    """What the kernel has of the VTEP vtep for the bridge domain vni and, with
    vni 100, for the L3VNI: {kind: row}."""
    mac, address = host(vni, vtep)
    rows = {}
    for row in fdb_rows(router, "vxlan%d" % vni):
        if row.get("dst") == vtep:
            rows["flood" if row["mac"] == ZERO else "MAC"] = row
        elif row["mac"] == mac and row.get("master"):
            rows["bridge MAC"] = row
    for row in neigh_rows(router, "br%d" % vni):
        if row["dst"] == address and "lladdr" in row:
            rows["neighbor"] = row
    if vni == 100:
        for row in fdb_rows(router, "vxlan%d" % L3VNI):
            if row.get("dst") == vtep:
                rows["router MAC"] = row
        for row in neigh_rows(router, "br%d" % L3VNI):
            if row["dst"] == vtep and "lladdr" in row:
                rows["next hop"] = row
    return rows


KINDS = {"flood", "MAC", "bridge MAC", "neighbor"}
L3_KINDS = {"router MAC", "next hop"}


def kinds(vni):
    return KINDS | L3_KINDS if vni == 100 else KINDS


def check_all_rows(router, vtep, vni):
    missing = kinds(vni) - set(rows_of(router, vtep, vni))
    return "no %s of %s, VNI %d" % (sorted(missing), vtep, vni) if missing else None


def check_no_rows(router, vtep, vni):
    left = rows_of(router, vtep, vni)
    return "left of %s, VNI %d: %s" % (vtep, vni, sorted(left)) if left else None


def write_dead_mac(router, dev, mac):
    for form in ("dst %s self" % DEAD, "master"):
        form += " dynamic extern_learn"
        router.cmd_raises("bridge fdb add %s dev %s %s" % (mac, dev, form))


def write_dead_neigh(router, dev, address, mac):
    router.cmd_raises(
        "ip neigh add %s lladdr %s dev %s nud noarp extern_learn proto zebra"
        % (address, mac, dev)
    )


def write_dead_host(router, dev, address, mac):
    "The row of a host has the mark with which the kernel keeps it, and is heard."
    row = {"state": "STALE", "mac": mac, "learned": True, "valid": True, "proto": 11}
    put_row(router, dev, address, row)


def write_dead_flood(router, vni):
    router.cmd_raises(
        "bridge fdb append %s dev vxlan%d dst %s self permanent" % (ZERO, vni, DEAD)
    )


def check_neighbor_gone(router, vni):
    row = rows_of(router, DEAD, vni).get("neighbor")
    return "a neighbor row of %s, VNI %d: %s" % (DEAD, vni, row) if row else None


def write_dead_rows(router, vni, zebra_runs=False):
    """The rows zebra would have written for the VTEP DEAD, its host of vni
    included. While zebra runs a neighbor row with its marks goes at once if
    nobody has the address."""
    mac, address = host(vni, DEAD)
    write_dead_flood(router, vni)
    write_dead_mac(router, "vxlan%d" % vni, mac)
    write_dead_host(router, "br%d" % vni, address, mac)
    if vni == 100:
        write_dead_mac(router, "vxlan%d" % L3VNI, DEAD_RMAC)
        write_dead_neigh(router, "br%d" % L3VNI, DEAD, DEAD_RMAC)
    if zebra_runs:
        expect(check_neighbor_gone, router, vni)
        assert set(rows_of(router, DEAD, vni)) == kinds(vni) - {"neighbor"}
    else:
        assert check_all_rows(router, DEAD, vni) is None


def delete_rows(router, vni, vtep=DEAD):
    "Take away the rows of vtep, by hand."
    mac, address = host(vni, vtep)
    for kind, row in rows_of(router, vtep, vni).items():
        router.cmd_raises(
            {
                "flood": "bridge fdb del %s dev vxlan%d dst %s self"
                % (ZERO, vni, vtep),
                "MAC": "bridge fdb del %s dev vxlan%d dst %s self" % (mac, vni, vtep),
                "bridge MAC": "bridge fdb del %s dev vxlan%d master" % (mac, vni),
                "neighbor": "ip neigh del %s dev br%d" % (address, vni),
                "router MAC": "bridge fdb del %s dev vxlan%d dst %s self"
                % (row.get("mac"), L3VNI, vtep),
                "next hop": "ip neigh del %s dev br%d" % (vtep, L3VNI),
            }[kind]
        )


def shape(row):
    "What a row says beside whose it is."
    return {
        key: sorted(value) if isinstance(value, list) else value
        for key, value in row.items()
        if key not in ("mac", "dst", "lladdr", "used", "updated", "confirmed")
    }


#
# the restart
#


def zebra_view(router, vni):
    "The VTEPs, MACs and neighbors zebra has for vni, for a failure's text."
    vteps = router.vtysh_cmd("show evpn vni %d json" % vni, isjson=True)
    macs = router.vtysh_cmd("show evpn mac vni %d json" % vni, isjson=True)
    neighs = router.vtysh_cmd("show evpn arp-cache vni %d json" % vni, isjson=True)
    return (
        sorted(v["ip"] for v in vteps.get("remoteVteps", [])),
        sorted(macs.get("macs", {})),
        sorted(key for key, value in neighs.items() if isinstance(value, dict)),
    )


def check_start_waits(router):
    "zebra has read the kernel's rows and leaves those that nobody wants yet."
    rows = router.vtysh_cmd("show evpn json", isjson=True).get("leftoverRows", {})
    return None if rows.get("startOver") is False else "leftover rows: %s" % rows


def check_live_known(router, vni):
    "bgpd has told zebra r2's host of vni again."
    out = router.vtysh_cmd("show bgp l2vpn evpn route type macip json", isjson=True)
    if host(vni, LIVE)[0] not in json.dumps(out):
        return "bgpd has no route of r2's host of VNI %d" % vni
    return check_all_rows(router, LIVE, vni)


def grace_marker(router):
    router.cmd_raises("ip route add %s via 192.168.1.2 proto bgp metric 20" % MARKER)


def check_grace_over(router):
    rows = json.loads(router.cmd_raises("ip -j route show %s" % MARKER))
    return "the grace is not over: %s" % rows if rows else None


def start(router, daemon, replay_config=True):
    error = router.net.startRouterDaemons([daemon], replay_config=replay_config)
    assert error == "", "starting %s: %s" % (daemon, error)


def configuration_read(router):
    "zebra has its whole configuration from mgmtd (a test hook of the daemons)."
    out = router.cmd("vtysh -d zebra -c 'mgmt backend test apply-state'")
    try:
        return json.loads(out).get("initialConfig") is True
    except ValueError:
        return False


def clients_welcome(router):
    "zebra listens for clients, which is the end of its start."
    return "zserv.api" in router.cmd("grep ' 00010000 ' /proc/net/unix")


def first_of_the_start(router):
    """What came first at zebra's start, "configuration" (it was read before
    zebra listened for clients) or "kernel", None if neither was seen alone."""
    order = []

    def look():
        "The configuration is asked on both sides: the answer held against the other one is the older."
        before = configuration_read(router)
        listening = clients_welcome(router)
        if before and not listening:
            order.append("configuration")
        elif listening and not configuration_read(router):
            order.append("kernel")
        return "over" if order or listening else "zebra starts"

    _, result = topotest.run_and_expect(look, "over", count=600, wait=0.05)
    assert result == "over", result
    return order[0] if order else None


def restart(router, grace, bgpd_late=False, vni=None):
    """zebra and bgpd die, zebra first so that bgpd's end takes nothing away.
    With vni the kernel gets the rows of DEAD meanwhile. zebra starts with
    the grace, bgpd at once or after it."""
    router.net.killRouterDaemons(["zebra"])
    router.net.killRouterDaemons(["bgpd"])
    for leftover in (100, 200):
        delete_rows(router, leftover)
    if vni:
        write_dead_rows(router, vni)
        live, dead = rows_of(router, LIVE, vni), rows_of(router, DEAD, vni)
        for kind in kinds(vni):
            assert shape(live[kind]) == shape(dead[kind]), kind
    grace_marker(router)
    router.net.daemons_options["zebra"] = "-K%d" % grace
    start(router, "zebra")
    if bgpd_late:
        expect(check_grace_over, router)
        topotest.logger.info(
            "after the grace, before bgpd: %s of %s, %s of %s",
            sorted(rows_of(router, DEAD, vni or 100)),
            DEAD,
            sorted(rows_of(router, LIVE, vni or 100)),
            LIVE,
        )
    start(router, "bgpd")


def check_rows_gone(router, vni):
    left = check_no_rows(router, DEAD, vni)
    return "%s, zebra has %s" % (left, zebra_view(router, vni)) if left else None


def settled_after_grace(router):
    "The grace is over and r2's host of bd100 is there, from a bgpd that is back."
    expect(check_grace_over, router)
    expect(check_live_known, router, 100)


def test_converged(tgen):
    "r1 has every kind of row for r2."
    expect(check_all_rows, tgen.gears["r1"], LIVE, 100)


def test_bgpd_back_within_the_grace(tgen):
    """bgpd is back long before the grace ends. Nobody says the rows of
    10.0.0.9 again: they stay until the end of the grace, which removes them.
    What r2 announces stays."""
    r1 = tgen.gears["r1"]
    restart(r1, 30, vni=100)
    expect(check_live_known, r1, 100)
    result = check_all_rows(r1, DEAD, 100)
    assert check_grace_over(r1), "the grace ended before bgpd was back"
    assert result is None, result
    expect(check_grace_over, r1)
    expect(check_rows_gone, r1, 100, count=20)
    assert check_all_rows(r1, LIVE, 100) is None


def write_kernel_routes(router, count):
    """That many routes in the kernel, of a protocol no daemon has. zebra is
    away: it stops when it loses events of the kernel, and so many at once are
    more than its socket holds."""
    path = "/tmp/%s-routes" % router.name
    router.cmd_raises(
        "awk 'BEGIN { for (n = 0; n < %d; n++) printf(\"route add blackhole"
        ' 10.%%d.%%d.%%d/32 proto 99\\n", 64 + n / 65536,'
        " n / 256 %% 256, n %% 256) }' > %s" % (count, path)
    )
    router.cmd_raises("ip -batch %s" % path)
    router.cmd_raises("rm %s" % path)


@pytest.mark.parametrize(
    "kernel_routes", [0, 100000], ids=["few-routes", "many-routes"]
)
def test_without_bgpd(tgen, kernel_routes):
    """bgpd does not come back. The declaration is there without it: zebra takes
    the rows in and removes at the end of the grace what nobody said, 10.0.0.2's
    too. That comes back with bgpd."""
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["zebra"])
    r1.net.killRouterDaemons(["bgpd"])
    for leftover in (100, 200):
        delete_rows(r1, leftover)
    write_dead_rows(r1, 100)
    if kernel_routes:
        write_kernel_routes(r1, kernel_routes)
    grace_marker(r1)
    r1.net.daemons_options["zebra"] = "-K10"
    try:
        start(r1, "zebra", replay_config=False)
        first = first_of_the_start(r1)
        expect(check_grace_over, r1, count=120)
        topotest.logger.info(
            "%d routes, first at the start: %s. The grace is over: %s of %s is left",
            kernel_routes,
            first,
            sorted(rows_of(r1, DEAD, 100)),
            DEAD,
        )
        if kernel_routes:
            assert first == "configuration", "the kernel was read first"
        expect(check_rows_gone, r1, 100, count=20)
    finally:
        if kernel_routes:
            r1.net.killRouterDaemons(["zebra"])
            r1.cmd_raises("ip route flush proto 99")
            start(r1, "zebra")
        start(r1, "bgpd")
    expect(check_live_known, r1, 100)


def test_rows_deleted_before_bgpd_is_back(tgen):
    """zebra has read the rows of 10.0.0.2, then somebody deletes them. bgpd
    comes and says what the kernel had: each row is written again."""
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["zebra"])
    r1.net.killRouterDaemons(["bgpd"])
    for leftover in (100, 200):
        delete_rows(r1, leftover)
    r1.net.daemons_options["zebra"] = "-K60"
    start(r1, "zebra", replay_config=False)
    try:
        expect(check_start_waits, r1, count=30)
        result = check_all_rows(r1, LIVE, 100)
        assert result is None, result
        delete_rows(r1, 100, LIVE)
        # a flood entry is an entry of zebra's from the read on: it is written again
        left = set(rows_of(r1, LIVE, 100)) - {"flood"}
        assert not left, "deleted by hand, left: %s" % left
    finally:
        start(r1, "bgpd")
    expect(check_live_known, r1, 100)


def test_bgpd_back_after_the_grace(tgen):
    """bgpd is back when the grace is over. Its request makes zebra read the
    kernel, and the end of the read removes what nobody said."""
    r1 = tgen.gears["r1"]
    restart(r1, 3, bgpd_late=True, vni=100)
    expect(check_live_known, r1, 100)
    expect(check_rows_gone, r1, 100, count=20)
    expect(check_live_known, r1, 100)


def test_bridge_domain_declared_after_the_grace(tgen):
    """The grace is over with bgpd back. Then bd200 is declared, whose device
    has rows of 10.0.0.9 from before."""
    r1 = tgen.gears["r1"]
    restart(r1, 3)
    settled_after_grace(r1)
    write_dead_rows(r1, 200, zebra_runs=True)
    vpls = SERVICES + "/vpls[name='bd200']"
    edit_ok(
        r1,
        "merge",
        vpls,
        {
            "frr-services:vpls": [
                {
                    "name": "bd200",
                    "vrf": "RED",
                    "domain": [{"name": "dc", "evpn": {"vni": 200}}],
                }
            ]
        },
    )
    expect(check_live_known, r1, 200)
    expect(check_rows_gone, r1, 200, count=20)
    assert check_all_rows(r1, LIVE, 200) is None


def test_device_after_the_grace(tgen):
    """The same for bd300, which is declared from the start and gets its VXLAN
    device after the grace, with rows of 10.0.0.9."""
    r1 = tgen.gears["r1"]
    restart(r1, 3)
    settled_after_grace(r1)
    mac, address = host(300, DEAD)
    add_vxlan(r1, 300)
    write_dead_flood(r1, 300)
    r1.cmd_raises(
        "bridge fdb add %s dev vxlan300 dst %s self dynamic extern_learn" % (mac, DEAD)
    )
    write_dead_neigh(r1, "br300", address, mac)
    attach_vxlan(r1, 300)
    expect(check_live_known, r1, 300)
    expect(check_rows_gone, r1, 300, count=20)
    assert check_all_rows(r1, LIVE, 300) is None
