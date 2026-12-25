#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
BMP configured through the model (frr-bgp-bmp), bgpd --model -M bmp.

r1 starts with the tree of r1/frr.conf: in l3vpn default the station-group
g1 with Adj-RIB-In pre-policy and Loc-RIB monitoring of IPv4 unicast,
connected to the collector bmp1, and the view v1 with its own
station-group gv, connected to bmp2. r2 (bgpd --model) is r1's neighbor in
l3vpn default.

- bmp1 gets r2's Peer Up and its route pre-policy and in the Loc-RIB of
  the default instance, bmp2 the Loc-RIB of v1 and nothing of r2.
- monitor-instance red added live: bmp1 gets the Loc-RIB of the tenant
  red, its Peer Up first. Removed live: its Peer Down.
- Refused: monitor-instance naming the l3vpn that holds the group, naming
  a view, and an Initiation text of more than 255 bytes. Running and
  candidate stay.
- A bgpd started with the tree (cold start) runs the BMP state the live
  commits gave, and its sessions come back to the collectors.
- r3 runs bgpd --model without the bmp module: a commit with BMP is
  refused while it runs. Committed while it is stopped, its start takes
  the tree, runs BGP and says in its log that BMP is not applied.
- gv imports l3vpn default and red: commits that leave it alone send no
  Peer Up again.
- Removing source-interface of a connection: its next attempt binds no
  address of the interface.
- A listener ends with its station-group, with the BMP of its instance
  and with its instance: its port refuses connections. A connection
  removed while its name resolves (r1's name server never answers) ends
  its lookup. bgpd lives on, without a report of AddressSanitizer.
"""

import glob
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_bmp"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config_loads_ok, edit_ok, edit_refused
from lib.topogen import Topogen, get_topogen
from bgpbmp import bmp_peer_records

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

SERVICES = "/frr-services:services"
BASE = SERVICES + "/l3vpn[name='default']/frr-bgp:bgp"
BMP = BASE + "/frr-bgp-bmp:bmp"
G1 = BMP + "/station-group[name='g1']"

# the texts of the refusals: yang/frr-bgp-bmp.yang, bgpd/bgp_model_bmp.h
SELF = "monitor-instance names the l3vpn that holds the station-group."
TOO_LONG = "bgpd sends a text of the Initiation message in at most 255 bytes of UTF-8"
NO_MODULE = (
    "bgpd runs without its bmp module (-M bmp), remove the BMP configuration "
    "or start bgpd with the module"
)

R2 = "192.0.2.2"
LOCRIB = "0.0.0.0"
R2_ROUTE = "10.0.2.2/32"
RED_ROUTE = "10.0.20.1/32"
VIEW_ROUTE = "10.0.10.1/32"


def build_topo(tgen):
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
    tgen.add_bmp_server("bmp1", ip="192.0.2.10", defaultRoute="via 192.0.2.1")
    tgen.add_bmp_server("bmp2", ip="192.0.2.11", defaultRoute="via 192.0.2.1")
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2", "bmp1", "bmp2"):
        switch.add_link(tgen.gears[name])
    tgen.add_switch("s2").add_link(tgen.gears["r3"])


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    # the VRF of the tenant red, before bgpd starts with the tree
    r1.cmd_raises("ip link add red type vrf table 10")
    r1.cmd_raises("ip link set red up")
    # a name server that never answers (no host has its address), read by
    # bgpd's resolver at its start: a lookup of a name stays out
    resolv = os.path.join(tgen.logdir, "r1-resolv.conf")
    with open(resolv, "w") as f:
        f.write("nameserver 192.0.2.250\noptions timeout:30 attempts:1\n")
    r1.net.bind_mount(resolv, "/etc/resolv.conf")
    for name in ("bmp1", "bmp2"):
        tgen.gears[name].start(log_file=log_file(tgen, name))
    r1.load_frr_config(extra_daemons=[("bgpd", "--model -M bmp")])
    tgen.gears["r2"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r3"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


# the log of each collector: a collector takes one session, a new session
# of bgpd needs a new collector, which logs into a new file
LOGS = {"bmp1": "bmp.log", "bmp2": "bmp.log"}


def log_file(tgen, name):
    return os.path.join(tgen.logdir, name, LOGS[name])


def wait_for(check, what, count=60, wait=1):
    """Run check until it answers None, at most count times wait seconds
    apart. Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def records(tgen, name, kind, distinguisher, address):
    return bmp_peer_records(
        tgen.gears[name], log_file(tgen, name), kind, distinguisher, address
    )


def all_records(tgen, name):
    "Every record of the collector name, oldest first (strict, see bmp_peer_records())."
    text = tgen.gears[name].cmd_raises("cat %s" % log_file(tgen, name))
    lines = text.split("\n")
    return [json.loads(line) for line in lines[:-1] if line]


def routes(tgen, name, prefix, policy):
    "The update records of prefix with policy at the collector name."
    return [
        m
        for m in all_records(tgen, name)
        if m.get("bmp_log_type") == "update"
        and m.get("ip_prefix") == prefix
        and m.get("policy") == policy
    ]


def g1(**leaves):
    "The merge data at BMP of the station-group g1 with leaves."
    group = {"name": "g1"}
    group.update(leaves)
    return {"frr-bgp-bmp:bmp": {"station-group": [group]}}


def backend(router, present=True):
    def check():
        out = router.vtysh_cmd("show mgmt backend-adapter all")
        if ("bgpd" in out) == present:
            return None
        return "bgpd %s a backend of mgmtd: %s" % (
            "is not" if present else "is still",
            out,
        )

    return check


def bmp_state(router):
    """The BMP lines of what bgpd runs with (show bgp state-text): the
    station-groups and their settings, per instance."""
    out = router.vtysh_cmd("show bgp state-text")
    assert "router bgp" in out, "no state text: %s" % out
    lines, group = [], False
    for line in out.splitlines():
        if line.startswith("router bgp"):
            lines.append(line)
            group = False
        elif line.strip().startswith("bmp targets"):
            group = True
        if group or "bmp" in line:
            lines.append(line)
        if group and line.strip() == "exit":
            group = False
    return lines


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in ("r1", "r2", "r3"):
        config_loads_ok(tgen.gears[name])
    wait_for(backend(tgen.gears["r1"]), "r1's bgpd is no backend of mgmtd")
    wait_for(backend(tgen.gears["r3"]), "r3's bgpd is no backend of mgmtd")


def test_station_group_of_l3vpn_default(tgen):
    "bmp1: r2's Peer Up, then its route pre-policy and in the default Loc-RIB."

    def check():
        ups = records(tgen, "bmp1", "peer up", "0:0", R2)
        if not ups:
            return "no Peer Up of r2"
        pre = [
            m
            for m in records(tgen, "bmp1", "update", "0:0", R2)
            if m.get("ip_prefix") == R2_ROUTE and m.get("policy") == "pre-policy"
        ]
        if not pre:
            return "no pre-policy update of %s" % R2_ROUTE
        if pre[0]["seq"] < ups[0]["seq"]:
            return "the update came before the Peer Up"
        loc = [
            m
            for m in records(tgen, "bmp1", "update", "0:0", LOCRIB)
            if m.get("ip_prefix") == R2_ROUTE
        ]
        if not loc:
            return "no Loc-RIB update of %s" % R2_ROUTE
        return None

    wait_for(check, "bmp1", count=90)


def test_station_group_of_a_view(tgen):
    "bmp2: the Loc-RIB of v1 with its route, nothing of r2 or l3vpn default."

    def check():
        if not routes(tgen, "bmp2", VIEW_ROUTE, "loc-rib"):
            return "no Loc-RIB update of %s" % VIEW_ROUTE
        return None

    wait_for(check, "bmp2", count=90)
    got = all_records(tgen, "bmp2")
    assert got, "bmp2 logged nothing"
    assert not [m for m in got if m.get("peer_ip") == R2], "bmp2 got r2: %s" % got
    assert not [m for m in got if m.get("ip_prefix") in (R2_ROUTE, "10.0.1.1/32")], (
        "bmp2 got routes of l3vpn default: %s" % got
    )
    # bmp1 has none of the view's
    assert not routes(tgen, "bmp1", VIEW_ROUTE, "loc-rib"), "bmp1 got the view's route"


def red_distinguisher(tgen):
    "The distinguisher of red's Loc-RIB at bmp1, from its route, None before it."
    got = routes(tgen, "bmp1", RED_ROUTE, "loc-rib")
    return got[0]["peer_distinguisher"] if got else None


def test_monitor_instance_added_and_removed(tgen):
    r1 = tgen.gears["r1"]
    assert red_distinguisher(tgen) is None, "bmp1 has red's route before the import"

    edit_ok(r1, "merge", BMP, g1(**{"monitor-instance": ["red"]}))

    def imported():
        dist = red_distinguisher(tgen)
        if dist is None:
            return "no Loc-RIB update of %s" % RED_ROUTE
        if dist == "0:0":
            return "red's route under the default instance's distinguisher"
        ups = records(tgen, "bmp1", "peer up", dist, LOCRIB)
        if not ups:
            return "no Loc-RIB Peer Up of red (%s)" % dist
        first = routes(tgen, "bmp1", RED_ROUTE, "loc-rib")[0]
        if first["seq"] < ups[0]["seq"]:
            return "red's route came before its Peer Up"
        return None

    wait_for(imported, "the import of red")
    dist = red_distinguisher(tgen)
    assert not records(tgen, "bmp1", "peer down", dist, LOCRIB)

    edit_ok(r1, "remove", G1 + "/monitor-instance[.='red']")

    def gone():
        if not records(tgen, "bmp1", "peer down", dist, LOCRIB):
            return "no Loc-RIB Peer Down of red (%s)" % dist
        return None

    wait_for(gone, "the unimport of red")
    assert "  bmp import-vrf-view red" not in bmp_state(r1), bmp_state(r1)


def test_refused(tgen):
    r1 = tgen.gears["r1"]
    before = bmp_state(r1)

    def unchanged():
        assert bmp_state(r1) == before, "bgpd's BMP changed: %s" % bmp_state(r1)

    for leaf, message in (
        (["default"], SELF),
        (["v1"], 'leafref value "v1"'),
    ):
        edit_refused(
            r1,
            "merge",
            BMP,
            g1(**{"monitor-instance": leaf}),
            message,
            SERVICES,
            unchanged,
        )
    edit_refused(
        r1,
        "merge",
        BMP,
        g1(initiation={"system-name": "\u00e9" * 128}),
        "system-name has 256 bytes: " + TOO_LONG,
        SERVICES,
        unchanged,
    )


def test_cold_start(tgen):
    "bgpd started with mgmtd's tree runs what the live commits gave."
    r1 = tgen.gears["r1"]
    before = bmp_state(r1)
    assert "  bmp connect 192.0.2.10 port 1789 min-retry 100 max-retry 1000" in before
    assert "  bmp connect 192.0.2.11 port 1789 min-retry 100 max-retry 1000" in before

    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    for name in ("bmp1", "bmp2"):
        tgen.gears[name].stop()
        LOGS[name] = "bmp-cold-start.log"
        tgen.gears[name].start(log_file=log_file(tgen, name))
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")

    def same():
        now = bmp_state(r1)
        return None if now == before else "%s != %s" % (now, before)

    wait_for(same, "the BMP state after the cold start")

    def back():
        for name in ("bmp1", "bmp2"):
            path = log_file(tgen, name)
            if "yes" not in tgen.gears[name].run("test -s %s && echo yes" % path):
                return "%s logged nothing yet" % name
        if not records(tgen, "bmp1", "peer up", "0:0", R2):
            return "no Peer Up of r2 at bmp1"
        if not routes(tgen, "bmp2", VIEW_ROUTE, "loc-rib"):
            return "no Loc-RIB update of v1 at bmp2"
        return None

    wait_for(back, "the collectors after the cold start", count=90)


def test_without_the_module(tgen):
    r3 = tgen.gears["r3"]
    bmp = {
        "frr-bgp-bmp:bmp": {
            "station-group": [
                {
                    "name": "g3",
                    "connect": [{"host": "192.0.2.10", "port": 1789}],
                }
            ]
        }
    }
    edit_refused(
        r3,
        "merge",
        BASE + "/frr-bgp-bmp:bmp",
        bmp,
        NO_MODULE,
        SERVICES,
    )

    r3.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r3, present=False), "r3's bgpd did not stop")
    edit_ok(r3, "merge", BASE + "/frr-bgp-bmp:bmp", bmp)
    r3.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r3)
    wait_for(backend(r3), "r3's bgpd did not come back")

    def runs():
        out = r3.vtysh_cmd("show bgp state-text")
        if "router bgp 65003" not in out:
            return "r3 runs no instance of AS 65003: %s" % out
        return None

    wait_for(runs, "r3's BGP after its start")
    log = r3.cmd_raises("cat %s/bgpd.log" % r3.gearlogdir)
    assert "the BMP configuration is not applied" in log, log[-2000:]
    assert "bmp targets" not in r3.vtysh_cmd("show bgp state-text")


VIEW_BMP = "/frr-bgp:bgp/view[name='v1']/frr-bgp-bmp:bmp"


def peer_ups(tgen, name):
    "The Peer Up records of the collector name."
    return [m for m in all_records(tgen, name) if m.get("bmp_log_type") == "peer up"]


def test_a_view_imports_default_and_a_tenant(tgen):
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        VIEW_BMP,
        {
            "frr-bgp-bmp:bmp": {
                "station-group": [
                    {"name": "gv", "monitor-instance": ["default", "red"]}
                ]
            }
        },
    )

    def imported():
        for prefix in ("10.0.1.1/32", RED_ROUTE):
            if not routes(tgen, "bmp2", prefix, "loc-rib"):
                return "no Loc-RIB update of %s at bmp2" % prefix
        return None

    wait_for(imported, "the imports of default and red at bmp2")
    before = peer_ups(tgen, "bmp2")
    for prefix in ("10.0.1.2/32", "10.0.1.3/32", "10.0.1.4/32"):
        edit_ok(
            r1,
            "merge",
            BASE,
            {
                "frr-bgp:bgp": {
                    "address-family": {
                        "ipv4-unicast": {"network": [{"prefix": prefix}]}
                    }
                }
            },
        )

    def sent():
        if not routes(tgen, "bmp2", "10.0.1.4/32", "loc-rib"):
            return "no Loc-RIB update of 10.0.1.4/32 at bmp2"
        return None

    wait_for(sent, "the last commit at bmp2")
    after = peer_ups(tgen, "bmp2")
    assert len(after) == len(before), "Peer Ups again: %s" % after[len(before) :]


def bmp_row(r1, remote):
    "The row of the outbound connection remote (host:port) in show bmp."
    for line in r1.vtysh_cmd("show bmp").splitlines():
        if line.strip().startswith(remote + " "):
            return line
    return None


def test_a_removed_source_interface_binds_no_more(tgen):
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add bmpsrc type dummy")
    r1.cmd_raises("ip address add 10.99.0.1/32 dev bmpsrc")
    r1.cmd_raises("ip link set bmpsrc up")
    # bmp1 refuses port 1790: the connection tries again and again
    connect = {
        "host": "192.0.2.10",
        "port": 1790,
        "min-retry": 100,
        "max-retry": 1000,
        "source-interface": "bmpsrc",
    }
    edit_ok(r1, "merge", BMP, g1(connect=[connect]))

    def bound(want):
        def check():
            row = bmp_row(r1, "192.0.2.10:1790")
            if row is None:
                return "no row of 192.0.2.10:1790 in show bmp"
            if ("10.99.0.1" in row) != want:
                return "the source of 192.0.2.10:1790: %s" % row
            return None

        return check

    wait_for(bound(True), "the connection bound to bmpsrc")
    edit_ok(
        r1, "remove", G1 + "/connect[host='192.0.2.10'][port='1790']/source-interface"
    )
    wait_for(bound(False), "the connection after source-interface went", count=15)
    edit_ok(r1, "remove", G1 + "/connect[host='192.0.2.10'][port='1790']")
    r1.cmd_raises("ip link del bmpsrc")


def bgpd_sound(r1):
    "r1's bgpd runs and AddressSanitizer reported nothing of it."
    assert "bgpd" not in r1.daemons_not_running(), "r1's bgpd died"
    reports = glob.glob(os.path.join(r1.net.logdir, "r1.asan.bgpd*"))
    assert not reports, "AddressSanitizer: %s" % reports


def listening(r1, port, want):
    "A check: r1 listens on port (want) or not."

    def check():
        out = r1.run("ss -Htln '( sport = :%d )'" % port)
        if bool(out.strip()) == want:
            return None
        return "r1 listening on %d: %s" % (port, out)

    return check


def refused(tgen, port):
    "r2's connection to r1's port is refused."
    out = tgen.gears["r2"].run(
        "timeout 5 bash -c '</dev/tcp/192.0.2.1/%d' && echo open || echo closed" % port
    )
    assert out.strip().endswith("closed"), "r1's port %d: %s" % (port, out)


def listener(name, port):
    "A station-group name with a listener on 192.0.2.1 port."
    return {
        "frr-bgp-bmp:bmp": {
            "station-group": [
                {"name": name, "listener": [{"address": "192.0.2.1", "port": port}]}
            ]
        }
    }


def test_a_listener_ends_with_its_owner(tgen):
    r1 = tgen.gears["r1"]
    # with its station-group
    edit_ok(r1, "merge", BMP, listener("g2", 50002))
    wait_for(listening(r1, 50002, True), "the listener of g2")
    edit_ok(r1, "remove", BMP + "/station-group[name='g2']")
    wait_for(listening(r1, 50002, False), "the listener after g2 went", count=10)
    refused(tgen, 50002)
    bgpd_sound(r1)

    # with the BMP of its instance
    edit_ok(r1, "merge", VIEW_BMP, listener("gl", 50003))
    wait_for(listening(r1, 50003, True), "the listener of gl")
    edit_ok(r1, "remove", VIEW_BMP)
    wait_for(listening(r1, 50003, False), "the listener after v1's BMP went", count=10)
    refused(tgen, 50003)
    bgpd_sound(r1)

    # with its instance
    edit_ok(r1, "merge", VIEW_BMP, listener("gl", 50004))
    wait_for(listening(r1, 50004, True), "the listener of gl again")
    edit_ok(r1, "remove", "/frr-bgp:bgp/view[name='v1']")
    wait_for(listening(r1, 50004, False), "the listener after v1 went", count=10)
    refused(tgen, 50004)
    bgpd_sound(r1)


def test_a_connection_removed_while_its_name_resolves(tgen):
    r1 = tgen.gears["r1"]
    connect = {"host": "collector.example", "port": 1789, "min-retry": 100}
    edit_ok(r1, "merge", BMP, g1(connect=[connect]))

    def resolving():
        row = bmp_row(r1, "collector.example:1789")
        if row is None or "Resolving" not in row:
            return "collector.example:1789 does not resolve: %s" % row
        return None

    wait_for(resolving, "the lookup of collector.example")
    edit_ok(r1, "remove", G1 + "/connect[host='collector.example'][port='1789']")
    # past the lookup's timeout (30 s): its answer comes and finds no connection
    for _ in range(40):
        bgpd_sound(r1)
        r1.run("sleep 1")
    assert bmp_row(r1, "collector.example:1789") is None, r1.vtysh_cmd("show bmp")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
