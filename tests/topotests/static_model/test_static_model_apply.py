#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
staticd applies frr-static: each knob unset, set, changed and removed,
the effect read from zebra's RIB and from the kernel.

r1 and r2 share two links, s1 (10.0.1.0/24, 2001:db8:1::/64) and s2
(10.0.2.0/24, 2001:db8:2::/64). r2 answers as the gateway, fe80::2 on
both links. r1 has a dummy device sr0 for SRv6 and a kernel VRF red
(table 10) made by the test where it needs one.
"""

import json
import os
import re

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.md_cli import md_ok
from lib.mgmt_edit import (
    datastore,
    edit_ok,
    edit_refused,
    edits_ok,
    vrf_edits,
    vrf_entries,
    vrf_list_edits,
)
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

VRF = "/frr-vrf:vrf"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.run("ip link add sr0 type dummy && ip link set sr0 up")
    r1.run("sysctl -w net.mpls.platform_labels=100000")
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "apply/%s/frr.conf" % name),
            daemons=["zebra", "staticd", "bgpd"] if name == "r1" else ["zebra"],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


#
# helpers
#


def vrf_entry(name, routes=None, vrf=None, extra=None):
    """A vrf entry, its static routes routes (the members of
    static-routes) when given."""
    entry = {"name": name}
    if vrf:
        entry["linux-vrf"] = vrf
    if routes is not None:
        entry["frr-static:static-routes"] = routes
    if extra:
        entry.update(extra)
    return {"frr-vrf:vrf": [entry]}


def routes(*entries):
    return {"route": list(entries)}


def set_routes(node, *entries, name="default", vrf=None):
    """The static routes of the vrf entry name become entries: the old ones are
    replaced in one commit."""
    path = VRF + "[name='%s']/frr-static:static-routes" % name
    edits = []
    if datastore(node, "running", path):
        edits.append(("delete", path, None))
    edits.extend(vrf_edits("merge", vrf_entry(name, routes(*entries), vrf)))
    edits_ok(node, edits)


def clear(node):
    if datastore(node, "running", VRF):
        edits_ok(node, vrf_list_edits(vrf_entries(node), []))


def rib(node, prefix, vrf=None, mrib=False):
    "zebra's static route of prefix: its entry in show ip route json, or None."
    fam = "ipv6" if ":" in prefix else "ip"
    cmd = "show %s route %s%s%s json" % (
        fam,
        "mrib " if mrib else "",
        "vrf %s " % vrf if vrf else "",
        prefix,
    )
    out = json.loads(node.vtysh_cmd(cmd) or "{}")
    entries = [e for e in out.get(prefix, []) if e.get("protocol") == "static"]
    return entries


def kernel(node, prefix, table=None, extra=""):
    "The kernel's routes of prefix, as ip -j route show gives them."
    fam = "-6" if ":" in prefix else "-4"
    cmd = "ip -j %s route show %s %s%s" % (
        fam,
        prefix,
        "table %s " % table if table else "",
        extra,
    )
    out = node.run(cmd).strip()
    # a table that no route is in yet is not there for the kernel
    if not out or "FIB table does not exist" in out:
        return []
    return json.loads(out)


def labels_of(route):
    """The label stack of a route of kernel(), or None. ip -j has the
    encapsulation as an object, older ones have its members in the route."""
    encap = route.get("encap")
    if encap == "mpls":
        return route["dst"]
    if isinstance(encap, dict) and encap.get("encap_type") == "mpls":
        return encap["dst"]
    return None


def expect(what, func, want=True):
    """Poll func until it answers want (True: any true answer)."""

    def test():
        got = func()
        met = bool(got) if want is True else got == want
        # in a tuple: an answer None is not the None of a test that passes
        return None if met else (got,)

    _, result = topotest.run_and_expect(test, None, count=30, wait=1)
    assert result is None, "%s: got %r" % (what, result)


def gateways(node, prefix, table=None):
    "The gateways of the kernel's route of prefix, sorted."
    found = []
    for route in kernel(node, prefix, table):
        if "gateway" in route:
            found.append(route["gateway"])
        for nh in route.get("nexthops", []):
            found.append(nh.get("gateway") or nh.get("dev"))
    return sorted(found)


def kernel_type(node, prefix, table=None):
    rts = kernel(node, prefix, table)
    return rts[0].get("type", "unicast") if rts else None


#
# tests
#


def test_vrf_entry_name_only(tgen):
    """A vrf entry with only a name changes nothing in zebra (no VRF, no route)
    and makes no BGP instance."""
    r1 = tgen.gears["r1"]
    clear(r1)
    mark = "10.30.0.0/16"

    def rib_all():
        "zebra's routes of every VRF without their age and the mark."
        out = json.loads(r1.vtysh_cmd("show ip route vrf all json") or "{}")
        return {
            vrf: {
                prefix: [{k: v for k, v in e.items() if k != "uptime"} for e in entries]
                for prefix, entries in routes_.items()
                if prefix != mark
            }
            for vrf, routes_ in out.items()
        }

    vrfs = r1.run("ip -j link show type vrf").strip()
    rib_before = rib_all()
    edits_ok(r1, vrf_edits("merge", vrf_entry("T9")))
    # a commit after it that zebra and staticd act on: once its route is
    # in the RIB, whatever the vrf entry alone did has been done
    set_routes(r1, {"prefix": mark, "blackhole": {}})
    expect("the mark", lambda: rib(r1, mark))
    assert r1.run("ip -j link show type vrf").strip() == vrfs
    assert json.loads(r1.vtysh_cmd("show vrf json") or "{}").get("T9") is None
    assert rib_all() == rib_before
    bgp = json.loads(r1.vtysh_cmd("show bgp vrf all json") or "{}")
    assert "T9" not in json.dumps(bgp), bgp
    clear(r1)


def test_gateway_knobs(tgen):
    """A gateway's distance, metric and tag: unset, set, changed, removed,
    in the RIB and in the kernel."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.10.0.0/16"
    for gw, want in (
        ({}, (1, 0, None)),
        ({"distance": 5, "metric": 7, "tag": 9}, (5, 7, 9)),
        ({"distance": 6, "metric": 8, "tag": 10}, (6, 8, 10)),
        ({}, (1, 0, None)),
    ):
        set_routes(r1, {"prefix": p, "gateway": [dict(address="10.0.1.2", **gw)]})

        def state():
            e = rib(r1, p)
            if not e:
                return None
            return (e[0]["distance"], e[0]["metric"], e[0].get("tag"))

        expect("RIB of %s" % gw, state, want)
        expect("kernel of %s" % gw, lambda: gateways(r1, p), ["10.0.1.2"])
    clear(r1)
    expect("removed from the RIB", lambda: rib(r1, p), [])
    expect("removed from the kernel", lambda: kernel(r1, p), [])


def test_ecmp_and_weight(tgen):
    """Two gateways of one distance are one route with both, weights set
    and unset."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.11.0.0/16"
    set_routes(
        r1,
        {"prefix": p, "gateway": [{"address": "10.0.1.2"}, {"address": "10.0.2.2"}]},
    )
    expect("ECMP", lambda: gateways(r1, p), ["10.0.1.2", "10.0.2.2"])

    def rib_weights():
        "The weights in zebra's RIB by gateway, None where unset."
        return {
            nh.get("ip"): nh.get("weight")
            for e in rib(r1, p)
            for nh in e.get("nexthops", [])
        }

    def kernel_weights():
        "The kernel's weights in the order of the gateways."
        rts = kernel(r1, p)
        found = {
            nh.get("gateway"): nh.get("weight")
            for nh in (rts[0] if rts else {}).get("nexthops", [])
        }
        return [found.get("10.0.1.2"), found.get("10.0.2.2")]

    # zebra scales the weights of a set so that the largest is 255, an
    # unset weight beside a set one is the smallest
    for weights, want in (
        ((3, 1), [255, 85]),
        ((3, None), [255, 1]),
    ):
        set_routes(
            r1,
            {
                "prefix": p,
                "gateway": [
                    dict(address=gw, **({"weight": w} if w else {}))
                    for gw, w in zip(("10.0.1.2", "10.0.2.2"), weights)
                ],
            },
        )
        expect(
            "weights %s in the RIB" % (weights,),
            rib_weights,
            {"10.0.1.2": want[0], "10.0.2.2": want[1]},
        )
        expect("weights %s in the kernel" % (weights,), kernel_weights, want)
    set_routes(
        r1,
        {"prefix": p, "gateway": [{"address": "10.0.1.2"}, {"address": "10.0.2.2"}]},
    )
    expect("weights unset", lambda: len(set(rib_weights().values())) == 1)
    expect("weights equal in the kernel", kernel_weights, [1, 1])
    clear(r1)
    expect("removed", lambda: kernel(r1, p), [])


def test_each_kind(tgen):
    """Each kind of next hop alone: a gateway on an interface, an interface,
    link-local gateways on two links, an IPv4 route over an IPv6 gateway,
    onlink."""
    r1 = tgen.gears["r1"]
    clear(r1)
    set_routes(
        r1,
        {
            "prefix": "10.12.0.0/16",
            "gateway-on-interface": [{"address": "10.0.1.2", "interface": "r1-eth0"}],
        },
        {"prefix": "10.13.0.0/16", "interface": [{"name": "r1-eth1"}]},
        {
            "prefix": "2001:db8:13::/48",
            "gateway-on-interface": [
                {"address": "fe80::2", "interface": "r1-eth0"},
                {"address": "fe80::2", "interface": "r1-eth1"},
            ],
        },
        {"prefix": "10.14.0.0/16", "gateway": [{"address": "2001:db8:1::2"}]},
        {
            "prefix": "10.15.0.0/16",
            "gateway-on-interface": [
                {"address": "10.99.0.1", "interface": "r1-eth0", "onlink": True}
            ],
        },
    )
    expect(
        "gateway on an interface", lambda: gateways(r1, "10.12.0.0/16"), ["10.0.1.2"]
    )
    expect(
        "interface",
        lambda: [r.get("dev") for r in kernel(r1, "10.13.0.0/16")],
        ["r1-eth1"],
    )
    expect(
        "link-local on two links",
        lambda: sorted(
            nh.get("dev")
            for r in kernel(r1, "2001:db8:13::/48")
            for nh in r.get("nexthops", [])
        ),
        ["r1-eth0", "r1-eth1"],
    )
    expect(
        "IPv4 over an IPv6 gateway",
        lambda: [r.get("via", {}).get("host") for r in kernel(r1, "10.14.0.0/16")],
        ["2001:db8:1::2"],
    )
    expect(
        "onlink",
        lambda: [
            ("onlink" in r.get("flags", []), r.get("gateway"))
            for r in kernel(r1, "10.15.0.0/16")
        ],
        [(True, "10.99.0.1")],
    )
    clear(r1)
    for p in ("10.12.0.0/16", "10.13.0.0/16", "10.14.0.0/16", "10.15.0.0/16"):
        expect("%s removed" % p, lambda p=p: kernel(r1, p), [])


def test_blackholes(tgen):
    """discard and reject, and a floating blackhole that takes over while
    the gateway's interface is down and gives back."""
    r1 = tgen.gears["r1"]
    clear(r1)
    set_routes(
        r1,
        {"prefix": "10.16.0.0/16", "blackhole": {}},
        {"prefix": "10.17.0.0/16", "blackhole": {"action": "reject"}},
    )
    expect("discard", lambda: kernel_type(r1, "10.16.0.0/16"), "blackhole")
    expect("reject", lambda: kernel_type(r1, "10.17.0.0/16"), "unreachable")
    set_routes(
        r1,
        {"prefix": "10.16.0.0/16", "blackhole": {"action": "reject"}},
        {"prefix": "10.17.0.0/16", "blackhole": {}},
    )
    expect("discard to reject", lambda: kernel_type(r1, "10.16.0.0/16"), "unreachable")
    expect("reject to discard", lambda: kernel_type(r1, "10.17.0.0/16"), "blackhole")

    p = "10.18.0.0/16"
    set_routes(
        r1,
        {
            "prefix": p,
            "gateway": [{"address": "10.0.1.2"}],
            "blackhole": {"distance": 250},
        },
    )
    expect("the gateway first", lambda: gateways(r1, p), ["10.0.1.2"])
    r1.run("ip link set r1-eth0 down")
    try:
        expect("the blackhole takes over", lambda: kernel_type(r1, p), "blackhole")
    finally:
        r1.run("ip link set r1-eth0 up")
    expect("the gateway back", lambda: gateways(r1, p), ["10.0.1.2"])
    clear(r1)


def test_labels_color_srv6(tgen):
    """Labels, an SR-TE color and SRv6 segments on a next hop, set, changed
    and removed."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.19.0.0/16"

    def encap():
        "The kind of the kernel's encapsulation: ip -j shows seg6 as an object."
        rts = kernel(r1, p)
        found = rts[0].get("encap") if rts else None
        return found.get("encap_type") if isinstance(found, dict) else found

    def labels():
        rts = kernel(r1, p)
        return labels_of(rts[0]) if rts else None

    set_routes(
        r1, {"prefix": p, "gateway": [{"address": "10.0.1.2", "label": [100, 200]}]}
    )
    expect("labels", labels, "100/200")
    set_routes(r1, {"prefix": p, "gateway": [{"address": "10.0.1.2", "label": [300]}]})
    expect("labels changed", labels, "300")
    set_routes(r1, {"prefix": p, "gateway": [{"address": "10.0.1.2"}]})
    expect("labels removed", encap, None)

    set_routes(r1, {"prefix": p, "gateway": [{"address": "10.0.1.2", "color": 5}]})
    expect(
        "color in the RIB",
        lambda: [
            nh.get("srteColor") for e in rib(r1, p) for nh in e.get("nexthops", [])
        ],
        [5],
    )
    set_routes(r1, {"prefix": p, "gateway": [{"address": "10.0.1.2"}]})
    expect(
        "color removed",
        lambda: [
            nh.get("srteColor") for e in rib(r1, p) for nh in e.get("nexthops", [])
        ],
        [None],
    )

    seg = {
        "segment": ["2001:db8:aa::1", "2001:db8:bb::1"],
        "encap-source": "2001:db8:1::1",
    }
    set_routes(r1, {"prefix": p, "interface": [{"name": "sr0", "srv6": seg}]})
    expect("SRv6", encap, "seg6")
    expect(
        "SRv6 segments",
        lambda: [r.get("encap", {}).get("segs") for r in kernel(r1, p)],
        [["2001:db8:aa::1", "2001:db8:bb::1"]],
    )
    set_routes(r1, {"prefix": p, "interface": [{"name": "sr0"}]})
    expect("SRv6 removed", encap, None)
    clear(r1)


def test_labels_and_segments_reordered(tgen):
    """A label and a segment of a next hop go to another place, each in a
    commit that changes nothing else: the kernel's route has the new order."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p, q = "10.20.0.0/16", "10.21.0.0/16"
    a, b, c = "2001:db8:aa::1", "2001:db8:bb::1", "2001:db8:cc::1"
    set_routes(
        r1,
        {"prefix": p, "gateway": [{"address": "10.0.1.2", "label": [100, 200, 300]}]},
        {
            "prefix": q,
            "interface": [
                {
                    "name": "sr0",
                    "srv6": {"segment": [a, b, c], "encap-source": "2001:db8:1::1"},
                }
            ],
        },
    )

    def labels():
        return [labels_of(r) for r in kernel(r1, p)]

    def segments():
        return [r.get("encap", {}).get("segs") for r in kernel(r1, q)]

    def move(what, place):
        route = VRF + "[name='default']/frr-static:static-routes/route[prefix='%s']/%s"
        line = "edit move %s %s" % (route % what, place)
        md_ok(r1, ["edit-config exclusive", line, "commit", "quit-config"])

    expect("labels", labels, ["100/200/300"])
    expect("segments", segments, [[a, b, c]])
    move((p, "gateway[address='10.0.1.2']/label[.='300']"), "first")
    expect("labels, the last goes first", labels, ["300/100/200"])
    expect("segments beside it", segments, [[a, b, c]])
    move((q, "interface[name='sr0']/srv6/segment[.='%s']" % a), "last")
    expect("segments, the first goes last", segments, [[b, c, a]])
    clear(r1)


def monitor_lines(node, prefix, change, done):
    """The kernel's route events of prefix from ip monitor while change()
    runs, until done() holds. The monitor is known to run, and to have seen
    everything up to done(), by a mark route added before and after."""
    name = "monitor_%s.log" % re.sub(r"\W", "_", prefix)
    log = os.path.join(node.gearlogdir, name)
    proc = node.popen(
        ["sh", "-c", "exec ip -o monitor route > /tmp/gearlogdir/" + name]
    )

    def mark(n):
        # said until it is seen: the monitor can start to listen behind the first one
        def seen():
            node.run(
                "ip route add 192.0.2.%d/32 dev lo && ip route del 192.0.2.%d/32 dev lo"
                % (n, n)
            )
            return os.path.exists(log) and "192.0.2.%d " % n in open(log).read()

        expect("the monitor saw mark %d" % n, seen)

    try:
        mark(201)
        change()
        expect("the change", done)
        mark(202)
    finally:
        proc.terminate()
        proc.wait()
    with open(log) as f:
        return [line for line in f if prefix in line]


def zebra_log(node):
    return node.net.getLog("log", "zebra") or ""


def route_messages(node, prefix, since):
    """The adds and deletes of prefix that zebra received from staticd after
    since, an offset in its log, in their order."""
    found = []
    for line in zebra_log(node)[since:].splitlines():
        if ")%s," % prefix not in line:
            continue
        if "zread_route_add:" in line:
            found.append("add")
        elif "zread_route_del:" in line:
            found.append("delete")
    return found


def keeps_the_route(node, prefix, change, distance):
    """change moves the next hop of prefix to distance: zebra gets the route
    of the new distance before the delete of the old one, and the kernel's
    route is never deleted on the way."""
    node.vtysh_cmd("debug zebra packet recv")
    since = len(zebra_log(node))
    lines = monitor_lines(
        node,
        prefix,
        change,
        lambda: [e["distance"] for e in rib(node, prefix)] == [distance],
    )
    assert not [l for l in lines if l.startswith("Deleted")], lines
    expect(
        "zebra got the delete", lambda: "delete" in route_messages(node, prefix, since)
    )
    got = route_messages(node, prefix, since)
    assert got[0] == "add", "zebra got the delete before the new route: %s" % got
    node.vtysh_cmd("no debug zebra packet recv")


def test_distance_change_keeps_the_route(tgen):
    """A distance change moves the next hop into another set: the kernel's
    route is replaced, never deleted on the way."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.20.0.0/16"
    set_routes(r1, {"prefix": p, "gateway": [{"address": "10.0.1.2"}]})
    expect("installed", lambda: gateways(r1, p), ["10.0.1.2"])
    keeps_the_route(
        r1,
        p,
        lambda: set_routes(
            r1, {"prefix": p, "gateway": [{"address": "10.0.1.2", "distance": 5}]}
        ),
        5,
    )
    expect("distance 5", lambda: [e["distance"] for e in rib(r1, p)], [5])
    clear(r1)


def test_table_source_specific_multicast(tgen):
    """A route of a kernel table, a source-specific route and a multicast
    route."""
    r1 = tgen.gears["r1"]
    clear(r1)
    edits_ok(
        r1,
        vrf_edits(
            "merge",
            vrf_entry(
                "default",
                {
                    "table": [
                        {
                            "id": 100,
                            "route": [
                                {
                                    "prefix": "10.22.0.0/16",
                                    "gateway": [{"address": "10.0.1.2"}],
                                }
                            ],
                        }
                    ],
                    "source-specific-route": [
                        {
                            "prefix": "2001:db8:22::/48",
                            "source-prefix": "2001:db8:23::/48",
                            "gateway": [{"address": "2001:db8:1::2"}],
                        }
                    ],
                    "multicast-route": [
                        {"prefix": "10.24.0.0/16", "gateway": [{"address": "10.0.1.2"}]}
                    ],
                },
            ),
        ),
    )
    expect("table 100", lambda: gateways(r1, "10.22.0.0/16", table=100), ["10.0.1.2"])
    assert kernel(r1, "10.22.0.0/16") == []
    expect(
        "source-specific",
        lambda: [
            r.get("from")
            for r in kernel(r1, "2001:db8:22::/48", extra="from 2001:db8:23::/48")
        ],
        ["2001:db8:23::/48"],
    )
    expect("multicast RIB", lambda: len(rib(r1, "10.24.0.0/16", mrib=True)), 1)
    assert rib(r1, "10.24.0.0/16") == []
    # the table entry goes with its route, the vrf entry stays
    edit_ok(
        r1,
        "delete",
        "/frr-vrf:vrf[name='default']/frr-static:static-routes/table[id='100']",
    )
    expect("table route removed", lambda: kernel(r1, "10.22.0.0/16", table=100), [])
    clear(r1)
    expect("multicast route removed", lambda: rib(r1, "10.24.0.0/16", mrib=True), [])
    expect(
        "source-specific route removed",
        lambda: kernel(r1, "2001:db8:22::/48", extra="from 2001:db8:23::/48"),
        [],
    )


def make_vrf(node, name, table):
    node.run(
        "ip link add %s type vrf table %d && ip link set %s up" % (name, table, name)
    )


def test_vrfs_and_leaks(tgen):
    """The vrf entry default and a second one with the same prefix, a leak both
    ways, a VRF that arrives after the configuration, a VRF of a vrf entry
    changed, a vrf entry deleted with its routes, a leak target that cannot
    be deleted."""
    r1 = tgen.gears["r1"]
    clear(r1)
    make_vrf(r1, "red", 10)
    r1.run("ip link set r1-eth1 master red")
    try:
        edits = [
            *vrf_edits(
                "merge",
                vrf_entry(
                    "default",
                    routes(
                        {"prefix": "10.25.0.0/16", "blackhole": {}},
                        {
                            "prefix": "10.26.0.0/16",
                            "gateway": [{"address": "10.0.2.2", "vrf": "RED"}],
                        },
                    ),
                ),
            ),
            *vrf_edits(
                "merge",
                vrf_entry(
                    "RED",
                    routes(
                        {"prefix": "10.25.0.0/16", "blackhole": {"action": "reject"}},
                        {
                            "prefix": "10.27.0.0/16",
                            "gateway": [{"address": "10.0.1.2", "vrf": "default"}],
                        },
                    ),
                    vrf="red",
                ),
            ),
        ]
        edits_ok(r1, edits)
        expect("default's", lambda: kernel_type(r1, "10.25.0.0/16"), "blackhole")
        expect(
            "red's", lambda: kernel_type(r1, "10.25.0.0/16", table=10), "unreachable"
        )
        expect(
            "a leak into red",
            lambda: [r.get("dev") for r in kernel(r1, "10.26.0.0/16")],
            ["r1-eth1"],
        )
        expect(
            "a leak out of red",
            lambda: [r.get("dev") for r in kernel(r1, "10.27.0.0/16", table=10)],
            ["r1-eth0"],
        )

        edit_refused(
            r1,
            "delete",
            "/frr-vrf:vrf[name='RED']",
            None,
            "Invalid leafref value",
            VRF,
        )

        # a VRF that comes after its routes
        edits_ok(
            r1,
            vrf_edits(
                "merge",
                vrf_entry(
                    "BLUE",
                    routes({"prefix": "10.28.0.0/16", "blackhole": {}}),
                    vrf="blue",
                ),
            ),
        )
        # zebra does not know blue yet: the route waits in staticd
        assert json.loads(r1.vtysh_cmd("show vrf json") or "{}").get("blue") is None
        make_vrf(r1, "blue", 20)
        expect(
            "blue's route when blue comes",
            lambda: kernel_type(r1, "10.28.0.0/16", table=20),
            "blackhole",
        )

        # the VRF of a vrf entry changed: its routes move
        make_vrf(r1, "green", 30)
        edits_ok(r1, vrf_edits("merge", vrf_entry("BLUE", vrf="green")))
        expect(
            "moved to green",
            lambda: kernel_type(r1, "10.28.0.0/16", table=30),
            "blackhole",
        )
        expect("gone from blue", lambda: kernel(r1, "10.28.0.0/16", table=20), [])

        # a vrf entry deleted with its routes
        edit_ok(r1, "delete", "/frr-vrf:vrf[name='BLUE']")
        expect("gone with BLUE", lambda: kernel(r1, "10.28.0.0/16", table=30), [])

        # the route and its leak target in one commit
        edits_ok(
            r1,
            [
                (
                    "delete",
                    VRF
                    + "[name='default']/frr-static:static-routes/route[prefix='10.26.0.0/16']",
                    None,
                ),
                ("delete", "/frr-vrf:vrf[name='RED']", None),
            ],
        )
        expect("leak gone", lambda: kernel(r1, "10.26.0.0/16"), [])
        expect("red's routes gone", lambda: kernel(r1, "10.25.0.0/16", table=10), [])
    finally:
        clear(r1)
        r1.run("ip link set r1-eth1 nomaster; ip link set r1-eth1 up")
        r1.run("ip link del red; ip link del blue; ip link del green")


def test_kind_change_and_restart(tgen):
    """A gateway becomes a gateway on an interface for the same address,
    and a restart of staticd takes the configuration mgmtd holds."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.29.0.0/16"
    set_routes(r1, {"prefix": p, "gateway": [{"address": "10.0.1.2"}]})
    expect("gateway", lambda: gateways(r1, p), ["10.0.1.2"])
    set_routes(
        r1,
        {
            "prefix": p,
            "gateway-on-interface": [{"address": "10.0.1.2", "interface": "r1-eth0"}],
        },
    )
    expect(
        "on the interface",
        lambda: [(r.get("gateway"), r.get("dev")) for r in kernel(r1, p)],
        [("10.0.1.2", "r1-eth0")],
    )
    expect(
        "one next hop in the RIB", lambda: [len(e["nexthops"]) for e in rib(r1, p)], [1]
    )

    kill_router_daemons(tgen, "r1", ["staticd"], save_config=False)
    expect("withdrawn with staticd", lambda: rib(r1, p), [])
    start_router_daemons(tgen, "r1", ["staticd"])
    expect("back after the restart", lambda: gateways(r1, p), ["10.0.1.2"])
    clear(r1)
    expect("removed", lambda: kernel(r1, p), [])


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
