#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
frr-static in mgmtd: what mgmtd refuses beside the schema.

- One model at a time: the static routes of a VRF are frr-static's or
  frr-staticd's. A commit of frr-static into a VRF where the classic
  commands put routes is refused naming both, and so is a classic route
  in a VRF where frr-static has routes, and a change of the VRF of an
  l3vpn alone that brings its routes into such a VRF. Running stays as
  it was.
- staticd refuses an ECMP set larger than zebra takes.
- A blackhole is an ECMP set of its own: a next hop that forwards with
  its distance and metric is refused.
- The outer source of SRv6 of a next hop is a unicast address other than
  ::1, also where it is not written in its shortest form.
"""

import json
import os

import pytest
from lib.mgmt_edit import (
    config,
    datastore,
    edit_ok,
    edit_refused,
    refused,
    vtysh_lines,
)
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

SERVICES = "/frr-services:services"
ROUTING = "/frr-routing:routing"
BOTH = "has static routes in frr-static and in frr-staticd"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=[("zebra", "-e 2"), "staticd"]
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


def l3vpn(name, routes, vrf=None):
    "An l3vpn entry with routes, the list of its static routes."
    entry = {"name": name, "frr-static:static-routes": {"route": routes}}
    if vrf:
        entry["vrf"] = vrf
    return {"frr-services:services": {"l3vpn": [entry]}}


def blackhole(prefix):
    return {"prefix": prefix, "blackhole": {}}


def classic_routes(node):
    "frr-staticd's part of mgmtd's running configuration."
    return datastore(node, "running", ROUTING)


def legacy_refused(node, what, lines, message):
    """lines of the classic CLI, from configure terminal on, must be refused
    with message."""
    status, out = vtysh_lines(node, ["configure terminal"] + lines)
    refused(node, what, status, out, message)
    return out


def clear(node, classic=()):
    """No l3vpn, and the classic routes of the lines classic (configure
    terminal commands) removed."""
    if datastore(node, "running", SERVICES):
        edit_ok(node, "delete", SERVICES)
    if classic:
        config(node, "configure terminal\n" + "".join("no %s\n" % l for l in classic))
    assert datastore(node, "running", SERVICES) == {}
    assert "route-list" not in str(classic_routes(node))


#
# tests
#


def test_frr_static_beside_classic_refused(tgen):
    """frr-static's route in the default VRF beside a classic route there is
    refused naming both. Once the classic route is gone, the same commit is
    taken."""
    r1 = tgen.gears["r1"]
    clear(r1)
    config(r1, "configure terminal\nip route 10.1.0.0/16 blackhole\n")
    out_before = classic_routes(r1)
    assert out_before, "the classic route is in running"
    status, out = vtysh_lines(
        r1,
        [
            "/!md-cli",
            "edit-config exclusive",
            "edit merge %s %s"
            % (SERVICES, json.dumps(l3vpn("default", [blackhole("10.0.0.0/8")]))),
            "commit",
            "quit-config",
        ],
    )
    refused(r1, "frr-static beside frr-staticd", status, out, "VRF default " + BOTH)
    assert "frr-static:static-routes/route[prefix='10.0.0.0/8']" in out, out
    assert "frr-staticd:staticd/route-list[prefix='10.1.0.0/16']" in out, out
    assert datastore(r1, "running", SERVICES) == {}
    assert classic_routes(r1) == out_before

    clear(r1, ["ip route 10.1.0.0/16 blackhole"])
    edit_ok(r1, "merge", SERVICES, l3vpn("default", [blackhole("10.0.0.0/8")]))
    clear(r1)


def test_classic_beside_frr_static_refused(tgen):
    """A classic route in the default VRF beside frr-static's routes there
    is refused naming both. frr-staticd gets no route."""
    r1 = tgen.gears["r1"]
    clear(r1)
    edit_ok(r1, "merge", SERVICES, l3vpn("default", [blackhole("10.0.0.0/8")]))
    before = classic_routes(r1)
    out = legacy_refused(
        r1, "ip route", ["ip route 10.1.0.0/16 blackhole"], "VRF default " + BOTH
    )
    assert "frr-static:static-routes/route[prefix='10.0.0.0/8']" in out, out
    assert classic_routes(r1) == before
    clear(r1)


def test_classic_in_vrf_of_an_l3vpn_refused(tgen):
    """A classic route in the VRF of an l3vpn that has static routes is
    refused, the VRF named by the l3vpn's vrf leaf."""
    r1 = tgen.gears["r1"]
    clear(r1)
    edit_ok(r1, "merge", SERVICES, l3vpn("T1", [blackhole("10.0.0.0/8")], vrf="red"))
    legacy_refused(
        r1,
        "ip route vrf red",
        ["ip route 10.1.0.0/16 blackhole vrf red"],
        "VRF red " + BOTH,
    )
    config(r1, "configure terminal\nip route 10.1.0.0/16 blackhole vrf blue\n")
    clear(r1, ["ip route 10.1.0.0/16 blackhole vrf blue"])


def test_vrf_of_an_l3vpn_moved_onto_classic_refused(tgen):
    """A change of only the vrf leaf of an l3vpn that moves its routes into
    a VRF with classic routes is refused. Running keeps the old VRF."""
    r1 = tgen.gears["r1"]
    clear(r1)
    config(r1, "configure terminal\nip route 10.1.0.0/16 blackhole vrf red\n")
    edit_ok(r1, "merge", SERVICES, l3vpn("T1", [blackhole("10.0.0.0/8")], vrf="blue"))
    edit_refused(
        r1,
        "merge",
        SERVICES,
        {"frr-services:services": {"l3vpn": [{"name": "T1", "vrf": "red"}]}},
        "VRF red " + BOTH,
        SERVICES,
    )
    running = datastore(r1, "running", SERVICES)
    vrfs = [
        e.get("vrf")
        for e in running.get("frr-services:services", {}).get("l3vpn", [])
        if e["name"] == "T1"
    ]
    assert vrfs == ["blue"], running
    clear(r1, ["ip route 10.1.0.0/16 blackhole vrf red"])


@pytest.mark.parametrize(
    "blackhole,gateway,shared",
    [
        ({}, {}, "distance 1 and metric 0"),
        (
            {"distance": 7, "metric": 3},
            {"distance": 7, "metric": 3},
            "distance 7 and metric 3",
        ),
    ],
)
def test_blackhole_beside_forwarding_refused(tgen, blackhole, gateway, shared):
    """A blackhole is an ECMP set of its own: a gateway with its distance
    and metric is refused. At another distance the same route is taken."""
    r1 = tgen.gears["r1"]
    clear(r1)
    route = {
        "prefix": "10.0.0.0/8",
        "blackhole": blackhole,
        "gateway": [dict(address="10.0.1.2", **gateway)],
    }
    edit_refused(
        r1,
        "merge",
        SERVICES,
        l3vpn("default", [route]),
        "the blackhole and a next hop that forwards share " + shared,
        SERVICES,
    )
    route["blackhole"] = {"distance": 250}
    edit_ok(r1, "merge", SERVICES, l3vpn("default", [route]))
    clear(r1)


def test_ecmp_over_zebra_refused(tgen):
    """zebra takes two next hops in one route (-e 2): staticd refuses a set
    of three, and takes them at two distances."""
    r1 = tgen.gears["r1"]
    clear(r1)
    gws = [{"address": "10.0.1.%d" % n} for n in (2, 3, 4)]
    edit_refused(
        r1,
        "merge",
        SERVICES,
        l3vpn("default", [{"prefix": "10.0.0.0/8", "gateway": gws}]),
        "3 next hops share distance 1 and metric 0, zebra takes 2 in one route",
        SERVICES,
    )
    gws[2]["distance"] = 2
    edit_ok(
        r1,
        "merge",
        SERVICES,
        l3vpn("default", [{"prefix": "10.0.0.0/8", "gateway": gws}]),
    )
    clear(r1)


@pytest.mark.parametrize(
    "source,shown",
    [("::", "::"), ("::1", "::1"), ("0:0::1", "::1"), ("FF02::1", "ff02::1")],
    # no ':' in a test's name: it names the routers' log directory, and a
    # sanitizer reads ':' in its log path as a separator
    ids=["unspecified", "loopback", "loopback-long", "multicast"],
)
def test_encap_source_refused(tgen, source, shown):
    """An outer source of SRv6 that is ::, ::1 or a multicast address is
    refused, in any of its spellings: the text shows its shortest form."""
    r1 = tgen.gears["r1"]
    clear(r1)
    route = {
        "prefix": "10.5.0.0/16",
        "interface": [
            {
                "name": "r1-eth0",
                "srv6": {"segment": ["2001:db8::1"], "encap-source": source},
            }
        ],
    }
    edit_refused(
        r1,
        "merge",
        SERVICES,
        l3vpn("default", [route]),
        "the outer source of SRv6 is a unicast address other than ::1, not " + shown,
        SERVICES,
    )


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
