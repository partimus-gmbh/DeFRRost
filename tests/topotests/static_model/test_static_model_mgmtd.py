#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
frr-static in mgmtd: what mgmtd refuses beside the schema.

- staticd refuses an ECMP set larger than zebra takes.
- A blackhole is an ECMP set of its own: a next hop that forwards with
  its distance and metric is refused.
- The outer source of SRv6 of a next hop is a unicast address other than
  ::1, also where it is not written in its shortest form.
- The BFD monitoring of a gateway: its profile exists, in the commit that
  names it and in every later one (a profile in use is not deleted), and
  staticd takes a profile whose key chain it validates. No interface and
  no blackhole is monitored.
"""

import json
import os

import pytest
from lib.mgmt_edit import (
    datastore,
    edit_ok,
    edit_refused,
    edits_ok,
    edits_refused,
    vrf_edits,
    vrf_entries,
    vrf_list_edits,
)
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

VRF = "/frr-vrf:vrf"
BFD = "/frr-bfd:bfd"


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


def vrf_entry(name, routes, vrf=None):
    "A vrf entry with routes, the list of its static routes."
    entry = {"name": name, "frr-static:static-routes": {"route": routes}}
    if vrf:
        entry["linux-vrf"] = vrf
    return {"frr-vrf:vrf": [entry]}


def blackhole(prefix):
    return {"prefix": prefix, "blackhole": {}}


def clear(node):
    "No vrf entry."
    if datastore(node, "running", VRF):
        edits_ok(node, vrf_list_edits(vrf_entries(node), []))
    assert datastore(node, "running", VRF) == {}


#
# tests
#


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
    edits_refused(
        r1,
        vrf_edits("merge", vrf_entry("default", [route])),
        "the blackhole and a next hop that forwards share " + shared,
        [VRF],
    )
    route["blackhole"] = {"distance": 250}
    edits_ok(r1, vrf_edits("merge", vrf_entry("default", [route])))
    clear(r1)


def test_ecmp_over_zebra_refused(tgen):
    """zebra takes two next hops in one route (-e 2): staticd refuses a set
    of three, and takes them at two distances."""
    r1 = tgen.gears["r1"]
    clear(r1)
    gws = [{"address": "10.0.1.%d" % n} for n in (2, 3, 4)]
    edits_refused(
        r1,
        vrf_edits(
            "merge", vrf_entry("default", [{"prefix": "10.0.0.0/8", "gateway": gws}])
        ),
        "3 next hops share distance 1 and metric 0, zebra takes 2 in one route",
        [VRF],
    )
    gws[2]["distance"] = 2
    edits_ok(
        r1,
        vrf_edits(
            "merge", vrf_entry("default", [{"prefix": "10.0.0.0/8", "gateway": gws}])
        ),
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
    edits_refused(
        r1,
        vrf_edits("merge", vrf_entry("default", [route])),
        "the outer source of SRv6 is a unicast address other than ::1, not " + shown,
        [VRF],
    )


#
# BFD of a gateway
#


def profiles(*names, **settings):
    "frr-bfd with the profiles names, each with settings."
    return {"frr-bfd:bfd": {"profile": [dict(name=n, **settings) for n in names]}}


def monitored(prefix, gateway, **bfd):
    "A route over gateway with BFD monitoring, the leaves of bfd."
    return {"prefix": prefix, "gateway": [{"address": gateway, "bfd": bfd}]}


def route_path(prefix, vrf_name="default"):
    return VRF + "[name='%s']/frr-static:static-routes/route[prefix='%s']" % (
        vrf_name,
        prefix,
    )


def bfd_clear(node):
    "No vrf entry and no frr-bfd."
    clear(node)
    if datastore(node, "running", BFD):
        edit_ok(node, "delete", BFD)
    assert datastore(node, "running", BFD) == {}


def test_bfd_profile_must_exist(tgen):
    """A route whose BFD names a profile that does not exist is refused.
    With the profile in the same commit it is taken."""
    r1 = tgen.gears["r1"]
    bfd_clear(r1)
    edits_refused(
        r1,
        vrf_edits(
            "merge",
            vrf_entry("default", [monitored("10.0.0.0/8", "10.0.1.2", profile="P")]),
        ),
        'Invalid leafref value "P"',
        [VRF],
    )
    edits_ok(
        r1,
        [
            ("merge", BFD, profiles("P")),
            *vrf_edits(
                "merge",
                vrf_entry(
                    "default", [monitored("10.0.0.0/8", "10.0.1.2", profile="P")]
                ),
            ),
        ],
    )
    bfd_clear(r1)


def test_bfd_profile_in_use_not_deleted(tgen):
    """A profile a route names is not deleted: not in a later commit, and not
    in the commit that makes a route name it. Once no route names it, it is
    deleted, also in the commit that takes the name away."""
    r1 = tgen.gears["r1"]
    bfd_clear(r1)
    edit_ok(r1, "merge", BFD, profiles("P", "Q"))
    edits_ok(
        r1,
        vrf_edits(
            "merge",
            vrf_entry("default", [monitored("10.0.0.0/8", "10.0.1.2", profile="P")]),
        ),
    )
    # across two commits
    edit_refused(
        r1,
        "delete",
        BFD + "/profile[name='P']",
        None,
        'Invalid leafref value "P"',
        BFD,
    )
    # in one commit: a route names Q and Q goes
    edits_refused(
        r1,
        [
            *vrf_edits(
                "merge",
                vrf_entry(
                    "default", [monitored("10.9.0.0/16", "10.0.1.2", profile="Q")]
                ),
            ),
            ("delete", BFD + "/profile[name='Q']", None),
        ],
        'Invalid leafref value "Q"',
        [VRF, BFD],
    )
    # the name and the profile go in one commit
    edits_ok(
        r1,
        [
            (
                "delete",
                route_path("10.0.0.0/8") + "/gateway[address='10.0.1.2']/bfd/profile",
                None,
            ),
            ("delete", BFD + "/profile[name='P']", None),
        ],
    )
    names = [p["name"] for p in datastore(r1, "running", BFD)["frr-bfd:bfd"]["profile"]]
    assert names == ["Q"]
    bfd_clear(r1)


def test_bfd_profile_with_a_key_chain(tgen):
    """A profile with a key chain is taken for a route: staticd validates
    the key chain the profile names. The key chain is then in use."""
    r1 = tgen.gears["r1"]
    bfd_clear(r1)
    edits_ok(
        r1,
        [
            ("merge", BFD, profiles("P", authentication={"key-chain": "KC"})),
            *vrf_edits(
                "merge",
                vrf_entry(
                    "default", [monitored("10.0.0.0/8", "10.0.1.2", profile="P")]
                ),
            ),
        ],
    )
    assert datastore(r1, "running", route_path("10.0.0.0/8"))
    bfd_clear(r1)


@pytest.mark.parametrize(
    "kind,next_hop",
    [
        ("interface", {"interface": [{"name": "r1-eth0", "bfd": {}}]}),
        ("blackhole", {"blackhole": {"bfd": {}}}),
    ],
)
def test_bfd_on_gateways_only(tgen, kind, next_hop):
    "BFD on an interface or a blackhole is not in the schema."
    r1 = tgen.gears["r1"]
    bfd_clear(r1)
    edits_refused(
        r1,
        vrf_edits(
            "merge", vrf_entry("default", [dict(prefix="10.0.0.0/8", **next_hop)])
        ),
        'Node "bfd" not found as a child of "%s" node' % kind,
        [VRF],
    )


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
