#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Where an AS of this router may stand in a received AS path: allow-own-as of a
neighbor, on receipt and at the import of the route into the VRFs.

r1 has the VRFs RED and BLUE (AS 65000) and GREEN (AS 65001), and AS 65000 in
the default VRF. BLUE and GREEN import the routes of two neighbors, which are
both r2 (AS 65200):
- a neighbor in RED, which exports its routes to the VPN table, in IPv4 and IPv6,
  a member of the group PEERS
- a neighbor of the default VRF in IPv4 VPN
Each sends, with its own AS in front:

    CLEAN      no other AS        ORIGIN          65000
    TRANSIT    65000 65300        GREENS          65001
    TWICE      65000 65000        GREENS_TRANSIT  65001 65300
    BOTH       65000 65001 65000  LOCAL_AS        65100
    PREPENDED  no other AS, the import policy of RED puts 65000 in front (IPv4)

Every test sets all settings of the neighbor itself, none depends on another.

r2 announces graceful restart, which it does for IPv4 and IPv6 unicast: r1 keeps
the routes in RED while bgpd of r2 is away.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import (
    kill_router_daemons,
    shutdown_bringup_interface_in_kernel,
    start_router_daemons,
)
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

VRFS = {
    "r1": {"RED": 1001, "BLUE": 1002, "GREEN": 1003},
    "r2": {"WHITE": 1004},
}


class Source:
    """A neighbor of r1 in one family: where its settings are, the routes it
    sends, and the table of r1 that has them as received. by_group: the
    allowance is set at its group."""

    def __init__(self, vrf, address, family, prefix, show, group=None, by_group=False):
        bgp = vrf_xpath(vrf, "/frr-bgp:bgp")
        self.neighbor = bgp + "/neighbor[address='%s']" % address
        self.holders = [self.neighbor]
        if group is not None:
            self.holders.append(bgp + "/group[name='%s']" % group)
        self.holder = self.holders[-1] if by_group else self.neighbor
        self.family = family
        # the family of the VRFs that import the routes
        self.vrf_family = "ipv6" if family.startswith("ipv6") else "ipv4"
        self.show = show
        (
            self.CLEAN,
            self.ORIGIN,
            self.TRANSIT,
            self.LOCAL_AS,
            self.GREENS,
            self.PREPENDED,
            self.TWICE,
            self.GREENS_TRANSIT,
            self.BOTH,
        ) = [prefix % number for number in range(1, 10)]

    def set(self, allow=None, gate=None, local_as=None, run=None):
        """allow-own-as, allow-own-as-policy, allow-own-as-only-consecutive
        (run) and the local-as of the neighbor: a number, or the leaves of the
        container. None: unset."""
        family = "/address-family/" + self.family
        edits = [("remove", self.neighbor + "/local-as", None)]
        for holder in self.holders:
            edits += [
                ("remove", holder + family + "/allow-own-as", None),
                ("remove", holder + family + "/allow-own-as-policy", None),
                ("remove", holder + family + "/allow-own-as-only-consecutive", None),
            ]
        leaves = {}
        if allow is not None:
            leaves["allow-own-as"] = allow
        if gate is not None:
            leaves["allow-own-as-policy"] = [gate]
        if run is not None:
            leaves["allow-own-as-only-consecutive"] = run
        if leaves:
            edits.append(
                ("merge", self.holder + family, {"frr-bgp:" + self.family: leaves})
            )
        if isinstance(local_as, int):
            local_as = {"as-number": local_as}
        if local_as is not None:
            edits.append(
                (
                    "merge",
                    self.neighbor + "/local-as",
                    {"frr-bgp:local-as": local_as},
                )
            )
        edits_ok(get_topogen().gears["r1"], edits)

    def routes(self):
        out = get_topogen().gears["r1"].vtysh_cmd(self.show + " json", isjson=True)
        if "vpn" not in self.family:
            return out.get("routes", {})
        routes = out.get("routes", {}).get("routeDistinguishers", {})
        return routes.get("65200:4", {})

    def received(self):
        "The routes of the neighbor that r1 accepted, and the AS paths of each."
        return paths_of(self.routes())

    def is_stale(self):
        "r1 has the routes of the neighbor and waits for it."
        paths = self.routes().get(self.CLEAN, [])
        return bool(paths) and all(path.get("stale") for path in paths)

    def imported(self, vrf):
        "The routes of vrf and the AS paths of each."
        show = "show bgp vrf %s %s unicast json" % (vrf, self.vrf_family)
        out = get_topogen().gears["r1"].vtysh_cmd(show, isjson=True)
        return paths_of(out.get("routes", {}))


RED4 = Source(
    "RED",
    "192.0.2.2",
    "ipv4-unicast",
    "10.%d.0.0/24",
    "show bgp vrf RED ipv4 unicast",
    group="PEERS",
)
RED4_GROUP = Source(
    "RED",
    "192.0.2.2",
    "ipv4-unicast",
    "10.%d.0.0/24",
    "show bgp vrf RED ipv4 unicast",
    group="PEERS",
    by_group=True,
)
RED6 = Source(
    "RED",
    "192.0.2.2",
    "ipv6-unicast",
    "2001:db8:%d::/48",
    "show bgp vrf RED ipv6 unicast",
)
VPN4 = Source(
    "default", "198.51.100.2", "ipv4-vpn", "10.1%d.0.0/24", "show bgp ipv4 vpn"
)

SOURCES = pytest.mark.parametrize(
    "source", [RED4, RED6, VPN4], ids=["ipv4", "ipv6", "ipv4-vpn"]
)


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    for name in ("s1", "s2"):
        switch = tgen.add_switch(name)
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for router, vrfs in VRFS.items():
        for name, table in vrfs.items():
            tgen.gears[router].cmd_raises(
                "ip link add %s type vrf table %d" % (name, table)
            )
            shutdown_bringup_interface_in_kernel(tgen, router, name, True)
    tgen.gears["r1"].cmd_raises("ip link set r1-eth0 master RED")
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def paths_of(routes):
    return {p: [e.get("path") for e in entries] for p, entries in routes.items()}


def expect(where, have, there, absent):
    "have() has the routes of there and none of absent."

    def check():
        routes = have()
        missing = [p for p in there if p not in routes]
        wrong = [p for p in absent if p in routes]
        if not missing and not wrong:
            return None
        return "%s: missing %s, not expected %s, there is %s" % (
            where,
            missing,
            wrong,
            routes,
        )

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


def expect_received(source, there=(), absent=()):
    expect("received", source.received, there, absent)


def expect_imported(source, vrf, there=(), absent=()):
    expect(vrf, lambda: source.imported(vrf), there, absent)


def expect_path(source, path):
    "CLEAN was received with this AS path."

    def check():
        have = source.received().get(source.CLEAN)
        return None if have == [path] else "CLEAN: %s" % have

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


def fresh(source):
    """The routes of the neighbor are gone from every VRF and came again,
    received under no allowance: a change of the local-as is a new session. The
    next call of set() makes one more."""
    source.set(local_as=65100)
    expect_path(source, "65100 65200")
    expect_imported(source, "BLUE", absent=[source.ORIGIN])
    expect_imported(source, "GREEN", absent=[source.GREENS])


#
# on receipt
#


@SOURCES
def test_unset(source):
    "The AS of the instance may not stand in the path."
    source.set()
    expect_received(
        source, [source.CLEAN, source.GREENS], [source.ORIGIN, source.TRANSIT]
    )


@SOURCES
def test_number(source):
    "It may stand in it once, anywhere."
    source.set(allow=1)
    expect_received(
        source,
        [source.CLEAN, source.GREENS, source.ORIGIN, source.TRANSIT],
        [source.TWICE],
    )


@SOURCES
def test_origin(source):
    "It may stand in it as the origin, in any number."
    source.set(allow="origin")
    expect_received(
        source,
        [source.CLEAN, source.GREENS, source.ORIGIN, source.TWICE],
        [source.TRANSIT],
    )


@SOURCES
def test_unlimited(source):
    "It may stand in it anywhere and in any number, for a VRF too."
    source.set(allow="unlimited")
    want = [source.CLEAN, source.ORIGIN, source.TRANSIT, source.TWICE, source.BOTH]
    expect_received(source, want + [source.GREENS, source.GREENS_TRANSIT])
    expect_imported(source, "BLUE", want)
    expect_imported(source, "GREEN", want + [source.GREENS, source.GREENS_TRANSIT])


@SOURCES
def test_only_consecutive(source):
    """Side by side alone: BOTH has the AS of the router twice with another one
    between. False is as unset."""
    source.set(allow="unlimited", run=True)
    want = [source.CLEAN, source.ORIGIN, source.TRANSIT, source.TWICE]
    expect_received(source, want, [source.BOTH])
    expect_imported(source, "BLUE", want, [source.BOTH])
    source.set(allow="unlimited", run=False)
    expect_received(source, want + [source.BOTH])
    expect_imported(source, "BLUE", want + [source.BOTH])
    source.set(allow=1, run=True)
    expect_received(source, [source.CLEAN, source.ORIGIN], [source.TWICE, source.BOTH])


@SOURCES
def test_zero(source):
    "0 allows nothing."
    source.set(allow=1)
    expect_received(source, [source.CLEAN, source.ORIGIN])
    source.set(allow=0)
    expect_received(source, [source.CLEAN, source.GREENS], [source.ORIGIN])
    expect_imported(source, "GREEN", [source.CLEAN], [source.GREENS])


def test_neighbor_over_its_group():
    "Each leaf comes from the neighbor where it has one, else from its group."
    family = RED4.neighbor + "/address-family/ipv4-unicast"
    RED4_GROUP.set(allow="unlimited", run=True)
    expect_received(RED4, [RED4.CLEAN, RED4.TWICE], [RED4.BOTH])
    edits_ok(
        get_topogen().gears["r1"],
        [
            (
                "merge",
                family + "/allow-own-as-only-consecutive",
                {"frr-bgp:allow-own-as-only-consecutive": False},
            )
        ],
    )
    expect_received(RED4, [RED4.CLEAN, RED4.TWICE, RED4.BOTH])
    edits_ok(
        get_topogen().gears["r1"],
        [("merge", family + "/allow-own-as", {"frr-bgp:allow-own-as": 0})],
    )
    expect_received(RED4, [RED4.CLEAN], [RED4.ORIGIN, RED4.TWICE])


@pytest.mark.parametrize(
    "allow, run, want",
    [
        (None, None, {}),
        (0, None, {"allowAsInCount": 0}),
        (255, None, {"allowAsInCount": 255}),
        ("origin", None, {"allowAsInOrigin": True}),
        ("unlimited", None, {"allowAsInUnlimited": True}),
        ("unlimited", False, {"allowAsInUnlimited": True}),
        (2, True, {"allowAsInCount": 2, "allowAsInOnlyConsecutive": True}),
    ],
)
def test_show(allow, run, want):
    "show bgp neighbors says the setting."
    RED4.set(allow=allow, run=run)

    def check():
        out = (
            get_topogen()
            .gears["r1"]
            .vtysh_cmd("show bgp vrf RED neighbors 192.0.2.2 json", isjson=True)
        )
        family = out["192.0.2.2"]["addressFamilyInfo"]["ipv4Unicast"]
        have = {k: v for k, v in family.items() if k.startswith("allowAsIn")}
        return None if have == want else have

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


def test_gate_denies():
    "The route-map gives no route the allowance. A route that needs none is accepted."
    RED4.set(allow=1, gate="NONE")
    expect_received(RED4, [RED4.CLEAN, RED4.GREENS], [RED4.ORIGIN, RED4.TRANSIT])


#
# on receipt, beside a local-as
#

LOCAL_AS_FORMS = pytest.mark.parametrize(
    "local_as",
    [
        {"as-number": 65100},
        {"as-number": 65100, "prepend-on-receive": True},
        {"as-number": 65100, "prepend-on-receive": False},
    ],
    ids=["unset", "prepended", "not-prepended"],
)


@SOURCES
@LOCAL_AS_FORMS
def test_local_as_unset(source, local_as):
    """The local-as may not stand in the path that the neighbor sends either.
    That the router puts it in front itself says nothing."""
    source.set(local_as=local_as)
    expect_received(
        source,
        [source.CLEAN, source.GREENS],
        [source.LOCAL_AS, source.ORIGIN, source.TRANSIT],
    )


@SOURCES
@LOCAL_AS_FORMS
def test_local_as_and_a_number(source, local_as):
    "The number is what the neighbor may send, for each AS of the router."
    source.set(allow=1, local_as=local_as)
    expect_received(
        source,
        [source.CLEAN, source.ORIGIN, source.TRANSIT, source.LOCAL_AS],
        [source.TWICE],
    )


@SOURCES
@LOCAL_AS_FORMS
def test_local_as_and_origin(source, local_as):
    "The origin is that of the path that the neighbor sends."
    source.set(allow="origin", local_as=local_as)
    expect_received(
        source,
        [source.CLEAN, source.GREENS, source.ORIGIN, source.LOCAL_AS],
        [source.TRANSIT],
    )


@SOURCES
@LOCAL_AS_FORMS
def test_local_as_and_only_consecutive(source, local_as):
    """The local-as once in what the neighbor sends is one run, whatever the
    router puts in front."""
    source.set(allow="unlimited", run=True, local_as=local_as)
    expect_received(
        source, [source.CLEAN, source.TWICE, source.LOCAL_AS], [source.BOTH]
    )


@LOCAL_AS_FORMS
def test_local_as_and_a_gate(local_as):
    "The policy denies the allowance. The routes that need none are accepted."
    RED4.set(allow=1, gate="NONE", local_as=local_as)
    expect_received(
        RED4, [RED4.CLEAN, RED4.GREENS], [RED4.LOCAL_AS, RED4.ORIGIN, RED4.TRANSIT]
    )


def test_local_as_refused_by_the_import_policy():
    """The AS of the instance is allowed once, and an entry of the import policy
    refuses the local-as, as the manual writes it down."""
    r1 = get_topogen().gears["r1"]
    policy = "/frr-policy:policy"
    names = RED4.neighbor + "/address-family/ipv4-unicast/import-policy"
    lists = [
        {
            "name": "LOCAL-AS",
            "entry": [
                {"name": "10", "action": "permit", "regular-expression": "_65100_"}
            ],
        }
    ]
    statements = [
        {
            "name": "NO-LOCAL-AS",
            "entry": [
                {
                    "name": "loop",
                    "from": {"as-path": {"list": "LOCAL-AS"}},
                    "action": {"type": "reject"},
                },
                {"name": "rest", "action": {"type": "next-policy"}},
            ],
        }
    ]
    want = [RED4.CLEAN, RED4.ORIGIN, RED4.TRANSIT]
    RED4.set(allow=1, local_as=65100)
    expect_received(RED4, want + [RED4.LOCAL_AS])
    try:
        edits_ok(
            r1,
            [
                (
                    "merge",
                    policy,
                    {
                        "frr-policy:policy": {
                            "as-path-list": lists,
                            "policy-statement": statements,
                        }
                    },
                ),
                ("remove", names + "[.='IMPORT']", None),
                (
                    "merge",
                    names[: names.rindex("/")],
                    {
                        "frr-bgp:ipv4-unicast": {
                            "import-policy": ["NO-LOCAL-AS", "IMPORT"]
                        }
                    },
                ),
            ],
        )
        expect_received(RED4, want, [RED4.LOCAL_AS])
    finally:
        edits_ok(r1, [("remove", names + "[.='NO-LOCAL-AS']", None)])
    expect_received(RED4, want + [RED4.LOCAL_AS])


#
# at the import into the VRFs
#


@SOURCES
def test_vrf_import_with_a_number(source):
    "What the neighbor is allowed holds for the VRFs that import its routes."
    fresh(source)
    source.set(allow=1)
    want = [source.CLEAN, source.ORIGIN, source.TRANSIT, source.GREENS]
    expect_received(source, want)
    expect_imported(source, "BLUE", want, [source.TWICE])
    expect_imported(source, "GREEN", want, [source.TWICE])


@SOURCES
def test_vrf_import_with_origin(source):
    """The router accepts its AS as the origin, BLUE and GREEN accept theirs.
    GREEN refuses a route where its AS is not the origin."""
    fresh(source)
    source.set(allow="origin")
    want = [source.CLEAN, source.ORIGIN, source.GREENS]
    expect_received(source, want + [source.GREENS_TRANSIT], [source.TRANSIT])
    expect_imported(source, "BLUE", want, [source.TRANSIT])
    expect_imported(source, "GREEN", want, [source.TRANSIT, source.GREENS_TRANSIT])


@SOURCES
def test_vrf_import_with_origin_more_than_once(source):
    "The origin AS may stand there in any number, in BLUE as on receipt."
    fresh(source)
    source.set(allow="origin")
    expect_received(source, [source.CLEAN, source.TWICE])
    expect_imported(source, "BLUE", [source.CLEAN, source.TWICE])


@pytest.mark.parametrize("gate", ["NONE", "ALL"], ids=["denies", "permits"])
def test_vrf_import_with_a_gate(gate):
    """The route-map is asked on receipt alone. A VRF that needs the allowance
    for a route takes the number, whatever the route-map says of the route."""
    fresh(RED4)
    RED4.set(allow=1, gate=gate)
    if gate == "ALL":
        expect_received(RED4, [RED4.CLEAN, RED4.GREENS, RED4.ORIGIN])
    else:
        expect_received(RED4, [RED4.CLEAN, RED4.GREENS], [RED4.ORIGIN])
    expect_imported(RED4, "GREEN", [RED4.CLEAN, RED4.GREENS])


#
# a change of the setting
#

CHANGES = pytest.mark.parametrize(
    "source, vrf, route",
    [
        (RED4, "GREEN", "GREENS"),
        (RED6, "GREEN", "GREENS"),
        (VPN4, "GREEN", "GREENS"),
        (RED4, "BLUE", "PREPENDED"),
        (RED4_GROUP, "GREEN", "GREENS"),
    ],
    ids=["ipv4", "ipv6", "ipv4-vpn", "ipv4-policy", "ipv4-group"],
)


@CHANGES
def test_change_reaches_the_vrf(source, vrf, route):
    """A route that is received with and without an allowance, and that vrf takes
    only with one: vrf has the AS of the origin, or the import policy of the
    neighbor put the AS into the path. The allowance comes and vrf takes the
    route."""
    prefix = getattr(source, route)
    fresh(source)
    source.set()
    expect_path(source, "65200")
    expect_received(source, [source.CLEAN, prefix], [source.ORIGIN])
    expect_imported(source, vrf, [source.CLEAN], [prefix])
    source.set(allow=1)
    expect_received(source, [source.ORIGIN, prefix])
    expect_imported(source, vrf, [source.CLEAN, prefix])


@CHANGES
def test_end_reaches_the_vrf(source, vrf, route):
    "The allowance goes, and the route goes from vrf."
    prefix = getattr(source, route)
    fresh(source)
    source.set(allow=1)
    expect_received(source, [source.ORIGIN, prefix])
    expect_imported(source, vrf, [source.CLEAN, prefix])
    source.set()
    expect_received(source, [source.CLEAN, prefix], [source.ORIGIN])
    expect_imported(source, vrf, [source.CLEAN], [prefix])


@SOURCES
def test_change_of_a_refused_route(source):
    "A route that was refused on receipt arrives there and in BLUE, and leaves both."
    source.set()
    expect_received(source, [source.CLEAN], [source.ORIGIN])
    source.set(allow=1)
    expect_received(source, [source.ORIGIN])
    expect_imported(source, "BLUE", [source.CLEAN, source.ORIGIN])
    source.set()
    expect_received(source, [source.CLEAN], [source.ORIGIN])
    expect_imported(source, "BLUE", [source.CLEAN], [source.ORIGIN])


@SOURCES
def test_change_that_receipt_answers_differently(source):
    """From "origin" to 1: GREEN, whose AS stands once in the middle, would take
    BOTH now, and receipt refuses it, because the AS of the router stands there
    twice. GREEN does not get it, and a larger number brings it."""
    fresh(source)
    source.set(allow="origin")
    expect_received(source, [source.CLEAN, source.BOTH])
    expect_imported(source, "GREEN", [source.CLEAN], [source.BOTH])
    source.set(allow=1)
    expect_received(source, [source.CLEAN, source.TRANSIT], [source.BOTH])
    expect_imported(source, "GREEN", [source.CLEAN, source.TRANSIT], [source.BOTH])
    source.set(allow=2)
    expect_received(source, [source.CLEAN, source.BOTH])
    expect_imported(source, "GREEN", [source.CLEAN, source.BOTH])


def test_same_route_comes_again():
    """The import policy put the AS of RED into the path of PREPENDED, so the
    route as it is stored needs an allowance that the route as it is sent does
    not. When that goes, GREEN has the route again as soon as the neighbor has
    sent it again, though nothing in it changed."""
    want = [RED4.CLEAN, RED4.PREPENDED]
    fresh(RED4)
    RED4.set(allow=1)
    expect_received(RED4, want + [RED4.ORIGIN])
    expect_imported(RED4, "GREEN", want + [RED4.ORIGIN])
    RED4.set()
    # the answer to the route refresh takes ORIGIN away
    expect_received(RED4, want, [RED4.ORIGIN])
    expect_imported(RED4, "GREEN", want, [RED4.ORIGIN])


#
# while the neighbor is away
#


def neighbor_goes():
    kill_router_daemons(get_topogen(), "r2", ["bgpd"], save_config=False)

    def check():
        have = [s.family for s in (RED4, RED6) if not s.is_stale()]
        return "not stale: %s" % have if have else None

    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, result


def neighbor_returns():
    start_router_daemons(get_topogen(), "r2", ["bgpd"])

    def check():
        for source in (RED4, RED6, VPN4):
            if source.CLEAN not in source.received() or source.is_stale():
                return "%s: still away" % source.family
        return None

    _, result = topotest.run_and_expect(check, None, count=120, wait=1)
    assert result is None, result


@pytest.mark.parametrize("source", [RED4, RED6], ids=["ipv4", "ipv6"])
def test_change_while_the_neighbor_is_away(source):
    """The routes that r1 keeps are under the setting of now: a VRF gets those it
    allows and loses the others at once. One that receipt will refuse is in no
    VRF, also not in one that begins to import in the meantime."""
    target = vrf_xpath(
        "GREEN", "/frr-bgp:bgp/address-family/%s-unicast" % source.vrf_family
    )
    target += "/vpn-leaking/import-from-vpn"

    def imports(on):
        edits_ok(
            get_topogen().gears["r1"],
            [("merge", target, {"frr-bgp:import-from-vpn": on})],
        )

    fresh(source)
    source.set(allow="origin")
    expect_received(source, [source.CLEAN, source.BOTH, source.GREENS_TRANSIT])
    expect_imported(
        source, "GREEN", [source.CLEAN], [source.BOTH, source.GREENS_TRANSIT]
    )
    try:
        neighbor_goes()
        source.set(allow=1)
        expect_imported(
            source, "GREEN", [source.CLEAN, source.GREENS_TRANSIT], [source.BOTH]
        )
        # it is kept, for the receipt to decide
        expect_received(source, [source.BOTH])
        assert source.is_stale()
        imports(False)
        expect_imported(source, "GREEN", absent=[source.CLEAN])
        imports(True)
        expect_imported(
            source, "GREEN", [source.CLEAN, source.GREENS_TRANSIT], [source.BOTH]
        )
        source.set(allow=2)
        expect_imported(source, "GREEN", [source.BOTH, source.GREENS_TRANSIT])
        source.set(allow=1)
        expect_imported(source, "GREEN", [source.GREENS_TRANSIT], [source.BOTH])
        assert source.is_stale()
    finally:
        neighbor_returns()
    expect_received(source, [source.CLEAN, source.GREENS_TRANSIT], [source.BOTH])
    expect_imported(
        source, "GREEN", [source.CLEAN, source.GREENS_TRANSIT], [source.BOTH]
    )


@pytest.mark.parametrize("source", [RED4, RED6], ids=["ipv4", "ipv6"])
@LOCAL_AS_FORMS
def test_local_as_while_the_neighbor_is_away(source, local_as):
    """The kept paths can have the local-as in front. A changed setting is asked
    of what the neighbor sent, as receipt does when it is back: the VRFs keep the
    routes that need nothing."""
    want = [source.CLEAN, source.LOCAL_AS, source.ORIGIN]
    # another path in between: what comes then is of the last session
    source.set(local_as=65110)
    expect_path(source, "65110 65200")
    source.set(allow="origin", local_as=local_as)
    prepended = local_as.get("prepend-on-receive", True)
    expect_path(source, "65100 65200" if prepended else "65200")
    expect_received(source, want)
    expect_imported(source, "BLUE", want)
    try:
        neighbor_goes()
        source.set(allow=1, local_as=local_as)
        expect_imported(source, "BLUE", want)
        source.set(local_as=local_as)
        expect_imported(
            source, "BLUE", [source.CLEAN], [source.LOCAL_AS, source.ORIGIN]
        )
        assert source.is_stale()
        source.set(allow="origin", local_as=local_as)
        expect_imported(source, "BLUE", want)
        assert source.is_stale()
    finally:
        neighbor_returns()
    expect_received(source, want)
    expect_imported(source, "BLUE", want)


def test_same_route_comes_out_of_a_restart():
    """PREPENDED is held back while the neighbor is away, and GREEN has it again
    when the neighbor returns and sends it as it was."""
    fresh(RED4)
    RED4.set(allow=1)
    expect_received(RED4, [RED4.CLEAN, RED4.PREPENDED, RED4.ORIGIN])
    expect_imported(RED4, "GREEN", [RED4.CLEAN, RED4.PREPENDED])
    try:
        neighbor_goes()
        RED4.set()
        expect_imported(RED4, "GREEN", [RED4.CLEAN], [RED4.PREPENDED, RED4.ORIGIN])
        assert RED4.is_stale()
    finally:
        neighbor_returns()
    expect_imported(RED4, "GREEN", [RED4.CLEAN, RED4.PREPENDED], [RED4.ORIGIN])


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
