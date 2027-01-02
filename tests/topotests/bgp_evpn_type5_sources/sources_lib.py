# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The routers of the suites bgp_evpn_type5_sources, and what the cases do with
them.

r1 is a PE (AS 65000) with the tenant vrf100, L3VNI 100. Two customer routers
are its eBGP neighbors in the tenant, c1 (AS 65010) and c2 (AS 65020), with
IPv4 and IPv6 prefixes over one session each. r2 is a second PE, its iBGP
session with r1 carries EVPN: it shows what arrives. A second session of the
two runs in r1's VRF UL, a second underlay. The bridge domain of VNI 200 has
its SVI br200 in the tenant.

  c1 --- r1 (vrf100) === r2
  c2 ---/

c1 and c2 both announce one prefix of each family, the base. Every case has an
aggregate prefix of its own (block()), so a case that fails leaves the others
their state.
"""

import collections
import itertools
import json
import os

from lib import bgp_copies, topotest
from lib.mgmt_edit import edits_ok, config_loads_ok, edit_ok, vrf_xpath
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

TENANT = "vrf100"
# below a vrf
IP_PREFIX = "/frr-services:l3vpn/domain[name='dc']/evpn/ip-prefix-routes"

BEST = "best-path"
GATEWAY = "gateway"

# A family: its name, its path below a vrf, the prefix that c1 and c2 both
# announce and their addresses, the next hops of what they announce.
Family = collections.namedtuple("Family", "name unicast base customers")
V4 = Family(
    "ipv4",
    "/frr-bgp:bgp/address-family/ipv4-unicast",
    "10.100.0.0/24",
    ("10.0.1.0", "10.0.2.0"),
)
V6 = Family(
    "ipv6",
    "/frr-bgp:bgp/address-family/ipv6-unicast",
    "2001:db8:100::/64",
    ("fd00:1::2", "fd00:2::2"),
)
FAMILIES = (V4, V6)

BLOCKS = itertools.count(1)
MARKERS = itertools.count(1)


def family_of(prefix):
    return V6 if ":" in prefix else V4


def build_topo(tgen):
    for name in ("r1", "r2", "c1", "c2"):
        tgen.add_router(name)
    pairs = (("r1", "c1"), ("r1", "c2"), ("r1", "r2"), ("r1", "r2"))
    for index, pair in enumerate(pairs, 1):
        switch = tgen.add_switch("s%d" % index)
        for name in pair:
            switch.add_link(tgen.gears[name])


def routers(name):
    "The four routers, configured by their frr.conf, for a module fixture."
    tgen = Topogen(build_topo, name)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for name, local in (("r1", "10.0.0.1"), ("r2", "10.0.0.2")):
        router = tgen.gears[name]
        router.cmd_raises("ip link add %s up type vrf table 100" % TENANT)
        for vni in (100, 200) if name == "r1" else (100,):
            router.cmd_raises(
                "ip link add br%d up master %s type bridge" % (vni, TENANT)
            )
            router.cmd_raises(
                "ip link add vxlan%d up master br%d type vxlan id %d"
                " dstport 4789 local %s nolearning" % (vni, vni, vni, local)
            )
    r1.cmd_raises("ip link add UL up type vrf table 200")
    for link, vrf in (("r1-eth0", TENANT), ("r1-eth1", TENANT), ("r1-eth3", "UL")):
        r1.cmd_raises("ip link set %s master %s" % (link, vrf))
    for router in tgen.routers().values():
        # an address is there at once, a session that is up before it would
        # have no IPv6 next hop
        router.cmd_raises("sysctl -w net.ipv6.conf.all.accept_dad=0")
        for link in router.links:
            router.cmd_raises("sysctl -w net.ipv6.conf.%s.accept_dad=0" % link)
        router.load_frr_config(
            os.path.join(CWD, router.name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    for router in tgen.routers().values():
        config_loads_ok(router)
    yield tgen
    tgen.stop_topology()


def daemons_run(tgen):
    "Every daemon runs. For the start of a case, whatever a case before it did."
    for router in tgen.routers().values():
        down = router.check_router_running()
        assert not down, "%s: %s" % (router.name, down)


def record_is_right(tgen, step):
    "The record of copies of r1 and r2 has no error (lib/bgp_copies.py)."
    for name in ("r1", "r2"):
        bgp_copies.check_router(tgen.gears[name], step)


# Configuration


def merge(router, path, vrf, data, gone=()):
    """Merge data at path below the vrf entry of router. The leaf-lists gone below
    path are emptied in the same commit, before."""
    node = data
    for step in reversed([part for part in path.split("/") if part]):
        name, _, key = step.partition("[")
        if key:
            leaf, value = key.rstrip("]").split("=")
            node = {name: [dict(node, **{leaf: value.strip("'")})]}
        else:
            node = {name: node}
    edits_ok(
        router,
        [("remove", vrf_xpath(vrf, path + "/" + leaf), None) for leaf in gone]
        + [("merge", vrf_xpath(vrf), {"frr-vrf:vrf": [dict(node, name=vrf)]})],
    )


def set_rd(router, number):
    "The RD of the tenant at router is 10.0.0.1:number."
    rd = {"ipv4": {"administrator": "10.0.0.1", "assigned-number": number}}
    merge(router, IP_PREFIX.rsplit("/", 1)[0], TENANT, {"rd": rd})


def set_mode(tgen, family, mode):
    "r1 exports family in this mode, None for not at all, and r2 shows it."
    path = IP_PREFIX + "/" + family.name
    if mode:
        gateway = "enable" if mode == GATEWAY else "disable"
        leaves = {"advertise": "enable", "gateway-ip": gateway}
        merge(tgen.gears["r1"], path, TENANT, leaves)
    else:
        edit_ok(tgen.gears["r1"], "remove", vrf_xpath(TENANT, path))
    base = family.base
    want = {None: [], BEST: [None], GATEWAY: list(family.customers)}[mode]
    poll(
        lambda: sorted(gateways(tgen.gears["r1"], base), key=str),
        want,
        "r1: the gateways of the type 5 routes of %s in mode %s" % (base, mode),
    )
    poll(
        lambda: len(gateways(tgen.gears["r2"], base)),
        1 if mode else 0,
        "r2: the type 5 routes of %s in mode %s" % (base, mode),
    )


def announce(router, prefix, route_map="MED10"):
    "The customer router announces prefix with the attributes of route_map."
    network = {"network": [{"prefix": prefix, "policy": [route_map]}]}
    gone = ["network[prefix='%s']/policy" % prefix]
    merge(router, family_of(prefix).unicast, "default", network, gone)


def withdraw(router, prefix):
    edit_ok(
        router,
        "remove",
        vrf_xpath(
            "default", family_of(prefix).unicast + "/network[prefix='%s']" % prefix
        ),
    )


def aggregate(tgen, prefix, **leaves):
    "The tenant has the aggregate prefix with these leaves."
    entry = {name.replace("_", "-"): value for name, value in leaves.items()}
    data = {"aggregate": [dict(entry, prefix=prefix)]}
    merge(tgen.gears["r1"], family_of(prefix).unicast, TENANT, data)


def aggregate_xpath(prefix):
    "The aggregate prefix of the tenant."
    path = family_of(prefix).unicast + "/aggregate[prefix='%s']" % prefix
    return vrf_xpath(TENANT, path)


def block(family):
    "An aggregate prefix of family and two routes below it, of no other case."
    number = next(BLOCKS)
    if family is V6:
        return (
            "2001:db8:%d::/48" % number,
            "2001:db8:%d:1::/64" % number,
            "2001:db8:%d:2::/64" % number,
        )
    return (
        "10.%d.0.0/16" % number,
        "10.%d.1.0/24" % number,
        "10.%d.2.0/24" % number,
    )


# State


def poll(read, want, what, count=60):
    "read() becomes want, looked at every half second."
    _, found = topotest.run_and_expect(read, want, count=count, wait=0.5)
    assert found == want, "%s: %r, due %r" % (what, found, want)


def show(router, command):
    "The JSON of a show command, parsed strictly."
    text = router.vtysh_cmd(command + " json")
    try:
        return json.loads(text)
    except ValueError:
        raise AssertionError("%s: %s: %r" % (router.name, command, text[:300]))


def route_key(prefix):
    "The name of the type 5 route of prefix in a show."
    address, length = prefix.split("/")
    return "[5]:[0]:[%s]:[%s]" % (length, address)


def type5_table(router):
    """The type 5 routes in router's EVPN table: RD, then the name of the
    route, then its paths."""
    table = {}
    for rd, entry in show(
        router, "show bgp l2vpn evpn route detail type prefix"
    ).items():
        if not isinstance(entry, dict):
            continue
        for key, route in entry.items():
            if not key.startswith("[5]"):
                continue
            paths = []
            for path in route["paths"]:
                paths.extend(path if isinstance(path, list) else [path])
            table.setdefault(rd, {})[key] = paths
    return table


def type5_prefixes(router, stale=False):
    """The RD and the number of paths of each type 5 route in router's EVPN
    table, or of those paths that are stale."""
    return {
        rd: {
            key: len([path for path in paths if not stale or path.get("stale")])
            for key, paths in routes.items()
        }
        for rd, routes in type5_table(router).items()
    }


def type5(router, prefix):
    "The type 5 routes of prefix in router's EVPN table, of every RD."
    key = route_key(prefix)
    return [
        path for routes in type5_table(router).values() for path in routes.get(key, [])
    ]


def gateways(router, prefix):
    return [path.get("gatewayIP") for path in type5(router, prefix)]


def metrics(router, prefix):
    return [path.get("metric") for path in type5(router, prefix)]


def tenant_paths(tgen, prefix):
    "The routes of prefix in the tenant's table on r1."
    command = "show bgp vrf %s %s unicast %s" % (
        TENANT,
        family_of(prefix).name,
        prefix,
    )
    return show(tgen.gears["r1"], command).get("paths", [])


def source_is(tgen, prefix, **want):
    "The one route of prefix in the tenant on r1 has these values."

    def read():
        paths = tenant_paths(tgen, prefix)
        if len(paths) != 1:
            return paths
        return {name: paths[0].get(name) for name in want}

    poll(read, want, "r1: %s in %s" % (prefix, TENANT))


def source_is_gone(tgen, prefix):
    poll(lambda: tenant_paths(tgen, prefix), [], "r1: %s in %s" % (prefix, TENANT))


def settled(tgen, family, metric=10):
    """All that r1 has received of family before this has gone through its
    selection and to r2: a new route of c1, received after it, is at r2, with
    this metric."""
    number = next(MARKERS)
    marker = "10.250.%d.0/24" % number
    if family is V6:
        marker = "2001:db8:ff00:%d::/64" % number
    announce(tgen.gears["c1"], marker)
    exported(tgen, marker, metric)


def exported(tgen, prefix, metric=10):
    "prefix has one type 5 route, at r1 and at r2, with this metric."
    for name in ("r1", "r2"):
        poll(
            lambda: metrics(tgen.gears[name], prefix),
            [metric],
            "%s: the metrics of the type 5 routes of %s" % (name, prefix),
        )


def not_exported(tgen, prefix, why):
    "prefix has no type 5 route, at r1 and at r2, once r1 is through."
    settled(tgen, family_of(prefix))
    for name in ("r1", "r2"):
        topotest.expect_within(
            lambda: gateways(tgen.gears[name], prefix),
            [],
            5,
            "%s: the gateways of the type 5 routes of %s, %s" % (name, prefix, why),
        )
