# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the redistribute commands of the address-family nodes answer and
change, command by command: the exact bytes and the result code of every
answer, taken from bgpd's vty socket, and the complete change of bgpd's
running configuration (lib/vty_recorder.py).

The tables are built like the ones of test_bgp_core_api_af.py, on
af_tables.py: each is a list of steps (context, command), what is due is
the recorded table of the same name under vty_rows_redistribute/, taken from the
code before the commands were touched (pytest option --vty-record).
Every table starts from the configuration r1 starts with and passes alone.

The nodes: the IPv4 commands are installed in address-family ipv4 unicast
and, as hidden aliases, in the router node; the IPv6 ones in
address-family ipv6 unicast. Each table gives its commands in each of
these nodes of the default instance and of VRF RED.

The redistribution that bgpd registers in its zclient is kept per VRF: one
bitmap of VRFs per afi and type, one list of VRF and number per afi and
protocol (ospf, table), one list of VRF and table per afi for table-direct.
Every table removes every entry it made with its last rows, so that the
registrations are as before the table. A registration that a table leaves shows
in the answer of a later table (CMD_WARNING where a new entry was due to answer
success).

What the tables expect, to be checked against the recording:
- A set form whose entry, route-map and metric are as the command names
  them answers CMD_WARNING without a text: every row "given again" below.
  Any change of the entry answers success. In RED, whose VRF has no ID
  here (r1 has no device of VRF RED), nothing is registered (a
  registration is made for a VRF ID); given again, every type answers
  CMD_WARNING as well (the answer is decided by the
  configuration, not by the registration).
- A route-map that does not exist gives the note "The route-map 'NAME'
  does not exist." (the recorder's session is a shell session), printed
  before anything else, the command goes on (rows with RM-NONE, RM-OTHER).
- table-direct with table 254 or 255 is refused: "% 'table-direct', can
  not use 254 routing table" (255 alike), CMD_WARNING_CONFIG_FAILED, for
  set and removal, in IPv4 also in RED.
- The IPv6 forms of table-direct in RED are refused first: "% Only
  default BGP instance can use 'table-direct'",
  CMD_WARNING_CONFIG_FAILED, also with a table of 254 or 255. The IPv4
  forms are accepted in RED (kept).
- The IPv6 form of table-direct keeps the route-map and the metric it does
  not name (kept); every other set form removes them.
- A removal ignores the metric and the route-map it names (kept).
- The registration of an instance of ospf or table is one per VRF and
  afi: RED's entry after the default instance's answers
  success, and RED's removal leaves the default instance's registration,
  so that the default instance's next set answers CMD_WARNING (table
  redistribute_instance_shared).

A table sees no call out of a command: no message to zebra and no
withdrawal of routes. The probe of the calls (tests/bgpd/test_bgp_af_cli_redistribute.c)
records those.

Then maximum-paths, nexthop prefer-global and upa. The nodes they are
installed in: maximum-paths in the router node (hidden aliases, IPv4
unicast) and in IPv4 and IPv6 unicast and labeled-unicast; nexthop
prefer-global in IPv6 unicast, multicast and labeled-unicast; upa in IPv4
and IPv6 unicast. RED has the router node and the unicast and multicast
nodes. What the tables expect, to be checked against the recording:
- Every command answers success without a text, except:
- `no upa originate-all` where it is not configured: "% Global UPA
  origination is not configured", CMD_WARNING_CONFIG_FAILED.
- A command given in a node that does not have it: bgpd's CLI tries the
  parent nodes up to the router node. maximum-paths in IPv4 or IPv6
  multicast or unreachability lands in the router node's hidden alias and
  writes IPv4 unicast (kept: the refusal of unreachability in the handler
  is never reached). nexthop prefer-global in IPv4 unicast and upa in IPv4
  multicast find no command there: the CLI's answer for an unknown
  command, nothing changed.
- `maximum-paths ibgp N` without equal-cluster-length takes
  equal-cluster-length away; `no maximum-paths N` and `no maximum-paths
  ibgp N equal-cluster-length` ignore what they name; the eBGP and iBGP
  values are apart (kept).
- A value equal to bgpd's multipath number (MULTIPATH_NUM, no -e option)
  is not printed: the tables use 2, 3 and 4 only.
- `no nexthop prefer-global` stores false, which the configuration does
  not print (the default of every profile is false).
- `no upa max-routes N` ignores N (kept).
The refusals of maximum-paths above bgpd's -e number and of
unreachability, of nexthop prefer-global in another family and of `upa
originate-all` in another family than unicast are not reached from these
nodes: the rule test and the probe pin them.
"""

import os
import sys

import pytest
from lib import vty_recorder
from lib.mgmt_edit import config_loads_ok, native_edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_tables import (
    DEF,
    RED,
    observe,
    table_differences,
    tables_with_another_start,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic address-family commands"
    ),
]

ROWS = os.path.join(CWD, "vty_rows_redistribute")

# The configuration tree of bgpd when r1 had started.
STARTED = {}

# The nodes of the commands.
V4 = DEF + ["address-family ipv4 unicast"]
V6 = DEF + ["address-family ipv6 unicast"]
RED4 = RED + ["address-family ipv4 unicast"]
RED6 = RED + ["address-family ipv6 unicast"]
# The nodes of the IPv4 commands: both instances, both nodes.
IPV4_NODES = [V4, DEF, RED4, RED]
IPV6_NODES = [V6, RED6]


def cycle(context, command, removal):
    "The command given, given again, removed and removed again."
    return [
        (context, command),
        (context, command),
        (context, removal),
        (context, removal),
    ]


def cycles(nodes, command, removal):
    "cycle() in each of nodes."
    steps = []
    for context in nodes:
        steps += cycle(context, command, removal)
    return steps


# The nodes of maximum-paths, nexthop prefer-global and upa.
V4M = DEF + ["address-family ipv4 multicast"]
V6M = DEF + ["address-family ipv6 multicast"]
V4L = DEF + ["address-family ipv4 labeled-unicast"]
V6L = DEF + ["address-family ipv6 labeled-unicast"]
V4X = DEF + ["address-family ipv4 unreachability"]
V6X = DEF + ["address-family ipv6 unreachability"]
RED4M = RED + ["address-family ipv4 multicast"]
RED6M = RED + ["address-family ipv6 multicast"]
# The nodes of maximum-paths, both instances.
MAXPATHS_NODES = [V4, DEF, V6, V4L, V6L, RED4, RED, RED6]
PREFER_GLOBAL_NODES = [V6, V6M, V6L, RED6, RED6M]
UPA_NODES = [V4, V6, RED4, RED6]

# The connected routes and their removal.
CONNECTED = ("connected", "no redistribute connected")

# redistribute FRR_IP_REDIST_STR_BGPD and its removal. The router node
# shares the entry of IPv4 unicast.
REDISTRIBUTE = cycles(IPV4_NODES, "redistribute connected", CONNECTED[1]) + [
    (V4, "redistribute connected"),
    (DEF, "redistribute connected"),
    (DEF, "no redistribute connected route-map RM-NONE metric 5"),
    (V4, "redistribute kernel"),
    (V4, "redistribute static"),
    (RED4, "redistribute static"),
    (RED, "no redistribute static"),
    (V4, "no redistribute static metric 7"),
    (V4, "no redistribute kernel route-map RM-NONE"),
]


def route_map_steps(nodes, kind, removal):
    """The route-map form of kind (the type, with its instance where it has
    one) in each of nodes, and in the first node against what the other
    forms leave."""
    first = nodes[0]
    command = "redistribute %s route-map RM-NONE" % kind
    steps = [
        (first, command),
        (first, command),
        (first, "redistribute %s route-map RM-OTHER" % kind),
        (first, "redistribute %s" % kind),
        (first, command),
        (first, "redistribute %s metric 10" % kind),
        (first, command),
        (first, removal),
    ]
    return steps + cycles(nodes[1:], command, removal)


def metric_steps(nodes, kind, removal):
    "The metric form of kind in each of nodes, and its values in the first."
    first = nodes[0]
    steps = [
        (first, "redistribute %s metric 10" % kind),
        (first, "redistribute %s metric 10" % kind),
        (first, "redistribute %s metric 20" % kind),
        (first, "redistribute %s metric 0" % kind),
        (first, "redistribute %s metric 0" % kind),
        (first, "redistribute %s metric 4294967295" % kind),
        (first, "redistribute %s" % kind),
        (first, "redistribute %s metric 10" % kind),
        (first, "redistribute %s route-map RM-NONE" % kind),
        (first, "redistribute %s metric 10" % kind),
        (first, removal),
    ]
    return steps + cycles(nodes[1:], "redistribute %s metric 10" % kind, removal)


def both_steps(nodes, kind, removal, metric_first):
    """The form with a route-map and a metric, in the order of metric_first,
    in each of nodes, and in the first against the other order."""

    def form(rmap, metric, first_metric):
        if first_metric:
            return "redistribute %s metric %s route-map %s" % (kind, metric, rmap)
        return "redistribute %s route-map %s metric %s" % (kind, rmap, metric)

    first = nodes[0]
    steps = [
        (first, form("RM-NONE", 10, metric_first)),
        (first, form("RM-NONE", 10, metric_first)),
        (first, form("RM-NONE", 10, not metric_first)),
        (first, form("RM-NONE", 20, metric_first)),
        (first, form("RM-OTHER", 20, metric_first)),
        (first, "redistribute %s" % kind),
        (first, form("RM-OTHER", 20, metric_first)),
        (first, removal),
    ]
    return steps + cycles(nodes[1:], form("RM-NONE", 10, metric_first), removal)


def refused(nodes, form):
    "The form with table-direct 254 and 255, refused in each of nodes."
    steps = []
    for context in nodes:
        steps += [
            (context, form % "254"),
            (context, form % "255"),
        ]
    return steps


# redistribute <ospf|table|table-direct> (1-65535) and its removal.
REDISTRIBUTE_INSTANCE = (
    cycle(V4, "redistribute ospf 1", "no redistribute ospf 1")
    + cycle(V4, "redistribute table 100", "no redistribute table 100")
    + cycle(V4, "redistribute table-direct 100", "no redistribute table-direct 100")
    + [
        (V4, "redistribute ospf 1"),
        (V4, "redistribute ospf 2"),
        (V4, "no redistribute ospf 1 metric 5"),
        (V4, "no redistribute ospf 2 route-map RM-NONE"),
        (V4, "redistribute table 254"),
        (V4, "no redistribute table 254"),
        (V4, "redistribute table-direct 253"),
        (V4, "no redistribute table-direct 253"),
        (V4, "no redistribute table-direct 254"),
        (V4, "no redistribute table-direct 255 metric 5"),
    ]
    + refused(IPV4_NODES, "redistribute table-direct %s")
    + cycle(DEF, "redistribute ospf 1", "no redistribute ospf 1")
    + cycle(RED4, "redistribute table-direct 100", "no redistribute table-direct 100")
    + cycle(RED4, "redistribute ospf 1", "no redistribute ospf 1")
    + cycle(RED, "redistribute table 100", "no redistribute table 100")
    + [
        (RED, "no redistribute table-direct 254"),
    ]
)

# The registration of an instance of a protocol is one per VRF and afi,
# as the one of table-direct per table and VRF.
REDISTRIBUTE_INSTANCE_SHARED = [
    (V4, "redistribute ospf 3"),
    (RED4, "redistribute ospf 3"),
    (RED4, "no redistribute ospf 3"),
    (V4, "redistribute ospf 3"),
    (V4, "redistribute ospf 3"),
    (RED4, "redistribute ospf 3 route-map RM-NONE"),
    (V4, "redistribute ospf 3"),
    (RED4, "no redistribute ospf 3"),
    (V4, "no redistribute ospf 3"),
    (V4, "redistribute table 101"),
    (RED, "redistribute table 101"),
    (RED, "no redistribute table 101"),
    (V4, "redistribute table 101"),
    (V4, "no redistribute table 101"),
    (V4, "redistribute table-direct 102"),
    (RED4, "redistribute table-direct 102"),
    (RED4, "no redistribute table-direct 102"),
    (V4, "no redistribute table-direct 102"),
]

# redistribute FRR_IP6_REDIST_STR_BGPD and its removal; IPv4 and IPv6 have
# entries of their own.
IPV6_REDISTRIBUTE = cycles(IPV6_NODES, "redistribute connected", CONNECTED[1]) + [
    (V4, "redistribute connected"),
    (V6, "redistribute connected"),
    (V6, "no redistribute connected route-map RM-NONE"),
    (V6, "redistribute connected"),
    (V4, "no redistribute connected"),
    (V6, "no redistribute connected metric 5"),
    (V6, "redistribute static"),
    (V6, "no redistribute static"),
]

# redistribute table-direct (1-65535) [{metric|route-map}] of IPv6 and its
# removal: what it does not name stays.
IPV6_TABLE_DIRECT = [
    (V6, "redistribute table-direct 100"),
    (V6, "redistribute table-direct 100"),
    (V6, "redistribute table-direct 100 route-map RM-NONE"),
    (V6, "redistribute table-direct 100"),
    (V6, "redistribute table-direct 100 metric 5"),
    (V6, "redistribute table-direct 100 metric 5 route-map RM-NONE"),
    (V6, "redistribute table-direct 100 route-map RM-NONE metric 5"),
    (V6, "redistribute table-direct 100 route-map RM-OTHER metric 6"),
    (V6, "redistribute table-direct 100 metric 0"),
    (V6, "no redistribute table-direct 100 metric 9"),
    (V6, "no redistribute table-direct 100"),
    (V6, "redistribute table-direct 254"),
    (V6, "redistribute table-direct 255 route-map RM-NONE"),
    (V6, "no redistribute table-direct 255"),
    (V6, "no redistribute table-direct 254 route-map RM-NONE"),
    (RED6, "redistribute table-direct 100"),
    (RED6, "redistribute table-direct 254"),
    (RED6, "redistribute table-direct 100 route-map RM-NONE"),
    (RED6, "redistribute table-direct 100 metric 5"),
    (RED6, "no redistribute table-direct 100"),
    (RED6, "no redistribute table-direct 255"),
    (V4, "redistribute table-direct 100"),
    (V6, "redistribute table-direct 100"),
    (V6, "no redistribute table-direct 100"),
    (V4, "no redistribute table-direct 100"),
]

# A route-map that exists: no note.
EXISTING_RM_XPATH = "/frr-route-map:lib/route-map[name='RM']"
EXISTING_RM = {
    "frr-route-map:lib": {
        "route-map": [{"name": "RM", "entry": [{"sequence": 10, "action": "permit"}]}]
    }
}
EXISTING_ROUTE_MAP = [
    (V4, "redistribute connected route-map RM"),
    (V4, "redistribute connected route-map RM"),
    (V4, "redistribute ospf 1 route-map RM metric 3"),
    (V6, "redistribute connected route-map RM"),
    (V6, "redistribute table-direct 100 route-map RM"),
    (V4, "no redistribute connected"),
    (V4, "no redistribute ospf 1"),
    (V6, "no redistribute connected"),
    (V6, "no redistribute table-direct 100"),
]

# The forms with an instance of the protocol, with a table of 254 and 255
# refused in each node.
TABLE_100 = ("table 100", "no redistribute table 100")
OSPF_1 = ("ospf 1", "no redistribute ospf 1")
TABLE_DIRECT_100 = ("table-direct 100", "no redistribute table-direct 100")
INSTANCE_ROUTE_MAP = (
    route_map_steps(IPV4_NODES, *TABLE_100)
    + route_map_steps([V4], *OSPF_1)
    + refused(IPV4_NODES, "redistribute table-direct %s route-map RM-NONE")
)
INSTANCE_METRIC = (
    metric_steps(IPV4_NODES, *TABLE_100)
    + metric_steps([V4], *TABLE_DIRECT_100)
    + refused(IPV4_NODES, "redistribute table-direct %s metric 10")
)
INSTANCE_ROUTE_MAP_METRIC = (
    both_steps(IPV4_NODES, *TABLE_100, False)
    + both_steps([V4], *OSPF_1, False)
    + refused(IPV4_NODES, "redistribute table-direct %s route-map RM-NONE metric 10")
)
INSTANCE_METRIC_ROUTE_MAP = (
    both_steps(IPV4_NODES, *TABLE_100, True)
    + both_steps([V4], *OSPF_1, True)
    + refused(IPV4_NODES, "redistribute table-direct %s metric 10 route-map RM-NONE")
)

# maximum-paths (eBGP) and its removal, in each node and against each
# other: the router node shares IPv4 unicast.
MAXIMUM_PATHS = cycles(MAXPATHS_NODES, "maximum-paths 2", "no maximum-paths 5") + [
    (V4, "maximum-paths 3"),
    (DEF, "maximum-paths 4"),
    (V6, "maximum-paths 3"),
    (V4, "no maximum-paths"),
    (V6, "maximum-paths 2"),
    (V6, "no maximum-paths 2"),
    (RED, "maximum-paths 3"),
    (RED4, "no maximum-paths"),
    (V4L, "maximum-paths 3"),
    (V4L, "no maximum-paths"),
]

# maximum-paths ibgp with and without equal-cluster-length, and its removal.
MAXIMUM_PATHS_IBGP = cycles(
    MAXPATHS_NODES, "maximum-paths ibgp 3", "no maximum-paths ibgp 4"
) + [
    (V4, "maximum-paths ibgp 3 equal-cluster-length"),
    (V4, "maximum-paths ibgp 3 equal-cluster-length"),
    (V4, "maximum-paths ibgp 3"),
    (V4, "maximum-paths ibgp 4 equal-cluster-length"),
    (V4, "no maximum-paths ibgp 2 equal-cluster-length"),
    (DEF, "maximum-paths ibgp 2 equal-cluster-length"),
    (DEF, "maximum-paths ibgp 2 equal-cluster-length"),
    (V4, "no maximum-paths ibgp"),
    (V6, "maximum-paths ibgp 2 equal-cluster-length"),
    (V6, "no maximum-paths ibgp 3"),
    (V4L, "maximum-paths ibgp 2 equal-cluster-length"),
    (V6L, "maximum-paths ibgp 3 equal-cluster-length"),
    (V6L, "no maximum-paths ibgp"),
    (V4L, "no maximum-paths ibgp 2 equal-cluster-length"),
    (RED, "maximum-paths ibgp 4 equal-cluster-length"),
    (RED4, "maximum-paths ibgp 4"),
    (RED6, "maximum-paths ibgp 3 equal-cluster-length"),
    (RED6, "no maximum-paths ibgp"),
    (RED, "no maximum-paths ibgp"),
    (V4, "maximum-paths 2"),
    (V4, "maximum-paths ibgp 3"),
    (V4, "no maximum-paths"),
    (V4, "no maximum-paths ibgp"),
]

# maximum-paths given in a node that does not have it: the router node's
# hidden aliases answer, for IPv4 unicast.
MAXIMUM_PATHS_WALK_UP = [
    (V4M, "maximum-paths 2"),
    (V6M, "maximum-paths ibgp 3"),
    (V4X, "maximum-paths 3"),
    (V6X, "maximum-paths ibgp 4 equal-cluster-length"),
    (V4X, "no maximum-paths"),
    (V6X, "no maximum-paths ibgp"),
    (RED4M, "maximum-paths 2"),
    (RED6M, "no maximum-paths 2"),
]

# nexthop prefer-global and its removal.
NEXTHOP_PREFER_GLOBAL = cycles(
    PREFER_GLOBAL_NODES, "nexthop prefer-global", "no nexthop prefer-global"
) + [
    (V6, "no nexthop prefer-global"),
    (V6, "nexthop prefer-global"),
    (V6M, "nexthop prefer-global"),
    (V6, "no nexthop prefer-global"),
    (RED6, "nexthop prefer-global"),
    (V6L, "nexthop prefer-global"),
    (V4, "nexthop prefer-global"),
    (V4, "no nexthop prefer-global"),
]

# upa originate-all and its removal, refused where it is not configured.
UPA_ORIGINATE_ALL = cycles(UPA_NODES, "upa originate-all", "no upa originate-all") + [
    (V4, "upa originate-all"),
    (RED4, "no upa originate-all"),
    (V6, "no upa originate-all"),
    (V4, "no upa originate-all"),
    (V4M, "upa originate-all"),
    (RED4M, "no upa originate-all"),
]

# upa drop and upa max-routes and their removals, alone and with
# originate-all in place.
UPA_DROP_MAX_ROUTES = (
    cycles(UPA_NODES, "upa drop", "no upa drop")
    + cycles(UPA_NODES, "upa max-routes 5", "no upa max-routes 7")
    + [
        (V4, "upa max-routes 1"),
        (V4, "upa max-routes 4294967295"),
        (V4, "upa originate-all"),
        (V4, "upa drop"),
        (V4, "upa max-routes 6"),
        (V4, "no upa drop"),
        (V4, "no upa max-routes"),
        (V4, "no upa originate-all"),
        (V6, "upa drop"),
        (V6, "upa originate-all"),
        (V6, "no upa originate-all"),
        (V4M, "upa drop"),
        (V4M, "upa max-routes 5"),
    ]
)

TABLES = {
    "redistribute": REDISTRIBUTE,
    "redistribute_route_map": route_map_steps(IPV4_NODES, *CONNECTED),
    "redistribute_metric": metric_steps(IPV4_NODES, *CONNECTED),
    "redistribute_route_map_metric": both_steps(IPV4_NODES, *CONNECTED, False),
    "redistribute_metric_route_map": both_steps(IPV4_NODES, *CONNECTED, True),
    "redistribute_instance": REDISTRIBUTE_INSTANCE,
    "redistribute_instance_route_map": INSTANCE_ROUTE_MAP,
    "redistribute_instance_metric": INSTANCE_METRIC,
    "redistribute_instance_route_map_metric": INSTANCE_ROUTE_MAP_METRIC,
    "redistribute_instance_metric_route_map": INSTANCE_METRIC_ROUTE_MAP,
    "redistribute_instance_shared": REDISTRIBUTE_INSTANCE_SHARED,
    "ipv6_redistribute": IPV6_REDISTRIBUTE,
    "ipv6_redistribute_route_map": route_map_steps(IPV6_NODES, *CONNECTED),
    "ipv6_redistribute_metric": metric_steps(IPV6_NODES, *CONNECTED),
    "ipv6_redistribute_route_map_metric": both_steps(IPV6_NODES, *CONNECTED, False),
    "ipv6_redistribute_metric_route_map": both_steps(IPV6_NODES, *CONNECTED, True),
    "ipv6_redistribute_table_direct": IPV6_TABLE_DIRECT,
    "redistribute_existing_route_map": EXISTING_ROUTE_MAP,
    "maximum_paths": MAXIMUM_PATHS,
    "maximum_paths_ibgp": MAXIMUM_PATHS_IBGP,
    "maximum_paths_walk_up": MAXIMUM_PATHS_WALK_UP,
    "nexthop_prefer_global": NEXTHOP_PREFER_GLOBAL,
    "upa_originate_all": UPA_ORIGINATE_ALL,
    "upa_drop_max_routes": UPA_DROP_MAX_ROUTES,
}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    config_loads_ok(tgen.gears["r1"])
    STARTED["tree"] = observe(tgen.gears["r1"])
    yield tgen
    tgen.stop_topology()


def test_tables_start_alike(tgen):
    """Every recorded table of this module starts from the configuration r1
    starts with."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    if vty_recorder.recording():
        pytest.skip("the tables are being recorded")
    other = tables_with_another_start(ROWS, set(TABLES), STARTED["tree"])
    assert not other, "tables with another start: %s" % other


@pytest.mark.parametrize("name", sorted(TABLES))
def test_table(tgen, name):
    "The steps of the table answer and change what its recorded table says."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    # the route-map of this table exists while it runs, made through mgmtd
    existing = name == "redistribute_existing_route_map"
    if existing:
        native_edit_ok(r1, "merge", "/", EXISTING_RM)
    try:
        bad = table_differences(
            r1, STARTED["tree"], TABLES[name], ROWS, name, tgen.logdir
        )
    finally:
        if existing:
            native_edit_ok(r1, "remove", EXISTING_RM_XPATH)
    assert not bad, "\n".join(bad)
