# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the network, aggregate-address, table-map, distance and dampening
commands of the address-family nodes answer and change, command by
command: the exact bytes and the result code of every answer, taken from
bgpd's vty socket, and the complete change of bgpd's running
configuration (lib/vty_recorder.py).

The tables are built like the ones of test_bgp_core_api_af.py, on
af_tables.py: each is a list of steps (context, command), what is due is
the recorded table of the same name under vty_rows_networks/, taken from the
code before the commands were touched (pytest option --vty-record). Every
table starts from the configuration r1 starts with and passes alone.

One table per command and node the command is installed in, from the
default instance and, where VRF RED has the node, from RED:
- network (IPv4): the node of the instance (BGP_NODE), IPv4 unicast,
  multicast and labeled-unicast;
- network (IPv6): IPv6 unicast, multicast and labeled-unicast;
- aggregate-address (IPv4): the node of the instance, IPv4 unicast,
  multicast and labeled-unicast;
- aggregate-address (IPv6): IPv6 unicast and labeled-unicast (not
  multicast: the command is not installed there);
- the network commands of vpn (IPv4 and IPv6 vpn, default instance only)
  and of l2vpn evpn (both instances), which call the same helper
  (bgp_static_set()).

The same way for table-map, distance and dampening:
- table-map: the node of the instance, IPv4 unicast and multicast, IPv6
  unicast (not IPv6 multicast and not labeled-unicast: the commands are
  not installed there);
- distance bgp and no distance bgp: the node of the instance, IPv4 and IPv6
  unicast and multicast;
- the distance of an IP source prefix: the IPv4 forms in the node of the
  instance and IPv4 unicast and multicast, the IPv6 forms in IPv6 unicast
  and multicast, and one table across the two instances;
- bgp dampening and no bgp dampening: the node of the instance, IPv4 and
  IPv6 unicast and multicast, and IPv4 and IPv6 labeled-unicast in the
  default instance.

The distances of an IP source prefix are a table per address family of
each instance (bgp->distance_table): a row in RED changes RED only. Each
table of them removes, in its own last rows, every entry it made.

A table sees no call out of a command (no route announced or withdrawn,
no aggregate made, no table handed to zebra, no dampening timer): the
probe of the calls (tests/bgpd/test_bgp_af_cli_networks.c) looks at the routing
table and at the stand-ins for those. Whether a route-map or an
access-list named in a command exists does not change what the command
answers: none of the route-maps and access-lists named here exists.
"""

import os
import sys

import pytest
from lib import vty_recorder
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_tables import (
    DEF,
    FAMILIES,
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

ROWS = os.path.join(CWD, "vty_rows_networks")

# The configuration tree of bgpd when r1 had started.
STARTED = {}


def node(instance, family):
    "The context of the node of family in instance (None: the instance's node)."
    if family is None:
        return instance
    return instance + [FAMILIES[family]]


def steps(context, commands):
    "Each command in context."
    return [(context, command) for command in commands]


# network of IPv4. Refusals, with CMD_WARNING_CONFIG_FAILED:
# "% cannot change label-index" (label-index 5 on a network without one,
# label-index 7 on the one of label-index 0, which stores none, none on
# the one of label-index 7), "%
# label-index doesn't match static route", "% route-map name doesn't match
# static route", "% Can't find static route specified" (twice), "%
# Inconsistent address and mask" (the handler). Kept and pinned: the
# removal compares a route-map only when both are there, label-index 0
# stores none, an address without a mask takes the mask of its class
# (10.10.3.0 is 10.0.0.0/8), a removal finds its network by the typed
# prefix masked (10.10.5.1/24).
NETWORK_V4 = [
    "network 10.10.1.0/24",
    "network 10.10.1.0/24",
    "network 10.10.1.0/24 route-map RM1",
    "network 10.10.1.0/24",
    "network 10.10.1.0/24 backdoor",
    "network 10.10.1.0/24",
    "network 10.10.1.0/24 label-index 5",
    "no network 10.10.1.0/24 label-index 6",
    "network 10.10.1.0/24 route-map RM1",
    "no network 10.10.1.0/24 route-map RM2",
    "no network 10.10.1.0/24 route-map RM1",
    "no network 10.10.1.0/24",
    "network 10.10.2.0 mask 255.255.255.0",
    "no network 10.10.2.0 mask 255.255.255.0",
    "network 10.10.3.0",
    "network 10.10.4.0 mask 255.0.255.0",
    "network 10.10.5.1/24",
    "no network 10.10.5.1/24",
    "network 10.10.6.0/24 label-index 0",
    "network 10.10.6.0/24 label-index 7",
    "network 10.10.7.0/24 label-index 7",
    "network 10.10.7.0/24 label-index 7",
    "network 10.10.7.0/24",
    "no network 10.10.7.0/24 label-index 7",
    "network 10.10.8.0/24 route-map RM1",
    "no network 10.10.8.0/24",
    "no network 10.10.8.0/24",
]

# network of IPv6. Refusals, with CMD_WARNING_CONFIG_FAILED: "% cannot
# change label-index", "% label-index doesn't match static route", "%
# route-map name doesn't match static route", "% Can't find static route
# specified", "% Malformed prefix (link-local address)" (fe80::/64 and
# FE80::/64). Kept and pinned as for IPv4; the typed prefix in capitals
# finds the network stored from the small letters.
NETWORK_V6 = [
    "network 2001:db8:10::/48",
    "network 2001:db8:10::/48",
    "network 2001:db8:10::/48 route-map RM1",
    "network 2001:db8:10::/48",
    "network 2001:db8:10::/48 label-index 5",
    "no network 2001:db8:10::/48 label-index 6",
    "network 2001:db8:10::/48 route-map RM1",
    "no network 2001:db8:10::/48 route-map RM2",
    "no network 2001:DB8:10::/48 route-map RM1",
    "no network 2001:db8:10::/48",
    "network fe80::/64",
    "network FE80::/64",
    "network 2001:db8:11::1/48",
    "no network 2001:db8:11::/48",
    "network 2001:db8:12::/48 label-index 0",
    "network 2001:db8:12::/48 label-index 7",
    "network 2001:db8:13::/48 label-index 7",
    "no network 2001:db8:13::/48 label-index 7",
]


# aggregate-address of IPv4. Refusals, with CMD_WARNING_CONFIG_FAILED:
# "'summary-only' and 'suppress-map' can't be used at the same time", "%
# Inconsistent address and mask" (the handler), "Specified prefix:
# 10.21.0.1/32 will not result in any useful aggregation, disallowing"
# (typed as a prefix and as an address with a mask: the text prints the
# prefix the handler made of them), "% There is no aggregate-address
# configuration.". Accepted with the text "There is already same aggregate
# network.": each change of an aggregate in place (the old one is removed
# and the new one made). A removal finds its aggregate by the typed prefix
# masked, whatever parameters it names.
AS_SET_V4 = "aggregate-address 10.20.0.0/16 as-set origin igp matching-MED-only"
UPA_V4 = "aggregate-address 10.20.0.0/16 suppress-map SM upa drop max-routes 10"
AGGREGATE_V4 = [
    "aggregate-address 10.20.0.0/16",
    "aggregate-address 10.20.0.0/16",
    "aggregate-address 10.20.0.0/16 summary-only",
    "aggregate-address 10.20.0.0/16 summary-only suppress-map SM",
    AS_SET_V4 + " route-map RM1",
    UPA_V4,
    UPA_V4,
    "aggregate-address 10.20.0.0/16 origin egp",
    "aggregate-address 10.20.0.0/16 origin incomplete",
    "aggregate-address 10.20.0.0 255.255.0.0",
    "aggregate-address 10.20.0.0 255.0.255.0",
    "aggregate-address 10.21.0.1/32",
    "aggregate-address 10.21.0.1 255.255.255.255",
    "aggregate-address 10.22.1.1/16",
    "no aggregate-address 10.22.1.1/16",
    "no aggregate-address 10.22.0.0/16",
    "no aggregate-address 10.20.0.0/16 summary-only",
    "no aggregate-address 10.20.0.0/16",
    "aggregate-address 10.24.0.0/16 upa",
    "aggregate-address 10.24.0.0/16",
    "aggregate-address 10.24.0.0/16 upa max-routes 5",
]


def reject_as_sets(instance, family, prefix):
    """aggregate-address with as-set behind `bgp reject-as-sets` of the
    instance: accepted with the text "Ignoring as-set because `bgp
    reject-as-sets` is enabled.", as-set is stored all the same (kept)."""
    context = node(instance, family)
    return [
        (instance, "bgp reject-as-sets"),
        (context, "aggregate-address %s as-set" % prefix),
        (context, "aggregate-address %s as-set summary-only" % prefix),
        (instance, "no bgp reject-as-sets"),
        (context, "aggregate-address %s as-set" % prefix),
    ]


# aggregate-address of IPv6. Refusals and texts as for IPv4; the text of a
# host prefix prints the prefix as typed (capitals included).
AS_SET_V6 = "aggregate-address 2001:db8:20::/48 as-set origin igp matching-MED-only"
UPA_V6 = "aggregate-address 2001:db8:20::/48 suppress-map SM upa drop max-routes 10"
AGGREGATE_V6 = [
    "aggregate-address 2001:db8:20::/48",
    "aggregate-address 2001:db8:20::/48",
    "aggregate-address 2001:db8:20::/48 summary-only",
    "aggregate-address 2001:db8:20::/48 summary-only suppress-map SM",
    AS_SET_V6 + " route-map RM1",
    UPA_V6,
    "aggregate-address 2001:db8:21::1/128",
    "aggregate-address 2001:DB8:21::1/128",
    "aggregate-address 2001:db8:22::1/48",
    "no aggregate-address 2001:DB8:22::1/48",
    "no aggregate-address 2001:db8:22::/48",
    "no aggregate-address 2001:db8:20::/48 as-set",
    "aggregate-address 2001:db8:24::/48 upa",
    "aggregate-address 2001:db8:24::/48",
]


# The network commands of vpn. Refusals, with CMD_WARNING_CONFIG_FAILED:
# "% Can't find static route specified", the same where the RD has no
# network (9:9 never had one, 1:1 and 2:2 lost their last). Pinned: a network
# in place takes the label it is given again with (tag is the same
# number), a removal does not compare the label (kept), a network given
# again without a route-map loses the one it had (kept).
def network_vpn(v6):
    if v6:
        prefix, other = "2001:db8:30::/48", "2001:db8:39::/48"
    else:
        prefix, other = "10.30.1.0/24", "10.30.9.0/24"
    return [
        "network %s rd 1:1 label 10" % prefix,
        "network %s rd 1:1 label 10" % prefix,
        "network %s rd 1:1 label 20" % prefix,
        "network %s rd 1:1 tag 30" % prefix,
        "network %s rd 1:1 label 10 route-map RM1" % prefix,
        "network %s rd 1:1 label 10" % prefix,
        "network %s rd 2:2 label 10" % prefix,
        "no network %s rd 9:9 label 10" % prefix,
        "no network %s rd 1:1 label 10" % other,
        "no network %s rd 1:1 label 99" % prefix,
        "no network %s rd 1:1 label 10" % prefix,
        "no network %s rd 2:2 label 10" % prefix,
        "no network %s rd 2:2 label 10" % prefix,
    ]


# The network commands of l2vpn evpn. Refusals, with
# CMD_WARNING_CONFIG_FAILED: "% Malformed ESI", "% Malformed Router MAC",
# "% GatewayIp family differs with IP prefix", "% Can't find static route
# specified" (also for the RD 9:9 that has no network). A network in
# place given again takes the ESI, router MAC and gateway given.
ESI = "00:11:22:33:44:55:66:77:88:99"
ESI2 = "00:11:22:33:44:55:66:77:88:aa"
EVPN_PREFIX = "network 10.40.1.0/24 rd 1:1 ethtag 0 label 10 esi %s gwip %s"
NO_EVPN_PREFIX = "no " + EVPN_PREFIX
EVPN_OTHER = "network %s rd %s ethtag 0 label 10 esi " + ESI + " gwip %s"
NETWORK_EVPN = [
    EVPN_PREFIX % (ESI, "10.40.1.1") + " routermac 00:11:22:33:44:55",
    EVPN_PREFIX % (ESI, "10.40.1.1") + " routermac 00:11:22:33:44:55",
    EVPN_PREFIX % (ESI2, "10.40.1.2") + " routermac 00:11:22:33:44:66",
    EVPN_PREFIX % (ESI2, "10.40.1.2") + " routermac 00:11:22:33:44:66 route-map RM1",
    EVPN_PREFIX % ("zz", "10.40.1.2") + " routermac 00:11:22:33:44:66",
    EVPN_PREFIX % (ESI, "10.40.1.2") + " routermac zz",
    EVPN_PREFIX % (ESI, "2001:db8::1") + " routermac 00:11:22:33:44:66",
    "no " + EVPN_OTHER % ("10.40.1.0/24", "9:9", "10.40.1.1"),
    "no " + EVPN_OTHER % ("10.40.2.0/24", "1:1", "10.40.1.1"),
    NO_EVPN_PREFIX % (ESI, "10.40.1.1"),
    NO_EVPN_PREFIX % (ESI, "10.40.1.1"),
    EVPN_OTHER % ("2001:db8:40::/48", "1:1", "2001:db8::1")
    + " routermac 00:11:22:33:44:55",
    "no " + EVPN_OTHER % ("2001:db8:40::/48", "1:1", "2001:db8::1"),
]

# table-map. No refusal: every row answers CMD_SUCCESS without a text.
# Kept and pinned: the route-map is taken without a warning when it is not
# there, the removal does not compare the name it is given (OTHER removes
# TM2) and succeeds when none is in place.
TABLE_MAP = [
    "table-map TM1",
    "table-map TM1",
    "table-map TM2",
    "no table-map OTHER",
    "no table-map TM2",
    "table-map TM3",
    "no table-map TM3",
]

# distance bgp. No refusal: every row answers CMD_SUCCESS without a text.
# Kept and pinned: the three defaults (20 200 200) are stored and not
# printed, the removal does not look at the numbers it is given.
DISTANCE = [
    "distance bgp 30 40 50",
    "distance bgp 30 40 50",
    "distance bgp 20 200 200",
    "distance bgp 20 200 201",
    "no distance bgp 1 2 3",
    "no distance bgp",
    "distance bgp 30 40 50",
    "no distance bgp",
]

# The distance of an IP source prefix. Refusals that answer CMD_SUCCESS
# (kept: the eight handlers do not pass on the code of their helper):
# "Distance does not match configured" (no distance 70), "Can't find
# specified prefix" (the second removal of the /8), both without "% ".
# Kept and pinned: the prefix is masked (10.9.9.9/8 replaces the entry of
# 10.0.0.0/8 and takes its access-list away), the removal finds its entry
# by the typed prefix masked and the distance, and does not compare the
# access-list. The last row, a mask beyond the length of the address, is
# what the parser of the command line answers: whether the helper's
# "Malformed prefix" can be reached was not established.
DISTANCE_SOURCE_V4 = [
    "distance 50 10.0.0.0/8",
    "distance 50 10.0.0.0/8",
    "distance 60 10.0.0.0/8 AL1",
    "distance 60 10.9.9.9/8",
    "no distance 70 10.0.0.0/8",
    "no distance 60 10.1.1.1/8 AL2",
    "no distance 60 10.0.0.0/8",
    "distance 80 192.0.2.0/24 AL1",
    "distance 90 192.0.2.0/25",
    "no distance 80 192.0.2.0/24 AL1",
    "no distance 90 192.0.2.0/25",
    "distance 50 10.0.0.0/33",
]

# The same for IPv6, with the typed prefix in capitals.
DISTANCE_SOURCE_V6 = [
    "distance 50 2001:db8::/32",
    "distance 50 2001:db8::/32",
    "distance 60 2001:db8::/32 AL1",
    "distance 60 2001:DB8:9::1/32",
    "no distance 70 2001:db8::/32",
    "no distance 60 2001:db8:1::1/32 AL2",
    "no distance 60 2001:db8::/32",
    "distance 80 2001:db8:1::/48 AL1",
    "no distance 80 2001:db8:1::/48",
    "distance 50 2001:db8::/129",
]

# A table per instance and family: RED's IPv4 unicast entry leaves the one
# that the default instance's node made, so the default instance's removal
# with its own distance succeeds, and its removals of RED's distances find
# no entry ("Can't find specified prefix", CMD_SUCCESS). RED removes its
# own entries last.
DISTANCE_SOURCE_SHARED = [
    (DEF, "distance 50 10.0.0.0/8"),
    (RED + [FAMILIES["ipv4_unicast"]], "distance 60 10.0.0.0/8"),
    (DEF + [FAMILIES["ipv4_unicast"]], "no distance 50 10.0.0.0/8"),
    (RED + [FAMILIES["ipv4_multicast"]], "distance 70 10.0.0.0/8"),
    (DEF + [FAMILIES["ipv4_unicast"]], "no distance 60 10.0.0.0/8"),
    (DEF + [FAMILIES["ipv4_multicast"]], "no distance 70 10.0.0.0/8"),
    (RED + [FAMILIES["ipv4_unicast"]], "no distance 60 10.0.0.0/8"),
    (RED + [FAMILIES["ipv4_multicast"]], "no distance 70 10.0.0.0/8"),
]

# bgp dampening. Refusal that answers CMD_SUCCESS (kept): "Suppress value
# cannot be less than reuse value " with a space before the newline and no
# "% ", nothing changed. Kept and pinned: equal values are accepted, the
# defaults spelled out print as "bgp dampening", the removal does not look
# at the numbers it is given and succeeds when dampening is off.
DAMPENING = [
    "bgp dampening",
    "bgp dampening",
    "bgp dampening 10",
    "bgp dampening 10 1000 500 20",
    "bgp dampening 10 500 500 20",
    "bgp dampening 15 750 2000 60",
    "no bgp dampening 1 2 3 4",
    "no bgp dampening",
]

TABLES = {}
for _name, _instance in (("", DEF), ("red_", RED)):
    TABLES["network_%sbgp" % _name] = steps(_instance, NETWORK_V4)
    TABLES["aggregate_%sbgp" % _name] = steps(_instance, AGGREGATE_V4)
    TABLES["aggregate_%sbgp_reject_as_sets" % _name] = reject_as_sets(
        _instance, None, "10.23.0.0/16"
    )
    for _family in ("ipv4_unicast", "ipv4_multicast"):
        _context = node(_instance, _family)
        TABLES["network_%s%s" % (_name, _family)] = steps(_context, NETWORK_V4)
        TABLES["aggregate_%s%s" % (_name, _family)] = steps(_context, AGGREGATE_V4)
        TABLES["aggregate_%s%s_reject_as_sets" % (_name, _family)] = reject_as_sets(
            _instance, _family, "10.23.0.0/16"
        )
    for _family in ("ipv6_unicast", "ipv6_multicast"):
        TABLES["network_%s%s" % (_name, _family)] = steps(
            node(_instance, _family), NETWORK_V6
        )
    TABLES["aggregate_%sipv6_unicast" % _name] = steps(
        node(_instance, "ipv6_unicast"), AGGREGATE_V6
    )
    TABLES["aggregate_%sipv6_unicast_reject_as_sets" % _name] = reject_as_sets(
        _instance, "ipv6_unicast", "2001:db8:23::/48"
    )
    TABLES["network_%sl2vpn_evpn" % _name] = steps(
        node(_instance, "l2vpn_evpn"), NETWORK_EVPN
    )

    for _family in (None, "ipv4_unicast", "ipv4_multicast", "ipv6_unicast"):
        _node = _family or "bgp"
        TABLES["table_map_%s%s" % (_name, _node)] = steps(
            node(_instance, _family), TABLE_MAP
        )
    for _family in (None, "ipv4_unicast", "ipv4_multicast"):
        _node = _family or "bgp"
        TABLES["distance_source_%s%s" % (_name, _node)] = steps(
            node(_instance, _family), DISTANCE_SOURCE_V4
        )
    for _family in ("ipv6_unicast", "ipv6_multicast"):
        TABLES["distance_source_%s%s" % (_name, _family)] = steps(
            node(_instance, _family), DISTANCE_SOURCE_V6
        )
    for _family in (
        None,
        "ipv4_unicast",
        "ipv4_multicast",
        "ipv6_unicast",
        "ipv6_multicast",
    ):
        _node = _family or "bgp"
        TABLES["distance_%s%s" % (_name, _node)] = steps(
            node(_instance, _family), DISTANCE
        )
        TABLES["dampening_%s%s" % (_name, _node)] = steps(
            node(_instance, _family), DAMPENING
        )

TABLES["distance_source_shared"] = DISTANCE_SOURCE_SHARED

# The labeled-unicast nodes and vpn, which VRF RED does not have.
TABLES["network_ipv4_labeled_unicast"] = steps(
    node(DEF, "ipv4_labeled_unicast"), NETWORK_V4
)
TABLES["aggregate_ipv4_labeled_unicast"] = steps(
    node(DEF, "ipv4_labeled_unicast"), AGGREGATE_V4
)
TABLES["network_ipv6_labeled_unicast"] = steps(
    node(DEF, "ipv6_labeled_unicast"), NETWORK_V6
)
TABLES["aggregate_ipv6_labeled_unicast"] = steps(
    node(DEF, "ipv6_labeled_unicast"), AGGREGATE_V6
)
TABLES["dampening_ipv4_labeled_unicast"] = steps(
    node(DEF, "ipv4_labeled_unicast"), DAMPENING
)
TABLES["dampening_ipv6_labeled_unicast"] = steps(
    node(DEF, "ipv6_labeled_unicast"), DAMPENING
)
TABLES["network_ipv4_vpn"] = steps(node(DEF, "ipv4_vpn"), network_vpn(False))
TABLES["network_ipv6_vpn"] = steps(node(DEF, "ipv6_vpn"), network_vpn(True))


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
    bad = table_differences(
        tgen.gears["r1"],
        STARTED["tree"],
        TABLES[name],
        ROWS,
        name,
        tgen.logdir,
    )
    assert not bad, "\n".join(bad)
