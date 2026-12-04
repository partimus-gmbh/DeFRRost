# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the tables of this suite share: the neighbors of r1, their address
families, and the way back to the configuration r1 starts with.

r1 runs zebra and bgpd and has no session: the suite sees configuration
only, and every call a session would show is one the probe of the calls
counts (tests/bgpd/test_bgp_af_cli.c, whose fixture these neighbors are,
with the differences named below).

The default instance has the neighbors of the neighbor suite
(bgp_core_api_neighbor): an external neighbor (192.0.2.2), an internal one
(192.0.2.4), the peer-group PG (AS 65003) with its member 192.0.2.3 and the
listen range 192.0.2.128/25, and the neighbor on the interface r1-eth0.
They are active in IPv4 and IPv6 unicast, multicast, vpn and
unreachability, in l2vpn evpn and in link-state. For labeled-unicast, which
a neighbor cannot have beside unicast of the same afi, the external
neighbor 192.0.2.5 (AS 65005) and the group PGL (AS 65005, no member) are
active in IPv4 and IPv6 labeled-unicast only: `bgp default ipv4-unicast` is
on in every profile, so both are taken out of IPv4 unicast first. VRF RED
has the neighbor 192.0.2.6, active in IPv4 and IPv6 unicast and multicast:
an instance of a VRF refuses the entry of vpn, labeled-unicast, flowspec
and unreachability.

Differences to the probe's fixture:
- link-state is here and not in the probe: its activation registers with
  zebra's link-state database, which needs zebra (r1 runs it).
- flowspec is in the probe and not here: its first activation in the
  process makes bgpd remember that instance for the table manager
  (bgp_zebra_init_tm_connect(), bgp_tm_bgp in bgp_zebra.c) and nothing
  forgets it when the instance is deleted. The timer behind it (one second
  after the activation, then every 10 or 60 seconds) hands the remembered
  instance to bgp_zebra_announce_table() when zebra gives bgpd its table
  chunk, and every table here deletes the default instance (to_baseline()):
  a deletion before that hands it a freed instance. The flowspec nodes are
  entered (the entry tables) with nobody active there.
- the probe has a dynamic neighbor of the listen range: here none can be
  made without a connection.

Every table starts from that configuration, the baseline, whichever tables
ran before it. to_baseline() removes both instances and makes them anew
with the lines of r1/frr.conf (lib/core_api_tables.py), so nothing an
earlier command stored in an instance or a neighbor is left, printed in the
configuration or not.

What is NOT put back by the baseline, because it belongs to the process and
not to an instance: the table of distances of an IP source (one per address
family, printed under every instance: a row of RED changes what the default
instance prints), the redistribution of each route type that bgpd asked
zebra for, the timer and the remembered instance of the flowspec table
manager. A table that changes one of these puts it back itself, and is run
alone, first, and in reversed order once.

A module of the suite holds the tables of one area of commands and their
recorded files in a directory of its own (test_bgp_core_api_af_<area>.py,
vty_rows_<area>/). r1/frr.conf and BASELINE belong to all modules: what one
area needs beyond them is part of its own steps.
"""

from lib import core_api_tables

# pylint: disable=W0611
from lib.core_api_tables import (
    assert_baseline,
    observe,
    strict_json,
    tables_with_another_start,
)

DEF = ["router bgp 65001"]
RED = ["router bgp 65001 vrf RED"]

# The line that enters each address-family node from an instance.
FAMILIES = {
    "ipv4_unicast": "address-family ipv4 unicast",
    "ipv4_multicast": "address-family ipv4 multicast",
    "ipv4_labeled_unicast": "address-family ipv4 labeled-unicast",
    "ipv4_vpn": "address-family ipv4 vpn",
    "ipv4_flowspec": "address-family ipv4 flowspec",
    "ipv4_unreachability": "address-family ipv4 unreachability",
    "ipv6_unicast": "address-family ipv6 unicast",
    "ipv6_multicast": "address-family ipv6 multicast",
    "ipv6_labeled_unicast": "address-family ipv6 labeled-unicast",
    "ipv6_vpn": "address-family ipv6 vpn",
    "ipv6_flowspec": "address-family ipv6 flowspec",
    "ipv6_unreachability": "address-family ipv6 unreachability",
    "l2vpn_evpn": "address-family l2vpn evpn",
    "link_state": "address-family link-state",
}

# The families of the default instance in which PG, 192.0.2.2, 192.0.2.4
# and r1-eth0 are active, and the ones of 192.0.2.5 and PGL.
CORE = [
    "ipv4 multicast",
    "ipv4 vpn",
    "ipv4 unreachability",
    "ipv6 unicast",
    "ipv6 multicast",
    "ipv6 vpn",
    "ipv6 unreachability",
    "l2vpn evpn",
    "link-state link-state",
]
LABELED = ["ipv4 labeled-unicast", "ipv6 labeled-unicast"]
IN_RED = ["ipv4 multicast", "ipv6 unicast", "ipv6 multicast"]


# The neighbors and groups active in the families of CORE, and in LABELED.
FOUR = ["PG", "192.0.2.2", "192.0.2.4", "r1-eth0"]
TWO = ["PGL", "192.0.2.5"]


def activations(family, names):
    "The lines that activate names in family, from the node of the instance on."
    lines = ["address-family %s" % family]
    lines += ["neighbor %s activate" % name for name in names]
    return lines + ["exit-address-family"]


# The instances of r1/frr.conf, removed and made anew. IPv4 unicast is
# active by default: the two labeled-unicast neighbors leave it first. The
# order of the families does not change what bgpd prints.
BASELINE = [
    "enable",
    "configure terminal",
    "no router bgp 65001 vrf RED",
    "no router bgp 65001",
    "router bgp 65001",
    "bgp router-id 10.0.0.1",
    "neighbor PG peer-group",
    "neighbor PG remote-as 65003",
    "neighbor PGL peer-group",
    "neighbor PGL remote-as 65005",
    "neighbor 192.0.2.2 remote-as 65002",
    "neighbor 192.0.2.3 peer-group PG",
    "neighbor 192.0.2.4 remote-as 65001",
    "neighbor 192.0.2.5 remote-as 65005",
    "neighbor r1-eth0 interface remote-as external",
    "bgp listen range 192.0.2.128/25 peer-group PG",
    "address-family ipv4 unicast",
    "no neighbor PGL activate",
    "no neighbor 192.0.2.5 activate",
    "exit-address-family",
]
for _family in CORE:
    BASELINE += activations(_family, FOUR)
for _family in LABELED:
    BASELINE += activations(_family, TWO)
BASELINE += [
    "exit",
    "router bgp 65001 vrf RED",
    "bgp router-id 10.0.0.1",
    "neighbor 192.0.2.6 remote-as 65002",
]
for _family in IN_RED:
    BASELINE += activations(_family, ["192.0.2.6"])


def activation_entries():
    """The entries of bgpd's configuration tree that the activations of
    r1/frr.conf print, as [path, line] (lib/vty_recorder.py config_tree()):
    the lines of bgp_config_write_peer_af() in bgpd/bgp_vty.c under the
    headers of bgp_config_write_family_header()."""
    entries = []
    for family, names in [(f, FOUR) for f in CORE] + [(f, TWO) for f in LABELED]:
        path = DEF + ["address-family %s" % family]
        entries += [[path, "neighbor %s activate" % name] for name in names]
    path = DEF + ["address-family ipv4 unicast"]
    entries += [[path, "no neighbor %s activate" % name] for name in TWO]
    for family in IN_RED:
        path = RED + ["address-family %s" % family]
        entries.append([path, "neighbor 192.0.2.6 activate"])
    return entries


def to_baseline(r1, baseline):
    """Make both instances of r1 anew and check that bgpd's configuration
    is baseline, the tree observed when the router had started."""
    core_api_tables.to_baseline(r1, BASELINE, baseline)


def table_differences(r1, started, steps, rows_dir, name, logdir):
    """Make the instances of r1 anew, give the steps of the table `name`
    and return what differs from its recorded file in rows_dir. started is
    the tree observed when the router had started."""
    return core_api_tables.table_differences(
        r1, BASELINE, started, steps, rows_dir, name, logdir
    )
