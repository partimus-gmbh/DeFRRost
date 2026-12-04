# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the tables of this suite share: the neighbors of r1 and the way back
to the configuration r1 starts with.

r1 has no session: the suite sees configuration only, and every call a
session would show is one the probe of the calls counts
(tests/bgpd/test_bgp_neighbor_cli.c, whose fixture these neighbors are).
The default instance has an external neighbor (192.0.2.2), an internal
one (192.0.2.4), the peer-group PG (AS 65003) with its member 192.0.2.3
and the listen range 192.0.2.128/25, and the neighbor on the interface
r1-eth0. VRF RED has the neighbor 192.0.2.6. The probe also has a dynamic
neighbor of the listen range: here none can be made without a connection.

Every table starts from that configuration, the baseline, whichever tables
ran before it. to_baseline() removes both instances and makes them anew
with the lines of r1/frr.conf (lib/core_api_tables.py), so nothing an
earlier command stored in an instance or a neighbor is left, printed in
the configuration or not.

A module of the suite holds the tables of one group of commands and their
recorded files in a directory of its own (test_bgp_core_api_neighbor_<group>.py,
vty_rows_<group>/). r1/frr.conf and BASELINE belong to all modules: what
one group needs beyond them is part of its own steps.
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

# The instances of r1/frr.conf, removed and made anew.
BASELINE = [
    "enable",
    "configure terminal",
    "no router bgp 65001 vrf RED",
    "no router bgp 65001",
    "router bgp 65001",
    "bgp router-id 10.0.0.1",
    "neighbor PG peer-group",
    "neighbor PG remote-as 65003",
    "neighbor 192.0.2.2 remote-as 65002",
    "neighbor 192.0.2.3 peer-group PG",
    "neighbor 192.0.2.4 remote-as 65001",
    "neighbor r1-eth0 interface remote-as external",
    "bgp listen range 192.0.2.128/25 peer-group PG",
    "exit",
    "router bgp 65001 vrf RED",
    "bgp router-id 10.0.0.1",
    "neighbor 192.0.2.6 remote-as 65002",
]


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
