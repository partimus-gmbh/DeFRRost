# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the tables of this suite share: the two instances of r1 and the way
back to the configuration r1 starts with.

Every table starts from that configuration, the baseline, whichever
tables ran before it. to_baseline() removes both instances and makes them
anew with the lines of r1/frr.conf, so nothing an earlier command stored
in an instance is left, printed in the configuration or not.
"""

from lib import vty_recorder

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
    "neighbor 192.0.2.2 remote-as 65002",
    "exit",
    "router bgp 65001 vrf RED",
    "bgp router-id 10.0.0.1",
    "neighbor 192.0.2.6 remote-as 65002",
]


def observe(r1):
    "The configuration tree of bgpd on r1 now."
    return vty_recorder.Recorder(r1).observe()


def to_baseline(r1, baseline):
    """Make both instances of r1 anew and check that bgpd's configuration
    is baseline, the tree observed when the router had started."""
    replies = vty_recorder.Recorder(r1).run(BASELINE)
    bad = [
        "%r: %s" % (line, vty_recorder.code_name(reply.code))
        for line, reply in zip(BASELINE, replies)
        if reply.code != vty_recorder.CMD_SUCCESS
    ]
    assert not bad, "\n".join(bad)
    assert_baseline(r1, baseline)


def assert_baseline(r1, baseline):
    "bgpd's configuration on r1 is baseline."
    change = vty_recorder.tree_delta(baseline, observe(r1))
    assert not change, "not the configuration r1 started with: %s" % change
