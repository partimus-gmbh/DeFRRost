# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelEvpnLease(frrtest.TestMultiOut):
    program = "./test_bgp_model_evpn_lease"


# The cases in the order the program prints them.
for case in [
    "a bridge domain goes: no break, the session counts",
    "EVPN goes off: a break before the first route is withdrawn",
    "no session counts from then on",
    "the neighbor's address is down: its session does not count",
    "another question about it, not answered yet: the session counts",
    "zebra's answers end: the session counts",
    "a neighbor holds this node: a VLAN may open",
    "a deaf session counts",
    "this node hears nobody: no VLAN begins to open, one that is open stays",
    "no session counts: no VLAN may be open",
    "one connection, and it begins with its own HELLO",
    "zebra closes it: the next change is said on another one",
    "with a connection the show has no error",
    "a connection is made and cannot be written to: the show says why",
    "the next one can: no error any more",
    "EVPN moves to another instance: a break before the first route is withdrawn",
    "no session of the old instance counts from then on",
    "bgpd ends: a break, and nobody holds this node",
    "and nothing changes that any more",
]:
    TestBgpModelEvpnLease.okfail(case)
