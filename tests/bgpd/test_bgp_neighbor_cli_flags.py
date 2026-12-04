# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


def built_with_bfdd():
    """Whether this build has bfdd: configure sets HAVE_BFDD, which the
    program reads, and the conditional BFDD from the same choice. The
    test of ZeroMQ (tests/lib/test_zmq.py) reads its conditional alike."""
    with open("../config.status") as status:
        return 'S["BFDD_TRUE"]=""\n' in status.readlines()


# The cases that test_bgp_neighbor_cli_flags.c adds to the program, in the
# order the program prints them.
class TestBgpNeighborCliFlags(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cli"


CASES = [
    "disable-connected-check on the interface neighbor",
    "its removal on the interface neighbor",
    "strict-capability-match beside override-capability",
    "override-capability beside strict-capability-match",
    "removal of shutdown without the flag frees the message",
    "removal of shutdown with the flag frees the message first",
    "shutdown with a message on a session",
    "fqdn removed",
    "fqdn set",
    "fqdn removed on the group",
    "software-version latest-encoding set",
    "software-version removed",
    "link-local set",
    "link-local removed",
    "extended-nexthop set",
    "extended-nexthop removed",
    "extended-nexthop on the interface neighbor does nothing",
    "extended-nexthop removal on the interface neighbor",
    "extended-nexthop set on the group",
    "ip-transparent without update-source",
    "ip-transparent with update-source",
    "ip-transparent removed without update-source",
    "bfd set",
    "bfd set again",
    "bfd removed",
    "bfd removed without BFD",
    "bfd set on the group",
    "bfd removed on a member of a group with BFD",
    "bfd strict set",
    "bfd strict removed",
    "bfd strict set without BFD",
    "bfd strict set on the group",
    "bfd strict hold-time set",
    "bfd strict hold-time removed",
    "bfd strict hold-time removed without BFD makes BFD",
    "bfd check-control-plane-failure set",
    "bfd check-control-plane-failure removed",
    "bfd check-control-plane-failure removed without BFD makes BFD",
    "bfd with timers set",
]
# The program has the cases of the BFD profile only in a build with bfdd
# (HAVE_BFDD > 0): the commands exist only there.
if built_with_bfdd():
    CASES += [
        "bfd profile set",
        "bfd profile removed",
        "bfd profile removed without BFD does nothing",
    ]
for case in CASES:
    TestBgpNeighborCliFlags.okfail("flags, %s" % case)
