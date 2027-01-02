# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnFdbRead(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_fdb_read"


# the cases of test_zebra_evpn_fdb_read.c, in the order it runs them
CASES = [
    "a VLAN set holds each VLAN by itself, 0 and 4095 too",
    "a VLAN set takes no number above 4095",
    "a VLAN set joins another one",
    "one read serves a thousand VLANs that ask before it begins",
    "one more read serves all that ask while it is under way",
    "every order: a read serves whoever asked since the one before it began, and no other",
    "every order: a read begins only when somebody waits and none is under way",
    "every order: whoever waits with no read under way has one begun",
    "every order: the end of a read that is not under way changes nothing",
    "every order: idle is nobody waiting and nothing under way",
    "every order: two reads at most serve all that wait",
]

for case in CASES:
    TestZebraEvpnFdbRead.okfail(case)
