# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraPolicyVote(frrtest.TestMultiOut):
    program = "./test_zebra_policy_vote"


for case in (
    "an address of a host in an entry is taken",
    "one of IPv6 too",
    "one of 240.0.0.0/4 too",
    "one of 127.0.0.0/8 is refused",
    "one of 224.0.0.0/4 is refused",
    "in the default action too",
    "with the setting false it is refused",
    "with the setting true it is taken",
    "and in the default action, of the other range",
    "the setting alone does not go while a policy needs it",
    "without the setting another one is refused again",
    "what is committed already is taken by a zebra that comes back",
    "a source that an entry asks for is none that it gives",
):
    TestZebraPolicyVote.okfail(case)
TestZebraPolicyVote.exit_cleanly()
