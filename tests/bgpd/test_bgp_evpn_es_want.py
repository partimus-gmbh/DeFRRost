# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnEsWant(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_es_want"


# The cases in the order the program prints them.
for case in [
    "what is wanted, over all facts",
    "what is done for a route",
    "every event in every state",
]:
    TestBgpEvpnEsWant.okfail(case)

for step in [
    "the withdrawal under the old address",
    "the same while the segment is not reachable",
    "the withdrawal before a fragment is freed",
    "the withdrawal of the last EVI's fragment",
    "the withdrawal under the old RD",
    "the ES route at a change of the RD",
    "the fragment of a new EVI",
    "the fragment of changed route targets",
    "the ES route at a change of the preference",
    "the withdrawal of an EVI that leaves",
    "the wait for all new fragments at another limit",
    "the note that the ES route went",
    "the note that the ES route went out undecided",
    "all routes at a change of the mode or the administrative state",
    "the EAD per ES routes when the host takes frames",
]:
    TestBgpEvpnEsWant.okfail("found when left out: " + step)
