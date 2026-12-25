# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnEsVtepSaid(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_es_vtep_said"


# the cases of test_zebra_evpn_es_vtep_said.c, in the order it runs them
CASES = [
    "both facts",
    "the session takes the next hop back",
    "a later session has the ES route alone, the next hop stays",
    "it takes its ES route back, the next hop stays",
    "the end of its restart takes the next hop",
    "once",
    "a later session has the next hop alone, the ES route stays",
    "a late word of the session before changes nothing",
    "what a session took back goes when it ended",
    "nothing comes by its words",
    "the last fact",
    "every order of five events",
    "fault: a word of a later session takes what it does not have",
    "fault: the words of a session that ended give",
    "fault: the words of a session that ended are dropped",
    "fault: a sweep asks for the last word alone",
]

for case in CASES:
    TestZebraEvpnEsVtepSaid.okfail(case)
