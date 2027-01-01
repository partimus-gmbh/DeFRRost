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
    "the segment is single-active as long as the next hop of the session that said so stays",
    "the next session has the next hop too and says all-active",
    "a later session has no next hop yet, it is all-active until then",
    "the next hop ends with the restart, what the session said holds",
    "the last fact",
    "it can take the segment by both facts",
    "not by what the session before said, and not without one",
    "not while the session has said one of them alone",
    "not without the ES route",
    "every order of five events",
    "fault: a word of a later session takes what it does not have",
    "fault: a late word of the session before gives",
    "fault: a sweep asks for the last word alone",
    "fault: a later session without the next hop changes the mode",
    "fault: the mode ends with the next hop",
]

for case in CASES:
    TestZebraEvpnEsVtepSaid.okfail(case)
