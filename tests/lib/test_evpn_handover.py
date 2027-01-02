# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnHandover(frrtest.TestMultiOut):
    program = "./test_evpn_handover"


for line in (
    "no attributes",
    "each value of the flags: the lowest bit is the backup's, the next the primary's",
    "behind other communities, with an MTU",
    "what a primary of SR OS sends",
    "what a backup of SR OS sends",
    "the same one twice is one",
    "two with other flags: none of them counts",
    "two with another MTU: none of them counts",
    "one that is cut is no one",
    "a question is the mark, its number names the EVI",
    "a question that asks nothing is the mark too",
    "an answer beside the last question",
    "without the attributes neither counts",
    "two questions, equal or not: neither counts, nor the answer beside them",
    "two answers, equal or not: the question alone counts",
    "an answer without a question is ignored",
    "an answer of a node that is open is ignored",
    "an answer to nothing is ignored",
    "a goodbye beside the last question",
    "a goodbye of a node that is open is ignored",
    "a goodbye without a question is ignored",
    "two goodbyes are none",
    "a goodbye that has more than zeros is ignored",
    "every sequence of up to four communities",
    "a last one that is cut is no one, in each of them",
    "random octets of each length up to 80",
    "what is written is read as it was meant, and nothing of it is ignored",
    "the octets of a backup that answers",
    "the octets of a goodbye",
):
    TestEvpnHandover.okfail(line)
