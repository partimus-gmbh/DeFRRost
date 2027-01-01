# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnNeighQuestion(frrtest.TestMultiOut):
    program = "./test_evpn_neigh_question"


TestEvpnNeighQuestion.okfail("a synchronized row: who is asked")
TestEvpnNeighQuestion.okfail("the kernel's own row: who is asked")
TestEvpnNeighQuestion.okfail("a synchronized row: a message fails")
TestEvpnNeighQuestion.okfail("the kernel's own row: a message fails")
TestEvpnNeighQuestion.okfail("a synchronized row without a question")
TestEvpnNeighQuestion.okfail("the kernel's own row without a question")
TestEvpnNeighQuestion.okfail("a row that has failed, and one that is deleted")
TestEvpnNeighQuestion.okfail("a row with zebra's mark that is stale")
TestEvpnNeighQuestion.okfail("what a silent host is")
TestEvpnNeighQuestion.okfail("whose host may be asked")
