# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNbMove(frrtest.TestMultiOut):
    program = "./test_move"


TestNbMove.okfail("every entry to every place")
TestNbMove.okfail("moves with an added and a deleted entry")
TestNbMove.okfail("moves that are refused")
TestNbMove.okfail("paths relative to a base")
TestNbMove.okfail("data that says where an entry goes")
