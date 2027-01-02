# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVtyStage(frrtest.TestMultiOut):
    program = "./test_vty_stage"


TestVtyStage.okfail("staging vty: the timeout line succeeds")
TestVtyStage.okfail("staging vty: the timeout line arms no timer on it")
TestVtyStage.okfail("staging vty: the loop holds no timeout of a vty")
TestVtyStage.okfail("staging vty: after its free the loop holds no timeout of a vty")
TestVtyStage.okfail("staging vty: the process default of the timeout changed")
TestVtyStage.okfail("staging vty: three events armed on it")
TestVtyStage.okfail("staging vty: its free cancels every event armed on it")
