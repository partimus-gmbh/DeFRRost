# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os

import frrtest

HERE = os.path.dirname(os.path.realpath(__file__))
os.environ["POLICY_OLD_NEW_TBL"] = os.path.join(HERE, "../lib/test_policy_old_new.tbl")


class TestOspf6PolicyOldNew(frrtest.TestMultiOut):
    program = "./test_ospf6_policy_old_new"


TestOspf6PolicyOldNew.onesimple(", 0 entries unasked")
TestOspf6PolicyOldNew.okfail("every route is decided and changed alike")
TestOspf6PolicyOldNew.exit_cleanly()
