# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os

import frrtest

HERE = os.path.dirname(os.path.realpath(__file__))
os.environ["POLICY_OLD_NEW_TBL"] = os.path.join(HERE, "../lib/test_policy_old_new.tbl")


class TestIsisPolicyOldNew(frrtest.TestMultiOut):
    program = "./test_isis_policy_old_new"


TestIsisPolicyOldNew.onesimple(", 0 entries unasked")
TestIsisPolicyOldNew.okfail("every route is decided and changed alike")
TestIsisPolicyOldNew.exit_cleanly()
