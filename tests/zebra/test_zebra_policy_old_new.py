# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os

import frrtest

HERE = os.path.dirname(os.path.realpath(__file__))
os.environ["POLICY_OLD_NEW_TBL"] = os.path.join(HERE, "../lib/test_policy_old_new.tbl")


class TestZebraPolicyOldNew(frrtest.TestMultiOut):
    program = "./test_zebra_policy_old_new"


TestZebraPolicyOldNew.onesimple(", 0 entries unasked")
TestZebraPolicyOldNew.okfail("every route is decided and changed alike")
TestZebraPolicyOldNew.exit_cleanly()
