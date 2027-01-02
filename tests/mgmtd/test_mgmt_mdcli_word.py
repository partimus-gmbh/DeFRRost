# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os
import frrtest

# the program runs in the build tree, the modules are in the source tree
YANG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "yang")
os.environ["POLICY_YANG_DIR"] = YANG


class TestMgmtMdcliWord(frrtest.TestMultiOut):
    program = "./test_mgmt_mdcli_word"


for name in (
    "every compact form fits its nodes",
    "the parts have types without a colon or a space",
    "every value prints as what reads back to it",
    "every word is of its type and prints as itself",
    "what is no word is refused",
    "the text of each form",
    "half words and the forms that they can become",
):
    TestMgmtMdcliWord.okfail(name)
