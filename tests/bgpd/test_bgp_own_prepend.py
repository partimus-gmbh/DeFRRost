# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpOwnPrepend(frrtest.TestMultiOut):
    program = "./test_bgp_own_prepend"


for case in [
    "the local-as in front of what was sent",
    "two routes of one UPDATE",
    "a replay of the stored input",
    "a replay under another local-as",
    "a neighbor that takes the AS of the instance",
    "a path that is stored as it was",
]:
    TestBgpOwnPrepend.okfail(case)
