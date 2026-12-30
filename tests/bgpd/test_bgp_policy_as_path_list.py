# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPolicyAsPathList(frrtest.TestMultiOut):
    program = "./test_bgp_policy_as_path_list"


TestBgpPolicyAsPathList.okfail("a name is not that of the other list")
TestBgpPolicyAsPathList.okfail("a list that nothing defines denies")
TestBgpPolicyAsPathList.okfail("the list has its entries in their order")
TestBgpPolicyAsPathList.okfail("the other list has its own")
TestBgpPolicyAsPathList.okfail("the step has the list that changed")
TestBgpPolicyAsPathList.okfail("an expression that does not compile is left out")
TestBgpPolicyAsPathList.okfail("a list without entries is there and denies")
TestBgpPolicyAsPathList.okfail(
    "the older configuration does not find a list of /policy"
)
TestBgpPolicyAsPathList.okfail("a list goes, and the other one stays")
TestBgpPolicyAsPathList.okfail("the step has the list that went")
TestBgpPolicyAsPathList.okfail("a list that is not there does not go")
TestBgpPolicyAsPathList.okfail("the object goes with its last user")
TestBgpPolicyAsPathList.okfail("the end of the daemon ends the lists of both")
TestBgpPolicyAsPathList.exit_cleanly()
