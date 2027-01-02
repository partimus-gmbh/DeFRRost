# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpToldBack(frrtest.TestMultiOut):
    program = "./test_bgp_told_back"


# The cases in the order the program prints them.
for case in [
    "unset",
    "a number",
    "origin",
    "unlimited",
    "unlimited, side by side",
    "each alone in its group",
    "another setting for a while in a commit",
    "labeled unicast",
    "another policy beside the setting",
    "another body of the policy",
    "another body and another update group",
]:
    TestBgpToldBack.okfail("told back, %s" % case)
for reason in [
    "allow-own-as unlimited",
    "advertise-routes-back false",
    "a maximum of prefixes",
    "graceful shutdown",
    "a prefix list from the neighbor",
]:
    TestBgpToldBack.okfail("alone in its group, %s" % reason)
