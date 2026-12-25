# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnUndeclared(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_undeclared"


# The checks in the order the program prints them.
for check in [
    "the list has each VNI that is carried and not declared once, in rising order",
    "a third look without a change logs nothing",
    "what is logged was in the list at the look before too",
    "what is in the list at two looks in a row is logged, unless it is",
    "no VNI waits and is logged",
    "there is another look exactly if a VNI waits",
    "a VNI is logged twice only if a look between saw it declared",
    "nothing is logged before the first configuration or without a domain",
    "nothing waits behind a look that may not log, what was logged stays",
    "every state and every sequence was there",
    "fault found: the last declared VNI is not compared",
    "fault found: what was logged is not kept",
    "fault found: the first look logs",
    "fault found: a VNI that is declared stays logged",
    "fault found: a VNI that is logged waits on",
    "fault found: there is another look if something was logged",
    "fault found: a VNI that went is forgotten",
    "fault found: the first configuration is not waited for",
    "fault found: the domain is not asked for",
    "fault found: what waits outlives a look without a domain",
]:
    TestZebraEvpnUndeclared.okfail(check)
