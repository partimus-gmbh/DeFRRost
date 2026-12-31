# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtMdcliVrrp(frrtest.TestMultiOut):
    program = "./test_mgmt_mdcli_vrrp"


for line in (
    "enter the global mode",
    "the quotes of an interface and an address can be left out",
    "one IPv4 group",
    "each setting of a group",
    "a group of version 2",
    "IPv4 and IPv6, an own MAC for each",
    "IPv4 over IPv6 link-local",
    "a schema that refuses",
    "a check that refuses",
    "a group with the number, MAC and address of a set",
    "an address goes from a set to a group in one commit",
    "and back in one commit",
    "the state of a group that waits",
):
    TestMgmtMdcliVrrp.okfail(line)
