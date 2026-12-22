# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestLdpLabelMessage(frrtest.TestMultiOut):
    program = "./test_ldp_label_message"


for name in [
    "IPv4 /0",
    "IPv4 /23",
    "IPv4 /32",
    "IPv6 /0",
    "IPv6 /33",
    "IPv6 /128",
    "IPv4 /32 in three octets",
    "IPv6 /128 in 15 octets",
    "IPv4 /33",
    "IPv4 /128",
    "IPv4 /129",
    "IPv6 /129",
    "IPv6 /136 that names itself /144",
    "IPv6 /255",
]:
    TestLdpLabelMessage.okfail(name)
