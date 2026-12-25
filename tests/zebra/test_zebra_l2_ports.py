# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraL2Ports(frrtest.TestMultiOut):
    program = "./test_zebra_l2_ports"


for case in [
    "cost: the end of a neighbor asks as many devices with 200 bridges as with one",
    "cost: the end of a MAC asks as many devices with 200 bridges as with one",
    "ports: a bridge asks its own ports, after every sequence of three events",
    "ports: a port is in the domains of its bridge, after every sequence of three events",
]:
    TestZebraL2Ports.okfail(case)

TestZebraL2Ports.onesimple("end.")
