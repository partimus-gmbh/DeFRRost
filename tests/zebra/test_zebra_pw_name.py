# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraPwName(frrtest.TestMultiOut):
    program = "./test_zebra_pw_name"


CASES = [
    "sequences: every sequence of up to five events keeps the rules",
    "action: the configuration takes a free name",
    "action: the configuration changes the static pseudowire",
    "action: the configuration waits for a client's name",
    "action: the configuration's removal drops the static pseudowire",
    "action: the configuration's removal leaves a client's pseudowire",
    "action: a client takes a free name",
    "action: a client is refused the static pseudowire's name",
    "action: a client is refused another client's name",
    "action: a client's name goes to the waiting configuration",
    "action: a client's name is free without configuration",
    "stopping: a client's name goes, the configuration takes nothing",
    "stopping: the configuration takes no free name",
    "stopping: a client takes no free name",
]

for case in CASES:
    TestZebraPwName.okfail(case)
