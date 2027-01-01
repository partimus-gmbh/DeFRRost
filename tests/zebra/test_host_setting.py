# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestHostSetting(frrtest.TestMultiOut):
    program = "./test_host_setting"


for case in [
    "each value is judged as the kernel takes it",
    "each setting that is to be changed is named with its value",
    "what the line says to set is enough",
    "and all of it is needed",
    "news is a change, and only that",
    "a setting that cannot be read changes nothing",
    "one line for each change that is seen, whatever the order",
    "a device on the interface is named beside it",
    "no text ends in the middle, what has no room is counted",
    "the kernel tells of another interface: nothing is read",
    "the kernel tells of this one",
    "nothing is left",
]:
    TestHostSetting.okfail(case)

TestHostSetting.exit_cleanly()
