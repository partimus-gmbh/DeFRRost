# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestLogPlan(frrtest.TestMultiOut):
    program = "./test_log_plan"


CASES = [
    "the standard output takes what either asks for",
    "syslog takes what either asks for, with the facility",
    "the log file as the settings say, path and severity",
    "the filtered file with its texts, none without it",
    "the start option's file in the format of the settings",
    "error category, unique id, immediate as set",
    "commands logged when the settings or the start option say",
    "clear removes every destination of the start options",
    "clear leaves the destinations of the settings",
    "clear leaves the start option's command logging",
]

for case in CASES:
    TestLogPlan.okfail(case)
