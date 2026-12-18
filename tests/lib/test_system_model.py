# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestSystemModel(frrtest.TestMultiOut):
    program = "./test_system_model"


CASES = [
    "host: name, domain and reserved ranges set",
    "host: name changed, domain removed, reserved ranges set to the default",
    "host: from frr-system to frr-host in one commit",
    "host: from frr-host to frr-system in one commit",
    "host: name removed gives back the system's",
    "logging: the start option's file",
    "logging: a log file with a severity and the precision",
    "logging: the precision reaches the start option's file",
    "logging: the path changed, the severity at its default",
    "logging: record priority reaches the start option's file",
    "logging: the message options and command logging",
    "logging: the filtered file and its texts",
    "logging: options removed take their defaults",
    "logging: the file and stdout made, the filtered file removed in one commit",
    "logging: the file's severity set, stdout removed in one commit",
    "/frr-system:clear-cmdline-targets",
    "logging: clear removes the start option's file",
    "logging: clear leaves the configuration's file",
    "logging: all removed",
    "record format: frr-system's without a log file, shown",
    "record format: frr-system's without a log file, the live monitor's",
    "record format: frr-system's without a log file, the start option's file",
    "record format: changed without a log file, shown",
    "record format: changed without a log file, the live monitor's",
] + [
    "reserved ranges: frr-system %s, frr-host %s" % (sys, old)
    for sys in ("unset", "false", "true")
    for old in ("unset", "false", "true")
]

for case in CASES:
    TestSystemModel.okfail(case)
