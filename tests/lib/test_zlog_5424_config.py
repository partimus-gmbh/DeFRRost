# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZlog5424Config(frrtest.TestMultiOut):
    program = "./test_zlog_5424_config"


CASES = [
    "no destination",
    "a file",
    "a file of a user",
    "a file with a mode",
    "a file that is there",
    "a pipe",
    "a pipe of a user",
    "a unix socket",
    "a unix socket of the journal",
    "the journal",
    "syslog",
    "syslog in the new format",
    "the output",
    "the error output",
    "a descriptor",
    "a descriptor of the environment",
    "the metadata",
    "the time",
    "each priority",
    "each facility",
]

for case in CASES:
    TestZlog5424Config.okfail("a written target is read again: %s" % case)
TestZlog5424Config.okfail("a target creates its file with its mode")
