# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtConfFiles(frrtest.TestMultiOut):
    program = "./test_mgmt_conf_files"


# The checks of test_mgmt_conf_files.c, in the order the program prints them.
CHECKS = [
    "no per-daemon file starts",
    "per-daemon files beside frr.conf are named, not read",
    "per-daemon files without frr.conf fail the start",
]

for check in CHECKS:
    TestMgmtConfFiles.okfail("files, %s " % check)
