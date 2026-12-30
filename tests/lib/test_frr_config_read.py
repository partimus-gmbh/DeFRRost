# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestFrrConfigRead(frrtest.TestMultiOut):
    program = "./test_frr_config_read"


for name in (
    "a daemon goes on with a file that it reads",
    "its backup is not read beside the file",
    "it goes on without a file",
    "it goes on with an empty file",
    "a file that reads in part ends it, with no line run",
    "no backup takes the place of a file that reads in part",
    "the backup is read in place of a file that is not there",
    "a file in the old format ends it, with no line run",
    "no backup takes the place of a file in the old format",
    "a backup in the old format ends it, with no line run",
):
    TestFrrConfigRead.okfail(name)
