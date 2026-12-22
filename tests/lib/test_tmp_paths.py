# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestTmpPaths(frrtest.TestMultiOut):
    program = "./test_tmp_paths"


for name in [
    "no base is there: both directories are made and given away",
    "the directory of the process is there: it is not used",
    "the base is there: the directory is made in it",
    "the base is a link to a directory: that one stays as it is",
    "the base is a link to nothing: nothing is made",
    "the base is open to every user: it is closed",
    "the base has a mode that cannot be changed: the directory is made in it",
    "the directory in the base is another user's: it is not used",
    "the dump at exit makes a file of its own, for its user alone",
    "a link at the name of the dump: its target stays as it is",
]:
    TestTmpPaths.okfail(name)
