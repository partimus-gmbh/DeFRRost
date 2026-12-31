#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
On a runner VM the logs of the routers are on its disk, not in its memory.
"""

import os
import shutil

import pytest

DISK = "/root/persist"


def on_a_runner():
    with open("/proc/cmdline", encoding="utf-8") as f:
        return "topotest.pve" in f.read().split() and os.path.ismount(DISK)


@pytest.mark.skipif(not on_a_runner(), reason="no runner VM with a disk")
def test_rundir_is_on_the_disk(pytestconfig):
    rundir = pytestconfig.option.rundir
    assert os.stat(rundir).st_dev == os.stat(DISK).st_dev
    assert shutil.disk_usage(rundir).free > 10 << 30
    # the daemons run as frr: the way to it is open to them
    assert os.stat(rundir).st_mode & 0o005 == 0o005
