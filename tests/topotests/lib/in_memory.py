# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Files of the tools that a test waits for while they measure.

The log directory of a runner VM is on its disk, and a write there can take half a minute
when the host is busy. A tool that is held by that reads nothing meanwhile and ends too
late. So it writes in memory, and the test copies the files when nobody waits any more.
"""

import os
import shutil
import tempfile


class InMemory:
    """A directory in memory. After keep() its files are in the log directory. The files
    goes_on are those that an earlier run of the tool has left there, and that this one
    adds to."""

    def __init__(self, logdir, goes_on=()):
        self.logdir = logdir
        self.dir = tempfile.mkdtemp(prefix="topotest-", dir="/dev/shm")
        for name in goes_on:
            if os.path.exists(os.path.join(logdir, name)):
                shutil.copy(os.path.join(logdir, name), self.dir)

    def path(self, name):
        "Of a file of this name: where it is now."
        return os.path.join(self.dir, name)

    def keep(self):
        "To be called when the tools have ended, or were killed."
        if self.dir == self.logdir:
            return
        was, self.dir = self.dir, self.logdir
        for name in os.listdir(was):
            shutil.copy(os.path.join(was, name), self.logdir)
        shutil.rmtree(was)
