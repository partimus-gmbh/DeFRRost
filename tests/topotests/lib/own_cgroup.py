# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A cgroup for the processes of one test process.

"ip vrf exec NAME" makes the cgroup vrf/NAME below the one of its caller and
attaches a BPF program there that binds new sockets to the ifindex of the VRF.
The path knows a network namespace by its name alone, and the namespaces of the
tests have none. Two suites that run side by side in one cgroup and both have a
VRF "blue" replace each other's program: a socket is bound to a device of the
other suite, or to none.

The routers of one suite still share a cgroup. Do not run "ip vrf exec" with
one VRF name on two of them at the same time.
"""

import contextlib
import os

MOUNT = "/sys/fs/cgroup"


def _current():
    "The directory of this process's cgroup, None without the unified hierarchy"
    with open("/proc/self/cgroup", encoding="ascii") as f:
        for line in f:
            if line.startswith("0::/"):
                path = os.path.join(MOUNT, line[4:].rstrip("\n")).rstrip("/")
                if os.path.exists(os.path.join(path, "cgroup.procs")):
                    return path
    return None


def _move_to(path):
    with open(os.path.join(path, "cgroup.procs"), "w", encoding="ascii") as f:
        f.write(str(os.getpid()))


@contextlib.contextmanager
def own_cgroup():
    """Has this process, and what it starts, in a cgroup of its own. Yields its
    directory, or None where a cgroup can not be made (a container with a
    read-only tree, or a host with the old hierarchies alone)."""
    before = _current()
    path = before and os.path.join(before, "topotest-%d" % os.getpid())
    try:
        if path:
            os.mkdir(path)
            _move_to(path)
    except OSError:
        with contextlib.suppress(OSError):
            os.rmdir(path)
        path = None
    try:
        yield path
    finally:
        if path:
            # one with a process left in it stays
            with contextlib.suppress(OSError):
                _move_to(before)
            for where, _, _ in os.walk(path, topdown=False):
                with contextlib.suppress(OSError):
                    os.rmdir(where)
