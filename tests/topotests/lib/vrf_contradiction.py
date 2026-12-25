# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A daemon that keeps state per VRF ends itself at a VRF add of zebra that
gives a name it knows another number, or a number it knows another name: one
error line and exit status 75. What a test needs that makes such a change on
purpose: which daemons end, that each did so once and without a crash, and
new ones in their place, as watchfrr starts them.

    sizes = log_sizes(router, daemons)
    held = processes(router, daemons)
    ... the change of the kernel's VRF devices ...
    each_ends_once(router, daemons, sizes, vrf)
    assert exit_status(held["bgpd"]) == 75
    start_new(router, daemons)
"""

import fcntl
import glob
import os
import re
import struct

from lib import topotest

# the daemons that keep state per VRF
ENDING = [
    "bgpd",
    "staticd",
    "ospfd",
    "ospf6d",
    "isisd",
    "pimd",
    "pim6d",
    "pbrd",
    "bfdd",
    "vrrpd",
    "sharpd",
]


def vrf_rename(node, old, new):
    "The kernel renames the VRF device old to new, down while it does."
    node.cmd_raises("ip link set %s down" % old)
    node.cmd_raises("ip link set %s name %s" % (old, new))
    node.cmd_raises("ip link set %s up" % new)


def pids(router):
    "{daemon: pid} of the daemons that run."
    return {name: proc.pid for name, proc in router.net.listDaemons()}


def processes(router, daemons):
    "{daemon: the process, held}, for exit_status() once it ended."
    running = dict(router.net.listDaemons())
    return {d: running[d] for d in daemons}


# linux/pidfd.h: _IOWR(0xFF, 11, struct pidfd_info), its first version. The
# kernel (6.15) keeps the wait status for who held the process before its end.
PIDFD_GET_INFO = 0xC040FF0B
PIDFD_INFO_EXIT = 1 << 3
PIDFD_INFO = "=QQ11Ii"


def exit_status(proc):
    "The exit status of the process proc held, once init has reaped it."

    def status():
        info = struct.pack(PIDFD_INFO, PIDFD_INFO_EXIT, *[0] * 13)
        info = struct.unpack(PIDFD_INFO, fcntl.ioctl(proc.pidfd, PIDFD_GET_INFO, info))
        ended = info[0] & PIDFD_INFO_EXIT
        return os.waitstatus_to_exitcode(info[-1]) if ended else None

    def ended():
        return status() is not None

    _, result = topotest.run_and_expect(ended, True, count=30, wait=1)
    assert result, "%s: no exit status" % proc
    return status()


def check_not_running(router, daemons):
    left = sorted(set(pids(router)) & set(daemons))
    return "%s still run" % left if left else None


def log_path(router, daemon):
    return os.path.join(router.net.logdir, router.name, "%s.log" % daemon)


def log_sizes(router, daemons):
    return {
        d: os.path.getsize(log_path(router, d))
        if os.path.exists(log_path(router, d))
        else 0
        for d in daemons
    }


LINE = re.compile(r'VRF add "([^"]*)" .*?: (\w+) (ends now|goes on)(.*)')


def lines_since(router, daemon, sizes):
    """[(name of the add, what the daemon does)] of the lines the daemon wrote
    about contradicting VRF adds since sizes were taken."""
    with open(log_path(router, daemon), encoding="utf-8", errors="replace") as log:
        log.seek(sizes[daemon])
        found = [LINE.search(line) for line in log]
    lines = []
    for match in found:
        if match is None:
            continue
        assert match.group(2) == daemon, match.group(0)
        if match.group(3) == "ends now":
            assert "exit status 75" in match.group(4), match.group(0)
        lines.append((match.group(1), match.group(3)))
    return lines


def crash_files(router):
    "The cores and the sanitizer reports of router's daemons."
    return sorted(
        glob.glob(os.path.join(router.net.logdir, router.name, "*_core*.dmp"))
        + glob.glob(os.path.join(router.net.logdir, "%s.asan.*" % router.name))
    )


def each_ends_once(router, daemons, sizes, vrf):
    "Each of daemons ends at an add of vrf, with one line and no crash."
    _, left = topotest.run_and_expect(
        lambda: check_not_running(router, daemons), None, count=60, wait=1
    )
    assert left is None, left
    for daemon in daemons:
        assert lines_since(router, daemon, sizes) == [(vrf, "ends now")], daemon
    assert not crash_files(router), crash_files(router)
    # the end is what the test asked for: no crash for the harness
    router.net.daemonsEndedByTest(daemons)


def start_new(router, daemons):
    """New processes of daemons that ended, as watchfrr starts them: no file is
    loaded, they take their configuration from mgmtd."""
    error = router.net.startRouterDaemons(daemons, replay_config=False)
    assert not error, error
