# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
The sessions of a daemon to zebra, seen and ended from outside of it: the
daemon has no command for it, and a session also ends where no process does.
"""

import ctypes
import os
import signal
import socket

PIDFD_GETFD = 438


def daemon_pid(router, daemon):
    "The process of daemon on router, None when there is none."
    out = router.cmd(
        "cat /var/run/%s/%s.pid /var/run/frr/%s.pid 2>/dev/null | head -1"
        % (router.name, daemon, daemon)
    ).strip()
    return int(out) if out.isdigit() else None


def _sockets(router, daemon):
    """Duplicates of daemon's sockets that are connected to zebra. What is done
    to the connection is done to the daemon's."""
    pid = daemon_pid(router, daemon)
    assert pid, "%s: no %s" % (router.name, daemon)
    libc = ctypes.CDLL(None, use_errno=True)
    pidfd = os.pidfd_open(pid)
    found = []
    try:
        for name in sorted(os.listdir("/proc/%d/fd" % pid), key=int):
            try:
                link = os.readlink("/proc/%d/fd/%s" % (pid, name))
            except OSError:
                continue
            if not link.startswith("socket:"):
                continue
            copy = libc.syscall(PIDFD_GETFD, pidfd, int(name), 0)
            if copy < 0:
                continue
            sock = socket.socket(fileno=copy)
            try:
                peer = str(sock.getpeername())
            except OSError:
                peer = ""
            if sock.family == socket.AF_UNIX and "zserv" in peer:
                found.append(sock)
            else:
                sock.close()
    finally:
        os.close(pidfd)
    return found


def zapi_sessions(router, daemon):
    "The inodes of daemon's sessions to zebra, in the order of its descriptors."
    socks = _sockets(router, daemon)
    inodes = [os.fstat(sock.fileno()).st_ino for sock in socks]
    for sock in socks:
        sock.close()
    return inodes


def end_zapi_sessions(router, daemon, which=None):
    """One of daemon's sessions to zebra ends (the place of its descriptor), or
    all of them, as if the other side had closed it. Returns the inodes of all
    that there were."""
    socks = _sockets(router, daemon)
    inodes = [os.fstat(sock.fileno()).st_ino for sock in socks]
    assert socks, "%s: %s has no session to zebra" % (router.name, daemon)
    for place, sock in enumerate(socks):
        if which is None or place == which:
            sock.shutdown(socket.SHUT_RDWR)
        sock.close()
    return inodes


def sessions_new(router, daemon, before):
    "A check: daemon has as many sessions to zebra as before, and all are new."

    def check():
        now = zapi_sessions(router, daemon)
        if len(now) != len(before) or set(now) & set(before):
            return "%s: sessions of %s %s, before %s" % (
                router.name,
                daemon,
                now,
                before,
            )
        return None

    return check


class Held:
    """with Held(router, daemon): zebra sees no end of the daemon's sessions, also when
    the daemon ends. Somebody else has a descriptor of them."""

    def __init__(self, router, daemon):
        self.router, self.daemon, self.socks = router, daemon, []

    def __enter__(self):
        self.socks = _sockets(self.router, self.daemon)
        assert self.socks, "%s has no session to zebra" % self.daemon

    def __exit__(self, *_args):
        for sock in self.socks:
            sock.close()


class Stopped:
    "with Stopped(router, daemon): the daemon stands still."

    def __init__(self, router, daemon):
        self.process = dict(router.net.listDaemons())[daemon]

    def __enter__(self):
        assert self.process.signal(signal.SIGSTOP)

    def __exit__(self, *_args):
        self.process.signal(signal.SIGCONT)
