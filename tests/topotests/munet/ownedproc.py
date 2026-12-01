# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""Processes held by a pidfd, the only way to signal a process we did not fork.

The nodes of a topology share the host's PID namespace (mutini unshares the
mount, UTS and network namespaces), so a PID is a number on the whole
machine. A PID that a pidfile, `echo $!` or an earlier listing gave us
names the process we meant only until that process is reaped. Then the
kernel hands the number to the next process anywhere on the machine, in
another test's node as well. With pid_max at 32768 and 32 tests forking
in parallel that takes about a second, and a `kill` or `kill -0` of the
remembered number then signals or reports a stranger (seen: the namespace
process of another test's host SIGKILLed, a daemon's stop waiting 30 s on
a stranger and then sending it SIGXCPU).

OwnedProcess.claim() opens a pidfd first, then checks the process behind
the number (the caller's proof, e.g. its network namespace and program),
then checks through the pidfd that its process was not reaped meanwhile.
A process that was not reaped still holds the number, so the proof was
made on the pidfd's process. From then on the pidfd names that one
process, whatever happens to the number: a signal through it reaches that
process or nobody, and it reads as exited once that process has exited.

A child of ours held by its subprocess.Popen does not need this as long
as nobody else reaps it; Popen.send_signal() polls before it signals.
"""

import errno
import json
import os
import re
import select
import subprocess
import time
from typing import NamedTuple, Optional, Tuple
from signal import SIGKILL, SIGTERM, Signals, pidfd_send_signal

from . import linux


def _signum(sig):
    if isinstance(sig, str):
        name = sig.upper()
        if not name.startswith("SIG"):
            name = "SIG" + name
        return Signals[name]
    return Signals(sig)


def ns_identity(pid, ns="net"):
    """The identity of namespace ns of process pid, or None when the
    process is gone or exited (a zombie has no namespaces)."""
    try:
        st = os.stat(f"/proc/{pid}/ns/{ns}")
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def argv(pid):
    """The command line of process pid as a list, empty when it is gone or
    exited."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
    except OSError:
        return []
    return [x.decode("utf-8", "replace") for x in raw.split(b"\0") if x]


# Interpreters and their options that take the next argument as a value,
# and the option letters after which no script file follows (-c CODE,
# -m MODULE, the shell reading its stdin)
_INTERPRETERS = [
    (re.compile(r"python[0-9.]*"), {"-W", "-X"}, set("cm")),
    (re.compile(r"(ba|da|k|z)?sh"), {"-o", "+o", "-O", "+O"}, set("cis")),
]


def script_of(args):
    """The script file the command line args runs when args[0] is an
    interpreter, None when it is none or runs no file."""
    name = os.path.basename(args[0]) if args else ""
    for interpreter, valued, no_file in _INTERPRETERS:
        if interpreter.fullmatch(name):
            break
    else:
        return None
    i = 1
    while i < len(args):
        a = args[i]
        if a == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if a == "-" or not a.startswith(("-", "+")):
            return None if a == "-" else a
        if a[:2] in valued:
            i += 1 if len(a) > 2 else 2
            continue
        if not a.startswith("--") and no_file & set(a[1:]):
            return None
        i += 1
    return None


def runs_program(pid, program):
    """Whether process pid runs program: the file it executes (its comm,
    which is also the name of a #! script) or its argv[0], or the script
    file at the interpreter's script position. Never another argument: a
    `vtysh -d bgpd` does not run bgpd."""
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as f:
            comm = f.read().strip()
    except OSError:
        return False
    if comm == program[:15]:
        return True
    args = argv(pid)
    if not args:
        return False
    if os.path.basename(args[0]) == program:
        return True
    script = script_of(args)
    return script is not None and os.path.basename(script) == program


def holds_lock(pid, ident):
    """Whether process pid holds a POSIX write lock on the file ident
    ((st_dev, st_ino)) through one of its descriptors. A daemon that locks
    its pidfile for its life (lib/pid_output.c) is named by that lock, the
    exact instance, whatever its command line says. False for an exited
    process (it has no descriptors)."""
    fds = f"/proc/{pid}/fd"
    try:
        names = os.listdir(fds)
    except OSError:
        return False
    for name in names:
        try:
            st = os.stat(f"{fds}/{name}")
            if (st.st_dev, st.st_ino) != tuple(ident):
                continue
            with open(f"/proc/{pid}/fdinfo/{name}", encoding="ascii") as f:
                info = f.read()
        except OSError:
            continue
        # lock:\t1: POSIX  ADVISORY  WRITE 1234 00:2f:5678 0 EOF, only the
        # locks this process holds on the file
        for line in info.splitlines():
            fields = line.split()
            if fields[:1] == ["lock:"] and "POSIX" in fields and "WRITE" in fields:
                return True
    return False


class Pidfile(NamedTuple):
    """A pidfile as a node sees it (read_pidfiles()): the PID written in
    it (None when it holds none), its identity (st_dev, st_ino) and the PID
    of the process holding a lock on it (0 for none)."""

    path: str
    pid: Optional[int]
    ident: Tuple[int, int]
    holder: int


# Run in the node by read_pidfiles(): for each glob pattern argument, the
# matching files' content, identity and lock holder (F_GETLK), as JSON
PIDFILE_PROBE = r"""
import fcntl, glob, json, os, struct, sys
out = []
for pattern in sys.argv[1:]:
    for path in sorted(glob.glob(pattern)):
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            data = os.read(fd, 64).decode("ascii", "replace")
            lk = struct.pack("hhqqi", fcntl.F_WRLCK, os.SEEK_SET, 0, 0, 0)
            lk = struct.unpack("hhqqi", fcntl.fcntl(fd, fcntl.F_GETLK, lk))
        except OSError:
            continue
        finally:
            os.close(fd)
        holder = lk[4] if lk[0] != fcntl.F_UNLCK else 0
        out.append([path, data, [st.st_dev, st.st_ino], max(holder, 0)])
print(json.dumps(out))
"""


def parse_pidfiles(text):
    "The Pidfile list of PIDFILE_PROBE's output."
    ret = []
    for path, data, ident, holder in json.loads(text):
        data = data.strip()
        pid = int(data) if data.isdigit() and int(data) > 0 else None
        ret.append(Pidfile(path, pid, tuple(ident), int(holder)))
    return ret


def parent(pid):
    """The parent PID of process pid, None when it is gone. A zombie still
    has its parent: it is the parent's to reap."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as f:
            stat = f.read()
    except OSError:
        return None
    # pid (comm) state ppid ..., comm may hold spaces and parentheses
    try:
        return int(stat[stat.rindex(")") + 2 :].split()[1])
    except (ValueError, IndexError):
        return None


def child_of(ppid):
    """A proof for OwnedProcess.claim(): the process is a child of ppid.
    It pins the process while ppid has not reaped it, so ppid must be our
    own unreaped child (or ourselves)."""
    return lambda pid: parent(pid) == ppid


class OwnedProcess:
    """One process, held by a pidfd. See the module docstring."""

    def __init__(self, pidfd, pid, what):
        self.pidfd = pidfd
        self.pid = pid
        self.what = what

    def __repr__(self):
        return f"OwnedProcess({self.what} pid {self.pid})"

    def __del__(self):
        self.close()

    @classmethod
    def claim(cls, pid, proof, what=None):
        """Hold process pid if proof(pid) holds for it, else None.

        proof is a function of the PID that reads /proc/<pid>, and must be
        false for an exited process (ns_identity() and argv() are). None
        also when there is no such process or it has exited.
        """
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return None
        if pid <= 0:
            return None
        try:
            pidfd = linux.pidfd_open(pid)
        except OSError as error:
            # no such process, or (ENOENT, seen on pve 7.0) one that has
            # exited already
            if error.errno in (errno.ESRCH, errno.EINVAL, errno.ENOENT):
                return None
            raise
        proc = cls(pidfd, pid, what or str(pid))
        try:
            if not proof(pid) or not proc.signal(0):
                proc.close()
                return None
        except BaseException:
            proc.close()
            raise
        return proc

    def close(self):
        pidfd, self.pidfd = getattr(self, "pidfd", None), None
        if pidfd is not None:
            os.close(pidfd)

    def signal(self, sig):
        """Send sig to the process, False when it has been reaped."""
        if self.pidfd is None:
            return False
        try:
            pidfd_send_signal(self.pidfd, _signum(sig) if sig else 0)
        except ProcessLookupError:
            return False
        return True

    def reap(self):
        """Reap the process, a child of ours, if it has exited: its exit
        status (minus the signal that ended it), None while it runs.
        Raises ChildProcessError when someone else reaped it."""
        if self.pidfd is None:
            raise ChildProcessError(errno.ECHILD, "not held")
        res = os.waitid(os.P_PIDFD, self.pidfd, os.WEXITED | os.WNOHANG)
        if res is None:
            return None
        return res.si_status if res.si_code == os.CLD_EXITED else -res.si_status

    def running(self):
        """Whether the process has not exited yet (a zombie has)."""
        return not self.wait(0)

    def wait(self, timeout):
        """Wait up to timeout seconds for the process to exit, return
        whether it did."""
        if self.pidfd is None:
            return True
        poller = select.poll()
        poller.register(self.pidfd, select.POLLIN)
        end = time.monotonic() + timeout
        while True:
            left = max(0.0, end - time.monotonic())
            try:
                return bool(poller.poll(int(left * 1000)))
            except InterruptedError:
                if left <= 0:
                    return False

    def stop(self, timeout=5.0, sig=SIGTERM):
        """sig, then SIGKILL if it has not exited after timeout seconds.
        Returns whether it exited."""
        if not self.running():
            return True
        self.signal(sig)
        if self.wait(timeout):
            return True
        self.signal(SIGKILL)
        return self.wait(timeout)


# The helpers that outlived the node that started them: each still ran
# when its node was deleted, and its owner may never wait for it.
#
# What the harness reaps and what it leaves. A helper that a node's
# popen() started is reaped through its caller's Popen. While that Popen
# exists, the node reaps an exited helper at its deletion and hands a
# running one to the keeper below, and the final cleanup of a worker
# waits for the kept helpers it kills. Left to others, on purpose:
# - A helper whose Popen its owner dropped while the helper ran. A node
#   holds its helpers weakly, so from then on the helper is the
#   subprocess module's, which waits for it when the next Popen is made.
# - A helper outside the keeper that has exited when the final cleanup
#   runs (its node was never deleted). Nothing collects it. It can show
#   in the zombie warning and goes with the worker process. An exited
#   helper in the keeper is collected there.
# - A helper that runs without the harness's environment (it cleared
#   MUNET_PID). The final cleanup does not find it, so it is not killed
#   and can outlive the worker, and nothing warns of it.
# The zombie warning of a teardown names only a child seen as a zombie.
# It is a report, no test depends on it.
_outlived = set()


def keep_until_exit(p):
    """Keep the subprocess.Popen p of a child of ours that still runs
    until its exit is collected (collect_exits()). A node hands over what
    is left of its helpers when it is deleted, so a helper never loses the
    one that polls it while it can still become a zombie."""
    _outlived.add(p)


def collect_exits():
    """Collect the exit of every kept child that has exited since, through
    its Popen: no zombie stays, and its owner still gets the status from
    that Popen. Runs at every node deletion and before each look for
    zombies (cleanup.zombie_children()). Between its exit and the next of
    these a kept child is a zombie, no later than that."""
    for p in list(_outlived):
        if p.returncode is not None or p.poll() is not None:
            _outlived.discard(p)


def wait_for_exits(pids, timeout):
    """Wait up to timeout seconds in all for the kept children among pids
    (signalled just now, so on their way out) and collect their exits
    through their Popens. Returns the Popens of those that still run then.
    For the final cleanup of a worker, after which nothing collects. A
    kept child that still runs is not reaped, so its number in pids names
    it and no other process."""
    end = time.monotonic() + timeout
    late = []
    for p in list(_outlived):
        if p.pid not in pids:
            continue
        if p.returncode is None:
            try:
                p.wait(max(0, end - time.monotonic()))
            except subprocess.TimeoutExpired:
                late.append(p)
                continue
        _outlived.discard(p)
    return late
