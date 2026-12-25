# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: GPL-2.0-or-later
#
# September 30 2021, Christian Hopps <chopps@labn.net>
#
# Copyright 2021, LabN Consulting, L.L.C.
#
"""Provides functionality to cleanup processes on posix systems."""
import glob
import logging
import os
import signal

from .ownedproc import OwnedProcess
from .ownedproc import collect_exits
from .ownedproc import wait_for_exits

# How long the final cleanup waits for the helpers it killed, in seconds
KILL_DEADLINE = 10


def _env(pid):
    "The environment of process pid, empty when it is gone or exited."
    try:
        with open(f"/proc/{pid}/environ", "rb") as rfb:
            pairs = [x.split(b"=", 1) for x in rfb.read().split(b"\0") if x]
    except OSError:
        return {}
    return {
        k.decode("utf-8", "replace"): v.decode("utf-8", "replace")
        for k, v in (p if len(p) == 2 else (p[0], b"") for p in pairs)
    }


def get_pids_with_env(has_var, has_val=None):
    result = {}
    for pidenv in glob.iglob("/proc/*/environ"):
        pid = pidenv.split("/")[2]
        try:
            with open(pidenv, "rb") as rfb:
                envlist = [
                    x.decode("utf-8").split("=", 1) for x in rfb.read().split(b"\0")
                ]
                envlist = [[x[0], ""] if len(x) == 1 else x for x in envlist]
                envdict = dict(envlist)
                if has_var not in envdict:
                    continue
                if has_val is None:
                    result[pid] = envdict
                elif envdict[has_var] == str(has_val):
                    result[pid] = envdict
        except Exception:
            # E.g., process exited and files are gone
            pass
    return result


def zombie_children():
    """Our exited children nobody reaped yet, {pid: comm}. Their owners
    (a Popen, an asyncio transport, a held pidfd) reap them, none piles
    up while the owners do. The helpers that outlived their node are
    collected first, they have an owner here."""
    collect_exits()
    ourpid = os.getpid()
    found = {}
    for stat in glob.iglob("/proc/[0-9]*/stat"):
        try:
            with open(stat, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        rest = text[text.rindex(")") + 2 :].split()
        if rest[0] == "Z" and int(rest[1]) == ourpid:
            found[int(stat.split("/")[2])] = text[
                text.index("(") + 1 : text.rindex(")")
            ]
    return found


def _kill_piddict(pids_by_upid, sig):
    "Returns the PIDs of the processes it signalled."
    ourpid = str(os.getpid())
    signalled = set()
    for upid, pids in pids_by_upid:
        logging.info("Sending %s to (%s) of munet pid %s", sig, ", ".join(pids), upid)
        for pid in pids:
            try:
                if pid != ourpid:
                    # the number names the process found by its MUNET_PID
                    # only while that process is not reaped
                    proc = OwnedProcess.claim(
                        pid, lambda p, u=upid: _env(p).get("MUNET_PID") == u
                    )
                    if proc is None:
                        continue
                    cmdline = open(f"/proc/{pid}/cmdline", "r", encoding="ascii").read()
                    cmdline = cmdline.replace("\x00", " ")
                    logging.info("killing proc %s (%s)", pid, cmdline)
                    proc.signal(sig)
                    proc.close()
                    signalled.add(int(pid))
            except Exception:
                pass
    return signalled


def _get_our_pids():
    ourpid = str(os.getpid())
    piddict = get_pids_with_env("MUNET_PID", ourpid)
    pids = [x for x in piddict if x != ourpid]
    if pids:
        return {ourpid: pids}
    return {}


def _get_other_pids(rundir):
    if rundir:
        # get only munet pids using the given rundir
        piddict = get_pids_with_env("MUNET_RUNDIR", str(rundir))
    else:
        # Get all munet pids
        piddict = get_pids_with_env("MUNET_PID")
    unet_pids = {d["MUNET_PID"] for d in piddict.values() if "MUNET_PID" in d}
    pids_by_upid = {p: set() for p in unet_pids}
    for pid, envdict in piddict.items():
        if "MUNET_PID" not in envdict:
            continue
        unet_pid = envdict["MUNET_PID"]
        pids_by_upid[unet_pid].add(pid)
    # Filter out any child pid sets whos munet pid is still running
    return {x: y for x, y in pids_by_upid.items() if x not in y}


def _get_pids_by_upid(ours, rundir):
    if ours:
        assert rundir is None
        return _get_our_pids()
    return _get_other_pids(rundir)


def _cleanup_pids(ours, rundir):
    "Returns the PIDs of the processes it killed."
    pids_by_upid = _get_pids_by_upid(ours, rundir).items()
    if not pids_by_upid:
        return set()

    t = "current" if ours else "previous"
    logging.info("Reaping %s munet processes", t)

    # _kill_piddict(pids_by_upid, signal.SIGTERM)

    # # Give them 5 second to exit cleanly
    # logging.info("Waiting up to 5s to allow for clean exit of abandon'd pids")
    # for _ in range(0, 5):
    #     pids_by_upid = _get_pids_by_upid(ours).items()
    #     if not pids_by_upid:
    #         return
    #     time.sleep(1)

    pids_by_upid = _get_pids_by_upid(ours, rundir).items()
    return _kill_piddict(pids_by_upid, signal.SIGKILL)


def cleanup_current():
    """Attempt to cleanup preview runs.

    Currently this only scans for old processes.

    This is the last teardown step of a worker: the helpers of deleted
    nodes that it kills are waited for here, through their Popens, since
    nothing after it collects them. One that outlives KILL_DEADLINE is
    reported and left.
    """
    killed = _cleanup_pids(True, None)
    late = wait_for_exits(killed, KILL_DEADLINE)
    if late:
        logging.warning(
            "helpers still running %ss after SIGKILL at cleanup: %s",
            KILL_DEADLINE,
            {p.pid: p.args for p in late},
        )
    # What is left of our children is their owners' to reap, a zombie
    # nobody owns goes with this process
    zombies = zombie_children()
    if zombies:
        logging.warning("zombie children at cleanup: %s", zombies)


def cleanup_previous(rundir=None):
    """Attempt to cleanup preview runs.

    Currently this only scans for old processes.
    """
    _cleanup_pids(False, rundir)


def is_running_in_rundir(rundir):
    return bool(get_pids_with_env("MUNET_RUNDIR", str(rundir)))
