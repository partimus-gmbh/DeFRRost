#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""A thread of zebra that waits before or after a system call: what zebra asked
of the kernel is outstanding for as long as a test wants it to be."""

import subprocess


class SlowDataplane:
    """strace on a thread of zebra of node, from now until stop(). By
    default each message zebra's dataplane thread sends to the kernel waits
    delay seconds in sendmsg() before it goes: strace holds the thread, the
    kernel does the request only then. With thread "zebra" and syscall
    "ppoll" zebra's main thread waits after each wakeup instead: what the
    dataplane thread hands it meanwhile is handled in one go. error makes
    the call fail with that errno instead of waiting, and when ("1" for the
    first call from now on, as strace takes it) limits the calls it acts
    on."""

    def __init__(
        self,
        node,
        delay,
        syscall="sendmsg",
        thread="zebra_dplane",
        error=None,
        when=None,
    ):
        pid = node.cmd_raises("cat /var/run/frr/zebra.pid").strip()
        tid = None
        for t in node.cmd_raises("ls /proc/%s/task" % pid).split():
            comm = node.cmd("cat /proc/%s/task/%s/comm" % (pid, t)).strip()
            if comm == thread:
                tid = t
        assert tid, "%s: no thread %s of zebra" % (node.name, thread)
        if error:
            inject = "%s:error=%s" % (syscall, error)
        else:
            point = "delay_enter" if syscall == "sendmsg" else "delay_exit"
            inject = "%s:%s=%d" % (syscall, point, int(delay * 1000000))
        if when:
            inject += ":when=%s" % when
        self.node = node
        self.proc = node.popen(
            [
                "strace",
                "-p",
                tid,
                "-e",
                "trace=%s" % syscall,
                "-e",
                "inject=%s" % inject,
                "-o",
                "/dev/null",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = self.proc.stderr.readline()
        assert "attached" in line, "%s: strace: %s" % (node.name, line)

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=60)
