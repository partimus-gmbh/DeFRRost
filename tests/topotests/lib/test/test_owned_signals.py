#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
No topotest code signals a process it does not hold.

The nodes of a topology share one PID namespace with every other test
running on the machine. A PID read from a pidfile, from `echo $!` or from
an earlier listing names the process it was read for only until that
process is reaped, then the kernel gives the number to the next process
anywhere on the machine. On the runner VMs (pid_max 32768, 32 workers)
that takes about a second: a `kill -KILL` of a bgpd that had already
exited killed the namespace process of another test's host, and a stop
that waited for /proc/<pid> to go away waited on a stranger and sent it
SIGXCPU.

So a process that is not our own unreaped child is signalled only through
munet.ownedproc.OwnedProcess, which holds it by a pidfd after proving it
is the node's process (node.claim_process(), node.claim_pidfile()). This
test fails on every line that signals or probes a process by number, or
by name (pkill and killall reach every node on the machine).
"""

import os
import re

TOPOTESTS = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
)

RULES = [
    (
        re.compile(r"\bkill\s+(-[A-Za-z0-9]+\s+)*[$`%{0-9]"),
        "shell kill of a PID number",
    ),
    (re.compile(r"\bos\.kill(pg)?\("), "os.kill() of a PID number"),
    (re.compile(r"\b(pkill|killall)\b"), "kill by name reaches every node"),
    (re.compile(r"test\s+-[de]\s+/proc/[$%{]"), "liveness probe by PID number"),
    (
        re.compile(r"\bpidof\b|\bpgrep\s+(?!-P\b|=)"),
        "lookup by name sees every node",
    ),
]

# Own children that only the signalling process itself reaps, so the
# number cannot be reused while it signals, with the reason
ALLOWED = {
    # mutini forwards signals to the one child it forked and exits as soon
    # as it has reaped it
    "munet/mutini.py": "own child, reaped only by mutini, which then exits",
}


def python_files():
    for top, dirs, files in os.walk(TOPOTESTS):
        dirs[:] = [d for d in dirs if not d.startswith((".", "__pycache__"))]
        for name in files:
            if name.endswith(".py"):
                yield os.path.join(top, name)


def violations():
    found = []
    for path in sorted(python_files()):
        rel = os.path.relpath(path, TOPOTESTS)
        if rel in ALLOWED or rel == "lib/test/test_owned_signals.py":
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            for number, line in enumerate(f, 1):
                if line.lstrip().startswith("#"):
                    continue
                for rule, why in RULES:
                    if rule.search(line):
                        found.append("%s:%d: %s: %s" % (rel, number, why, line.strip()))
    return found


def test_rules_catch_the_forms_seen():
    "Each form that signalled a stranger on the runner VMs is caught."
    seen = [
        "self.cmd_status('kill -KILL {}'.format(daemonpid))",
        'self.cmd("kill -SIGXCPU %d" % pid)',
        'rc, _, _ = self.cmd_status("test -d /proc/{}".format(pid), warn=False)',
        'router.cmd("kill -TERM %s >/dev/null 2>&1 || true" % pid)',
        'out = router.cmd("kill -0 %s 2>/dev/null; echo $?" % pid).strip()',
        "os.kill(pid, signal.SIGTERM)",
        'r1.run("kill -KILL $(cat /var/run/frr/bgpd.pid)")',
        "router.cmd(f\"pkill -f 'tshark -i {iface}'\")",
        'pid = router.cmd("pidof ospfd").strip()',
    ]
    for line in seen:
        assert any(rule.search(line) for rule, _ in RULES), line


def test_no_signal_to_a_process_not_held():
    found = violations()
    assert not found, (
        "%d places signal or probe a process they do not hold, use "
        "node.claim_process() or node.claim_pidfile() (munet/ownedproc.py):\n%s"
        % (len(found), "\n".join(found))
    )
