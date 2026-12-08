# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The MD-CLI of vtysh in a test: lines in one vtysh through -c, and a vtysh
on a terminal for what needs one (the prompt, help, completion, a session
that stays while another one acts, a refused commit followed by more
lines).
"""

import json
import os

from lib import topotest
from lib.mgmt_edit import vtysh_lines, vtysh_ok
from lib.topolog import logger


def md(node, lines):
    "Run lines in the MD-CLI of one vtysh: the output."
    out = vtysh_lines(node, ["/!md-cli"] + lines)[1]
    logger.info("MD-CLI %s:\n%s", lines, out)
    return out


def md_ok(node, lines):
    "Run lines in the MD-CLI of one vtysh: every line must be accepted."
    status, out = vtysh_lines(node, ["/!md-cli"] + lines)
    logger.info("MD-CLI %s:\n%s", lines, out)
    vtysh_ok(node, "MD-CLI", status, out)
    return out


def body(out):
    "The output without the notices of the switch and of the mode."
    skip = ("Now in the", "Exclusive mode", "Global mode", "Read-only mode", "Left the")
    return "\n".join(
        line for line in out.splitlines() if line and not line.startswith(skip)
    )


# A vtysh on a terminal. steps is a list of {"send": text, "end": what ends
# it (a newline by default), "until": text the output must reach (by default
# a prompt: output that ends in "# " or "> " and then stays quiet), "shell":
# a command run in between}. The output of each step.
TERMINAL = r"""
import fcntl, json, os, pty, select, struct, subprocess, sys, termios, time

steps = json.load(open(sys.argv[1]))
pid, fd = pty.fork()
if pid == 0:
    os.execvpe("vtysh", ["vtysh"], dict(os.environ, TERM="dumb", USER="admin"))
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 250, 0, 0))
buf = b""
eof = False


def reached(start, want):
    if want:
        return want.encode() in buf[start:]
    return len(buf) > start and buf.rstrip(b"\x07").endswith((b"# ", b"> "))


def until(start, want=None, timeout=30):
    global buf, eof
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        # a prompt is the last output: wait a moment for more
        if reached(start, want) and not select.select([fd], [], [], 0.3)[0]:
            return True
        if select.select([fd], [], [], 1)[0]:
            try:
                data = os.read(fd, 65536)
            except OSError:
                data = b""
            if not data:
                eof = True
                return False
            buf += data
    return False


results = []
until(0)
for step in steps:
    if "shell" in step:
        p = subprocess.run(step["shell"], shell=True, capture_output=True, text=True)
        results.append(p.stdout + p.stderr)
        continue
    start = len(buf)
    os.write(fd, (step["send"] + step.get("end", "\n")).encode())
    until(start, step.get("until"))
    results.append(buf[start:].decode(errors="replace") + ("<EOF>" if eof else ""))
if not eof:
    os.kill(pid, 9)
# the vtysh has closed its connections only once it has exited: a kill or
# the end of the pty does not wait for that
os.waitpid(pid, 0)
sys.stdout.write(json.dumps(results))
"""


def terminal(node, steps):
    """Run steps in a vtysh on a pty: the output of each step. The vtysh
    has exited when this returns, so its end of its connections is closed;
    mgmtd may handle that end (its sessions, their candidate and locks)
    after a request on a later connection: a test that reads what the end
    of the sessions changes waits for it."""
    fname = topotest.get_file(TERMINAL)
    sname = topotest.get_file(json.dumps(steps))
    try:
        out = node.cmd_raises("python3 %s %s" % (fname, sname))
    finally:
        os.unlink(fname)
        os.unlink(sname)
    results = [text.replace("\r\n", "\n") for text in json.loads(out)]
    logger.info("vtysh on a terminal:\n%s", "\n=====\n".join(results))
    return results
