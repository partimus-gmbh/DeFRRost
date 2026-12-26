# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
How tools/frrcommon.sh stops a zebra with single-active Ethernet segments: the
file of zebra closes their ports, once zebra is gone. zebra and tc are stand-ins.
"""

import os
import signal
import subprocess
import threading
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "..", "tools", "frrcommon.sh.in")

# what zebra does behind its signal
CLOSES = "trap 'rm -f evpn-closed.tc; exit 0' INT"
STANDS = "trap '' INT"
SLOW = "trap 'sleep 3; exit 0' INT"

LOGS = """
log_success_msg() { echo "$@"; }
log_warning_msg() { echo "$@"; }
log_failure_msg() { echo "$@"; }
"""


class Daemon:
    "A directory as FRR's run directory, with one process that stands in for a daemon."

    def __init__(self, path):
        self.path = path
        self.process = None
        (path / "daemons").write_text("bgpd=yes\n")
        (path / "bin").mkdir()
        self.put_tc()
        with open(SCRIPT) as script:
            text = script.read()
        for name in ("e_frr_sysconfdir", "e_frr_runstatedir"):
            text = text.replace("@%s@" % name, str(path))
        text = text.replace("PATH=/bin:", "PATH=%s/bin:/bin:" % path)
        (path / "frrcommon.sh").write_text(LOGS + text)

    def put_tc(self):
        "It writes down what it was called with, and whether zebra was gone."
        tc = self.path / "bin" / "tc"
        tc.write_text(
            "#!/bin/bash\n"
            'kill -0 "$(cat %s/started)" 2> /dev/null && echo alive >> %s/tc.log\n'
            'echo "$@" >> %s/tc.log\n' % (self.path, self.path, self.path)
        )
        tc.chmod(0o755)

    def start(self, name, does):
        ready = self.path / "ready"
        self.process = subprocess.Popen(
            ["bash", "-c", "%s; touch ready; while :; do sleep .1; done" % does],
            cwd=self.path,
            # a shell sets no trap for a signal that was ignored when it began
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
        )
        # it is collected when it ends, else the script sees it for ever
        threading.Thread(target=self.process.wait, daemon=True).start()
        while not ready.exists():
            time.sleep(0.01)
        for path in ("started", "%s.pid" % name):
            (self.path / path).write_text("%d\n" % self.process.pid)

    def kill(self):
        self.process.kill()
        self.process.wait()

    def port_open(self):
        (self.path / "evpn-closed.tc").write_text("filter del dev bond1 ingress\n")

    def stop(self, *args):
        "The exit code of the script, what it said, and how long it took."
        begin = time.monotonic()
        done = subprocess.run(
            ["bash", "-c", '. ./frrcommon.sh; daemon_stop "$@"', "bash"] + list(args),
            cwd=self.path,
            env={"PATH": os.environ["PATH"], "FRR_NO_ROOT": "yes"},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
            check=False,
        )
        return done.returncode, done.stdout.decode(), time.monotonic() - begin

    def tc_calls(self):
        log = self.path / "tc.log"
        return log.read_text().splitlines() if log.exists() else []

    def lives(self):
        return self.process.poll() is None


@pytest.fixture
def daemon(tmp_path):
    one = Daemon(tmp_path)
    yield one
    if one.process:
        one.kill()


def closed_once(daemon):
    calls = ["-force -batch %s/evpn-closed.tc" % daemon.path]
    return daemon.tc_calls() == calls and (daemon.path / "evpn-closed.tc").exists()


def test_zebra_closes_its_ports(daemon):
    daemon.start("zebra", CLOSES)
    daemon.port_open()
    code, _, seconds = daemon.stop("zebra")
    assert code == 0
    assert not daemon.lives()
    assert daemon.tc_calls() == []
    assert seconds < 2


@pytest.mark.parametrize("how", [(), ("--quiet",), ("--reallyall",)])
def test_zebra_stands(daemon, how):
    "It is killed 2 s behind its signal, and only then the script closes the ports."
    daemon.start("zebra", STANDS)
    daemon.port_open()
    code, said, seconds = daemon.stop("zebra", *how)
    assert not daemon.lives()
    assert closed_once(daemon)
    assert code == 0
    assert seconds >= 2
    assert "killing it" in said


def test_zebra_without_open_ports_has_its_time(daemon):
    daemon.start("zebra", SLOW)
    code, said, seconds = daemon.stop("zebra")
    assert code == 0
    assert seconds >= 3
    assert "killing" not in said
    assert daemon.tc_calls() == []


@pytest.mark.parametrize("how", [(), ("--quiet",), ("--reallyall",)])
@pytest.mark.parametrize("pid", ["dead", "missing", "empty"])
def test_zebra_is_dead(daemon, pid, how):
    daemon.start("zebra", STANDS)
    daemon.port_open()
    daemon.kill()
    if pid == "missing":
        (daemon.path / "zebra.pid").unlink()
    elif pid == "empty":
        (daemon.path / "zebra.pid").write_text("")
    code, _, _ = daemon.stop("zebra", *how)
    assert closed_once(daemon)
    assert code == (0 if pid == "missing" and how == ("--reallyall",) else 1)


def test_another_daemon_closes_nothing(daemon):
    daemon.start("bgpd", SLOW)
    daemon.port_open()
    code, _, seconds = daemon.stop("bgpd")
    assert code == 0
    assert seconds >= 3
    assert daemon.tc_calls() == []


def test_no_tc(daemon):
    (daemon.path / "bin" / "tc").unlink()
    (daemon.path / "frrcommon.sh").write_text(
        (daemon.path / "frrcommon.sh")
        .read_text()
        .replace("command -v tc ", "command -v no-such-tc ")
    )
    daemon.start("zebra", STANDS)
    daemon.port_open()
    daemon.kill()
    code, said, _ = daemon.stop("zebra")
    assert code == 1
    assert "there is no tc" in said
