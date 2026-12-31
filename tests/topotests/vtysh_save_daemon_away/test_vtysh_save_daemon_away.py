#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
write memory and vtysh -w while a daemon is away. The file is replaced only
when no line of it is lost for want of the daemon that has it:

- a daemon that does not run and has lines in the file: not saved, the
  daemon and its first line are named, the file and its backup stay as they
  are. The same for a daemon that never ran on the router.
- without a line of it in the file: saved.
- a line that a daemon takes that runs, and a line that no daemon knows, hold
  up no save.
- a daemon that goes away while it gives its configuration: not saved,
  whatever the file has.
- watchfrr names the daemons that are down.

r1 runs mgmtd, zebra, staticd and ospfd. pbrd and pathd never run.
"""

import os
import subprocess

import pytest
from lib.topogen import Topogen
from lib.topotest import get_file, run_and_expect

pytestmark = [pytest.mark.mgmtd, pytest.mark.ospfd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))
CONF = "/etc/frr/frr.conf"
ZEBRA = ["debug zebra events", "evpn mh startup-delay 30"]
OSPFD = ["router ospf", " ospf router-id 10.10.10.1", " passive-interface default"]


@pytest.fixture(scope="module")
def r1(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        daemons=["zebra", "mgmtd", "staticd", "ospfd"],
    )
    tgen.start_router()
    yield tgen.gears["r1"]
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def all_lines(r1):
    "Each case begins with all lines in the daemons and in the file."
    with open(os.path.join(CWD, "r1/frr.conf"), encoding="ascii") as text:
        write_conf(r1, text.read())
    status, out = vtysh(r1, "-f " + CONF)
    assert status == 0, out
    lines = saved(r1)
    for line in ZEBRA + OSPFD:
        assert line in lines, lines


def vtysh(node, args):
    "Run vtysh with args on node: its exit status and its output."
    status, out, err = node.net.cmd_status("timeout 60 vtysh " + args, warn=False)
    return status, out + err


def write_conf(node, text):
    node.cmd_raises("cat > %s << 'EOF'\n%sEOF" % (CONF, text))


def files(node):
    "The configuration file and its backup."
    return node.cmd_raises("cat " + CONF), node.cmd("cat %s.sav" % CONF)


def saved(node, args="-c 'write memory'"):
    "The lines of the file that a save with args wrote."
    status, out = vtysh(node, args)
    assert status == 0 and "[OK]" in out, (status, out)
    return node.cmd_raises("cat " + CONF).splitlines()


def not_saved(node, *says):
    """Neither write memory nor vtysh -w saves: both say each of says, fail and
    leave the file and its backup as they were."""
    before = files(node)
    for args in ("-c 'write memory'", "-w"):
        status, out = vtysh(node, args)
        assert status != 0 and "[OK]" not in out, (args, status, out)
        for text in says:
            assert text in out, (args, text, out)
        assert "%s is kept as it is" % CONF in out, (args, out)
        assert files(node) == before, args


def says_away(node, daemon, own):
    "What a save says of daemon: the first line of the file that is one of own."
    lines = files(node)[0].splitlines()
    number, line = min((lines.index(line) + 1, line) for line in own)
    return "%s is not running and line %d of %s is its configuration: %s" % (
        daemon,
        number,
        CONF,
        line.strip(),
    )


@pytest.mark.parametrize("how", ["stopped", "killed"])
def test_zebra_is_away(r1, how):
    "zebra ended by itself, or was killed and has left its socket."
    if how == "stopped":
        r1.stopDaemons(["zebra"])
    else:
        r1.killDaemons(["zebra"])
    try:
        not_saved(r1, says_away(r1, "zebra", ZEBRA))
    finally:
        r1.startDaemons(["zebra"])
    lines = saved(r1)
    for line in ZEBRA + OSPFD:
        assert line in lines, lines


def test_two_daemons_are_away(r1):
    "Each is named with its first line."
    r1.stopDaemons(["zebra", "ospfd"])
    try:
        not_saved(r1, says_away(r1, "zebra", ZEBRA), says_away(r1, "ospfd", OSPFD))
    finally:
        r1.startDaemons(["zebra", "ospfd"])


def test_the_lines_of_a_daemon_that_is_away_are_taken_out(r1):
    "The way out for who does not want the daemon any more."
    r1.stopDaemons(["ospfd"])
    try:
        not_saved(r1, says_away(r1, "ospfd", OSPFD))
        text = files(r1)[0]
        block = text[text.index("router ospf\n") :]
        block = block[: block.index("\nexit\n") + len("\nexit\n")]
        write_conf(r1, text.replace(block, ""))
        without = saved(r1)
        assert not set(OSPFD) & set(without), without
        for line in ZEBRA:
            assert line in without, without
        write_conf(r1, text)
    finally:
        r1.startDaemons(["ospfd"])


def test_lines_of_a_daemon_that_never_ran(r1):
    write_conf(r1, "debug pbr events\n" + files(r1)[0])
    not_saved(r1, says_away(r1, "pbrd", ["debug pbr events"]))


@pytest.mark.parametrize(
    "line",
    [
        # zebra takes it too, pathd does not run
        "segment-routing",
        "no daemon knows this line",
        "! debug pbr events",
    ],
)
def test_lines_that_hold_up_no_save(r1, line):
    write_conf(r1, line + "\nexit\n" + files(r1)[0])
    lines = saved(r1)
    for line in ZEBRA + OSPFD:
        assert line in lines, lines


def test_a_node_left_without_exit(r1):
    "A line that a node above the block knows is told as its daemon's."
    write_conf(r1, "interface lo\ndebug pbr events\n" + files(r1)[0])
    not_saved(r1, says_away(r1, "pbrd", ["debug pbr events"]))


# A daemon that ends the connection in the middle of its configuration.
CUT = r"""
import os, socket, sys

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sys.argv[1])
srv.listen(5)
while True:
    conn, _ = srv.accept()
    buf = b""
    while conn.fileno() >= 0:
        data = conn.recv(65536)
        if not data:
            break
        buf += data
        while b"\0" in buf:
            line, buf = buf.split(b"\0", 1)
            if line != b"do write terminal":
                conn.sendall(b"\0\0\0\0")
                continue
            conn.sendall(b"debug zebra events\n")
            conn.close()
            break
"""


def test_a_daemon_goes_away_while_it_answers(r1):
    "The file has no line of zebra: what zebra had is lost all the same."
    sockdir = "/tmp/save-cut"
    script = get_file(CUT)
    old = "! the file before the save\n"
    cut = None
    try:
        r1.cmd_raises("rm -rf %s && mkdir -p %s" % (sockdir, sockdir))
        for daemon in ("mgmtd", "staticd", "ospfd"):
            r1.cmd_raises("ln -s /var/run/frr/%s.vty %s/" % (daemon, sockdir))
        cut = r1.popen(["python3", script, sockdir + "/zebra.vty"])
        _, there = run_and_expect(
            lambda: "there" in r1.cmd("[ -S %s/zebra.vty ] && echo there" % sockdir),
            True,
            count=30,
            wait=0.2,
        )
        assert there
        write_conf(r1, old)
        before = files(r1)
        status, out = vtysh(r1, "--vty_socket %s -w" % sockdir)
        assert files(r1) == before, out
        assert status != 0 and "[OK]" not in out, (status, out)
        assert "zebra did not give its configuration whole" in out, out
        status, out = vtysh(
            r1, "--vty_socket %s -c 'show running-config no-header'" % sockdir
        )
        assert status != 0, out
        assert "zebra did not give its configuration" in out, out
    finally:
        if cut:
            cut.terminate()
            cut.wait(timeout=30)
        os.unlink(script)
        r1.cmd("rm -rf " + sockdir)


def test_watchfrr_names_the_daemons_that_are_down(r1):
    "It saves while all are up, and says who is not."
    node_dir = os.path.join(r1.net.logdir, r1.name)
    log = os.path.join(node_dir, "watchfrr.log")
    watch = r1.popen(
        [
            "%s/watchfrr" % r1.net.daemondir,
            "--interval=1",
            "--restart=/bin/true %s",
            "--pid-file=%s/watchfrr.pid" % node_dir,
            "--log=file:" + log,
            "--log-level=debug",
            "mgmtd",
            "zebra",
            "staticd",
            "ospfd",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    def logged(text):
        if not os.path.exists(log):
            return False
        with open(log, encoding="utf-8") as lines:
            return text in lines.read()

    try:
        for daemon in ("mgmtd", "zebra", "staticd", "ospfd"):
            _, up = run_and_expect(
                lambda text=daemon + " state -> up": logged(text),
                True,
                count=60,
                wait=0.5,
            )
            assert up, "%s is not up" % daemon
        lines = saved(r1)
        for line in ZEBRA + OSPFD:
            assert line in lines, lines
        before = files(r1)
        r1.stopDaemons(["ospfd"])
        _, down = run_and_expect(
            lambda: logged("ospfd state -> down"), True, count=60, wait=0.5
        )
        assert down, "ospfd is not down"
        status, out = vtysh(r1, "-c 'write memory'")
        assert status != 0 and "[OK]" not in out, (status, out)
        assert "Not all daemons are up, cannot write config: ospfd" in out, out
        assert files(r1) == before
        # by hand, with the same words as without watchfrr
        status, out = vtysh(r1, "-w")
        assert status != 0 and says_away(r1, "ospfd", OSPFD) in out, (status, out)
        assert files(r1) == before
    finally:
        watch.terminate()
        watch.wait(timeout=30)
        r1.startDaemons(["ospfd"])
