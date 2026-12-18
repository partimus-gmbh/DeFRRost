#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Where vtysh delivers the lines of a configuration, and how a load or a
configuration stops when a daemon of it is lost.
"""

import json
import os
import re
import subprocess

import pytest
from lib.topogen import Topogen
from lib.topotest import run_and_expect
from lib.static_sids import SID_LINE, sid, sid_appears, sid_header, sid_text

pytestmark = [pytest.mark.mgmtd, pytest.mark.ospfd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        daemons=["zebra", "mgmtd", "staticd", "ospfd"],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def vtysh(node, args, stdin=None):
    "Run vtysh with args on node: its exit status and its output."
    cmd = "timeout 60 vtysh " + args
    if stdin is not None:
        node.cmd_raises("cat > /tmp/vtysh-input << 'EOF'\n%sEOF" % stdin)
        cmd += " < /tmp/vtysh-input"
    status, out, err = node.net.cmd_status(cmd, warn=False)
    return status, out + err


def write_file(node, name, text):
    "Write text to the file name on node."
    node.cmd_raises("cat > %s << 'EOF'\n%sEOF" % (name, text))


def running(node, daemon):
    "The running configuration of daemon on node."
    return node.vtysh_cmd("show running-config %s" % daemon)


def mgmtd_holds_sid(node, prefix):
    "Whether mgmtd's running configuration holds the static SID prefix."
    return SID_LINE % prefix in node.vtysh_cmd("show running-config")


def daemon_log(node, daemon):
    "The log of daemon on node."
    with open(os.path.join(node.gearlogdir, "%s.log" % daemon)) as f:
        return f.read()


def logged(node, daemon, line):
    "How often daemon on node logged the command line, in any node."
    pattern = r"@[^#\n]*# %s$" % re.escape(line)
    return len(re.findall(pattern, daemon_log(node, daemon), re.MULTILINE))


def interactive(node):
    "A vtysh on node that reads its commands from a pipe."
    return node.popen(
        ["vtysh"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
    )


def send_and_wait(node, p, line, daemon):
    "Write line to the vtysh p and wait until daemon logged it."
    before = logged(node, daemon, line)
    p.stdin.write(line + "\n")
    p.stdin.flush()
    ok, _ = run_and_expect(
        lambda: logged(node, daemon, line) != before, True, count=30, wait=1
    )
    assert ok, "%s never took the line '%s'" % (daemon, line)


def restart_ospfd(node):
    "ospfd running again, without its configuration."
    node.net.killRouterDaemons(["ospfd"])
    node.net.startRouterDaemons(["ospfd"], replay_config=False)


def ends_configuration(out, daemon, line):
    "Whether out says that daemon's loss ended the configuration at line."
    return "%s went away, the configuration ends at: %s" % (daemon, line) in out


def test_recipient_lost_inside_configuration(tgen):
    """A daemon restarted inside a configuration session is not the daemon
    the session configured: the configuration ends at its next line,
    names it, and no later line of the session applies."""
    r1 = tgen.gears["r1"]
    p = interactive(r1)
    send_and_wait(r1, p, "configure", "ospfd")
    restart_ospfd(r1)

    out, _ = p.communicate(
        "router ospf\nospf router-id 10.0.0.9\nevpn mh mac-holdtime 1400\nend\n",
        timeout=60,
    )

    assert "evpn mh mac-holdtime 1400" not in running(r1, "zebra"), (
        "a line after the loss of ospfd was applied:\n" + out
    )
    assert "router ospf" not in running(r1, "ospfd"), (
        "a line reached the restarted ospfd outside its node:\n" + out
    )
    assert ends_configuration(out, "ospfd", "router ospf"), out


def test_lost_at_node_line(tgen):
    """A daemon lost while a line that enters a node is delivered ends the
    configuration: the daemon that entered the node goes out with it, a
    later line meant for the default VRF reaches nobody."""
    r1 = tgen.gears["r1"]
    p = interactive(r1)
    try:
        send_and_wait(r1, p, "configure", "ospfd")
        r1.net.killRouterDaemons(["ospfd"])
        out, _ = p.communicate(
            "vrf red\nevpn mh mac-holdtime 1510\n" + sid_text(sid(11)) + "end\n",
            timeout=60,
        )
    finally:
        r1.net.startRouterDaemons(["ospfd"], replay_config=False)

    assert not mgmtd_holds_sid(r1, sid(11)), (
        "a line after the loss of ospfd reached mgmtd:\n" + out
    )
    assert "evpn mh mac-holdtime 1510" not in running(r1, "zebra"), out
    assert ends_configuration(out, "ospfd", "vrf red"), out


def test_lost_at_start_marker(tgen):
    """A daemon lost between the configure of a file and its start marker
    ends the configuration at the marker: no line of the file goes out,
    neither to the daemons that are left nor outside the configuration.
    mgmtd took its share as a load request before the daemons' lines, the
    loss does not undo it. vtysh runs under gdb and stops before it sends the start marker of the
    file in /tmp, until ospfd, which took the configure, is gone."""
    r1 = tgen.gears["r1"]
    write_file(
        r1,
        "/tmp/marker.conf",
        "evpn mh mac-holdtime 1570\n" + sid_text(sid(13)),
    )
    source = os.path.join(CWD, "../../../vtysh/vtysh_config.c")
    with open(source) as f:
        marker = [
            n for n, text in enumerate(f, 1) if '"XFRR_start_configuration"' in text
        ]
    assert len(marker) == 1, "the start marker of the file reader: %s" % marker
    stopped, go = "/tmp/marker.stopped", "/tmp/marker.go"
    r1.cmd_raises("rm -f %s %s" % (stopped, go))
    zebra_before = logged(r1, "zebra", "evpn mh mac-holdtime 1570")

    p = r1.popen(
        [
            "gdb",
            "-q",
            "-batch",
            # a write to the lost daemon: vtysh ignores SIGPIPE, gdb would stop
            "-ex",
            "handle SIGPIPE nostop noprint pass",
            "-ex",
            # vtysh reads its own vtysh.conf through the same reader first
            "break vtysh_config.c:%d if path[1] == 't'" % marker[0],
            "-ex",
            "run",
            "-ex",
            "shell touch %s; until [ -e %s ]; do sleep 0.2; done" % (stopped, go),
            "-ex",
            "continue",
            "-ex",
            "print $_exitcode",
            "--args",
            "vtysh",
            "--no-fork",
            "-f",
            "/tmp/marker.conf",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
    )
    try:
        ok, _ = run_and_expect(
            lambda: r1.cmd("test -e %s && echo yes" % stopped).strip(),
            "yes",
            count=60,
            wait=1,
        )
        if ok:
            r1.net.killRouterDaemons(["ospfd"])
        r1.cmd_raises("touch %s" % go)
        out, _ = p.communicate(timeout=60)
    finally:
        if p.poll() is None:
            p.kill()
        r1.net.startRouterDaemons(["ospfd"], replay_config=False)

    assert ok, "vtysh never stopped before the start marker:\n" + out
    status = re.search(r"^\$1 = (\d+)$", out, re.MULTILINE)
    assert status and status.group(1) != "0", out
    assert ends_configuration(out, "ospfd", "XFRR_start_configuration"), out
    assert logged(r1, "zebra", "evpn mh mac-holdtime 1570") == zebra_before, (
        "a line of the file reached zebra after the configuration ended:\n" + out
    )
    assert mgmtd_holds_sid(r1, sid(13)), out


def test_absent_daemon(tgen):
    """A daemon that does not run when a configuration begins is skipped
    and named, the file's other lines apply. A command only that daemon
    takes fails, also when -d leaves the daemon out; a dry run of
    commands reaches the configuration node."""
    r1 = tgen.gears["r1"]
    write_file(
        r1,
        "/tmp/ospf6.conf",
        "router ospf6\n ospf6 router-id 10.0.0.1\nexit\nevpn mh mac-holdtime 1550\n",
    )

    for args in ("--no-fork", ""):
        status, out = vtysh(r1, "%s -f /tmp/ospf6.conf" % args)
        assert status == 0, "%s: a line of a daemon not running failed:\n%s" % (
            args,
            out,
        )
        assert "evpn mh mac-holdtime 1550" in running(r1, "zebra"), args + out
        if args:
            assert "ospf6d is not running" in out, out

    status, out = vtysh(r1, "-c configure -c 'router ospf6'")
    assert status != 0, out
    assert "ospf6d is not running" in out, out

    status, out = vtysh(r1, "-d zebra -c configure -c 'router ospf'")
    assert status != 0, out
    assert "ospfd is not running" in out, out

    status, out = vtysh(r1, "-C -c configure -c 'interface lo'")
    assert status == 0, out
    assert "is not running" not in out, out


def source_line(name, text, after=None):
    "The line number of the one line of vtysh/name that holds text."
    with open(os.path.join(CWD, "../../../vtysh", name)) as f:
        lines = list(enumerate(f, 1))
    if after is not None:
        start = [n for n, line in lines if after in line]
        assert len(start) == 1, "%s: %s" % (after, start)
        lines = [(n, line) for n, line in lines if n > start[0]][:5]
    found = [n for n, line in lines if text in line]
    assert len(found) >= 1, "%s: %s" % (text, found)
    return found[0]


def gdb_vtysh(node, breaks, args):
    """vtysh args on node under gdb: at each breakpoint of breaks it waits
    for the test (stopped_go() of its index)."""
    cmd = ["gdb", "-q", "-batch", "-ex", "handle SIGPIPE nostop noprint pass"]
    for i, where in enumerate(breaks):
        cmd += ["-ex", "break %s" % where]
    cmd += ["-ex", "run"]
    for i in range(len(breaks)):
        cmd += [
            "-ex",
            "shell touch /tmp/gdb.stopped%d; until [ -e /tmp/gdb.go%d ]; do sleep 0.2; done"
            % (i, i),
            "-ex",
            "continue",
        ]
    cmd += ["-ex", "print $_exitcode", "--args", "vtysh"] + args
    node.cmd_raises("rm -f /tmp/gdb.stopped* /tmp/gdb.go*")
    return node.popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8"
    )


def stopped_at(node, i):
    "Whether the vtysh under gdb stopped at its breakpoint i."
    ok, _ = run_and_expect(
        lambda: node.cmd("test -e /tmp/gdb.stopped%d && echo yes" % i).strip(),
        "yes",
        count=60,
        wait=1,
    )
    return ok


def go_on(node, i):
    "Let the vtysh under gdb go on from its breakpoint i."
    node.cmd_raises("touch /tmp/gdb.go%d" % i)


ABANDON = "closed in a load of configuration, the load ends here"


def test_lost_in_copy_releases_the_load(tgen):
    """A daemon lost at the configure of a copy, after the others got the
    load's first marker: the load stops, names the daemon, and the shell
    that lives on leaves no daemon holding the load (ospfd sends no Hello
    while it holds one). vtysh runs under gdb: it stops before the
    configure of the copy, staticd is killed, and it stops again when the
    copy returned to the shell."""
    r1 = tgen.gears["r1"]
    write_file(r1, "/tmp/copy.conf", "evpn mh mac-holdtime 1580\n")
    back = source_line(
        "vtysh.c", 'vtysh_execute_no_pager("enable")', "vtysh_apply_config(fname"
    )
    abandoned = daemon_log(r1, "ospfd").count(ABANDON)

    p = gdb_vtysh(
        r1,
        [
            # "configure terminal" of the copy, not the bare "configure"
            # of vtysh.conf read before vtysh connects to the daemons
            "vtysh_execute_no_pager if line[0] == 'c' && line[9] == ' '"
            " && line[10] == 't' && vtysh_client[1].fd > 2",
            "vtysh.c:%d" % back,
        ],
        ["-c", "copy /tmp/copy.conf running-config"],
    )
    try:
        ok = stopped_at(r1, 0)
        if ok:
            r1.net.killRouterDaemons(["staticd"])
        go_on(r1, 0)
        back_ok = stopped_at(r1, 1)
        held = daemon_log(r1, "ospfd").count(ABANDON) == abandoned
        go_on(r1, 1)
        out, _ = p.communicate(timeout=60)
    finally:
        if p.poll() is None:
            p.kill()
        r1.net.startRouterDaemons(["staticd"], replay_config=False)

    assert ok and back_ok, "vtysh never stopped at its breakpoints:\n" + out
    assert ends_configuration(out, "staticd", "configure terminal"), out
    assert not held, "ospfd still holds the load after the copy stopped:\n" + out
    assert "evpn mh mac-holdtime 1580" not in running(r1, "zebra"), out


def test_stop_in_do_show(tgen):
    """A daemon lost during a show run with do inside a configuration stops
    the configuration: the show fails and vtysh takes no configuration
    line after it, although do puts the configuration node back."""
    r1 = tgen.gears["r1"]
    p = interactive(r1)
    try:
        send_and_wait(r1, p, "configure", "ospfd")
        r1.net.killRouterDaemons(["ospfd"])
        out, _ = p.communicate(
            "do show memory\nevpn mh mac-holdtime 1590\nend\n", timeout=60
        )
    finally:
        r1.net.startRouterDaemons(["ospfd"], replay_config=False)

    assert "ospfd went away" in out, out
    assert "evpn mh mac-holdtime 1590" not in running(r1, "zebra"), (
        "a configuration line was taken after the stop:\n" + out
    )


def test_parent_line_in_each_daemons_node(tgen):
    """vtysh writes no exit of its own: a line that matches in a parent
    node goes as it is, and each daemon resolves it from its own node. A
    line only zebra takes leaves mgmtd in vrf red; the static SID block
    after it, with no exit in the file, starts with a line of the top
    level, which mgmtd takes from vrf red by its parents."""
    r1 = tgen.gears["r1"]
    for args, number in (("", 20), ("--no-fork", 21)):
        write_file(
            r1,
            "/tmp/parent.conf",
            "vrf red\nevpn mh mac-holdtime 1500\n"
            + "\n".join(sid_header() + [SID_LINE % sid(number)])
            + "\n",
        )
        exits = logged(r1, "mgmtd", "exit")
        status, out = vtysh(r1, "%s -f /tmp/parent.conf" % args)
        assert status == 0, out
        assert logged(r1, "mgmtd", "exit") == exits, (
            "vtysh wrote an exit to mgmtd:\n" + out
        )
        assert "evpn mh mac-holdtime 1500" in running(r1, "zebra"), out
        assert mgmtd_holds_sid(r1, sid(number)), "%s:\n%s" % (args, out)
        assert sid_appears(r1, sid(number)), "%s: staticd never applied it" % args


def test_abbreviated_exit_ends_the_read(tgen):
    """An exit at the top level ends the read of a file also when it is
    abbreviated: the lines behind it are not read, and the load fails."""
    r1 = tgen.gears["r1"]
    write_file(
        r1,
        "/tmp/exi.conf",
        "evpn mh mac-holdtime 1595\nexi\nevpn mh mac-holdtime 1596\n",
    )
    status, out = vtysh(r1, "--no-fork -f /tmp/exi.conf")
    assert status != 0, out
    assert "ends the read, the lines behind it are not read" in out, out
    assert "evpn mh mac-holdtime 1596" not in running(r1, "zebra"), out


def test_input_read_once(tgen):
    """vtysh reads a file once, before it forks a vtysh per daemon: every
    daemon gets all of it, also when the file is a pipe."""
    r1 = tgen.gears["r1"]
    write_file(
        r1,
        "/tmp/once.conf",
        "evpn mh mac-holdtime 1600\n" + sid_text(sid(3)),
    )
    status, out, err = r1.net.cmd_status(
        "cat /tmp/once.conf | timeout 60 vtysh -f /dev/stdin", warn=False
    )
    assert status == 0, out + err

    assert "evpn mh mac-holdtime 1600" in running(r1, "zebra"), out + err
    assert mgmtd_holds_sid(r1, sid(3)), (
        "mgmtd did not get its lines from the pipe:\n" + out + err
    )


def test_deliver_not_mgmtd(tgen):
    """--deliver-not-mgmtd sends no line to mgmtd and every other line to
    its daemons, with -f, -c and -b. Without it mgmtd gets its lines. It
    cannot go with -d mgmtd."""
    r1 = tgen.gears["r1"]
    frr_conf = r1.cmd_raises("cat /etc/frr/frr.conf")
    sid_args = " ".join("-c '%s'" % line for line in sid_header() + [SID_LINE])
    cases = (
        ("-f /tmp/nm.conf", 1700, 50),
        ("-c configure -c 'evpn mh mac-holdtime %d' " + sid_args, 1800, 52),
        ("-b", 1900, 54),
    )
    try:
        for option, holdtime in (("--deliver-not-mgmtd", 0), ("", 100)):
            for args, base, number in cases:
                holdtime_line = "evpn mh mac-holdtime %d" % (base + holdtime)
                prefix = sid(number + (1 if holdtime else 0))
                text = "%s\n%s" % (holdtime_line, sid_text(prefix))
                write_file(r1, "/tmp/nm.conf", text)
                write_file(r1, "/etc/frr/frr.conf", text)
                if "%d" in args:
                    args = args % (base + holdtime, prefix)
                status, out = vtysh(r1, "%s %s" % (option, args))
                assert status == 0, "%s %s:\n%s" % (option, args, out)
                assert holdtime_line in running(r1, "zebra"), "%s %s:\n%s" % (
                    option,
                    args,
                    out,
                )
                assert mgmtd_holds_sid(r1, prefix) == (not option), "%s %s:\n%s" % (
                    option,
                    args,
                    out,
                )
    finally:
        write_file(r1, "/etc/frr/frr.conf", frr_conf + "\n")

    status, out = vtysh(r1, "-d mgmtd --deliver-not-mgmtd -c 'show version'")
    assert status != 0, out
    assert "--deliver-not-mgmtd" in out, out


def test_deliver_not_mgmtd_no_marker(tgen):
    """With --deliver-not-mgmtd a load read by one vtysh sends mgmtd no
    marker either: a file of zebra's lines loads."""
    r1 = tgen.gears["r1"]
    write_file(r1, "/tmp/nm.conf", "evpn mh mac-holdtime 1540\n")
    before = daemon_log(r1, "mgmtd").count("@# XFRR_")

    status, out = vtysh(r1, "--deliver-not-mgmtd --no-fork -f /tmp/nm.conf")
    assert status == 0, out
    assert "evpn mh mac-holdtime 1540" in running(r1, "zebra"), out
    assert daemon_log(r1, "mgmtd").count("@# XFRR_") == before, (
        "mgmtd got a marker of a load that leaves it out:\n" + out
    )


def test_save_refused_when_daemons_left_out(tgen):
    """A vtysh that leaves daemons out (--deliver-not-mgmtd, -d) or reaches
    none (-C) shows what it reaches but does not save it: -w, write
    memory, write file and copy running-config startup-config are refused
    and the startup file and its backup stay as they were."""
    r1 = tgen.gears["r1"]
    files = "/etc/frr/frr.conf /etc/frr/frr.conf.sav"
    saves = (
        "-w",
        "-c 'write memory'",
        "-c 'write file'",
        "-c 'copy running-config startup-config'",
    )
    for option in ("--deliver-not-mgmtd", "-d zebra", "-C"):
        for save in saves:
            if save == "-w" and option == "-C":
                continue
            before = r1.cmd("md5sum %s 2>&1" % files)
            status, out = vtysh(r1, "%s %s" % (option, save))
            assert status != 0, "%s %s saved:\n%s" % (option, save, out)
            assert "Not saved: this vtysh leaves daemons out" in out, "%s %s:\n%s" % (
                option,
                save,
                out,
            )
            assert (
                r1.cmd("md5sum %s 2>&1" % files) == before
            ), "%s %s touched the startup file:\n%s" % (option, save, out)


def test_deliver_not_mgmtd_no_connection(tgen):
    """--deliver-not-mgmtd opens no connection to mgmtd: a show collected
    over the daemons leaves it out whole, and its JSON stays valid."""
    r1 = tgen.gears["r1"]
    status, out, err = r1.net.cmd_status(
        "timeout 60 vtysh --deliver-not-mgmtd -c 'show memory json'", warn=False
    )
    assert status == 0, out + err
    shown = json.loads(out)
    assert "zebra" in shown, out
    assert "mgmtd" not in shown, out

    status, out = vtysh(r1, "--deliver-not-mgmtd -c 'show memory'")
    assert status == 0, out
    assert "statistics for zebra" in out, out
    assert "statistics for mgmtd" not in out, out


def test_mdcli_refused_without_mgmtd(tgen):
    """The MD-CLI talks to mgmtd alone: a vtysh that leaves mgmtd out
    (--deliver-not-mgmtd, -d of another daemon, a dry run) refuses its
    lines before it connects."""
    r1 = tgen.gears["r1"]
    lines = "-c '/!md-cli' -c 'edit-config exclusive' -c 'quit-config'"
    for args in ("--deliver-not-mgmtd", "-d zebra", "-C"):
        before = daemon_log(r1, "mgmtd").count("@# ")
        status, out = vtysh(r1, "%s %s" % (args, lines))
        assert status != 0, "%s: the MD-CLI ran:\n%s" % (args, out)
        assert "The MD-CLI needs mgmtd, which this vtysh leaves out" in out, args + out
        assert (
            daemon_log(r1, "mgmtd").count("@# ") == before
        ), "%s: mgmtd got a line:\n%s" % (args, out)
