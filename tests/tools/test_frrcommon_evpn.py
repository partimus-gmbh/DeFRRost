# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
How tools/frrcommon.sh stops a zebra with single-active Ethernet segments: the
file of zebra closes their ports, once zebra is gone. And how it stops the other
daemons, one that hangs too. The daemons and tc are stand-ins.
"""

import fcntl
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "..", "tools", "frrcommon.sh.in")
INIT = os.path.join(HERE, "..", "..", "tools", "frrinit.sh.in")
INIT_STOP = "bash ./frrinit.sh stop"

# the file of zebra, for one port
CLOSING = """# zebra: closes the ports of single-active Ethernet segments
%s# port 7 bond1
qdisc add dev bond1 clsact
filter replace dev bond1 ingress chain 0 protocol 802.1Q pref 18 handle 0x60030001 flower action drop
filter replace dev bond1 ingress chain 0 protocol all pref 19 handle 0x60030001 flower action drop
filter replace dev bond1 egress chain 0 protocol 802.1Q pref 18 handle 0x60030001 flower action drop
filter replace dev bond1 egress chain 0 protocol all pref 19 handle 0x60030001 flower action drop
filter del dev bond1 ingress chain 0 protocol 802.1Q pref 17
filter del dev bond1 egress chain 0 protocol 802.1Q pref 17
# end
"""

# without it the file is not whole
END = "# end\n"

# what the kernel shows of a hook, by preference
ROWS = {
    17: "filter protocol 802.1Q pref 17 flower chain 0 handle 0x10a",
    18: "filter protocol 802.1Q pref 18 flower chain 0 handle 0x60030001",
    19: "filter protocol all pref 19 flower chain 0 handle 0x60030001",
}
OPEN = (17, 18, 19)
CLOSED = (18, 19)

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
    "A directory as FRR's run directory, with processes that stand in for daemons."

    def __init__(self, path):
        self.path = path
        # the last one that was started, and all
        self.process = None
        self.processes = []
        (path / "daemons").write_text("bgpd=yes\n")
        (path / "bin").mkdir()
        self.links = {"lo": 1}
        self.put_tc()
        self.put_ip()
        with open(SCRIPT) as script:
            text = script.read()
        for name in ("e_frr_sysconfdir", "e_frr_runstatedir"):
            text = text.replace("@%s@" % name, str(path))
        text = text.replace("@e_sbindir@", str(path / "bin"))
        text = text.replace("@e_vtysh_bin@", str(path / "bin" / "vtysh"))
        text = text.replace("@MGMT_ALWAYS_STARTED@", "")
        text = text.replace("PATH=/bin:", "PATH=%s/bin:/bin:" % path)
        text = text.replace("/sys/class/net", "%s/net" % path)
        text = text.replace("/proc/$pid/status", "%s/status" % path)
        self.put_link("bond1", 7)
        (path / "frrcommon.sh").write_text(LOGS + text)
        with open(INIT) as script:
            (path / "frrinit.sh").write_text(script.read())

    def put_tool(self, name, text):
        tool = self.path / "bin" / name
        tool.write_text("#!/bin/bash\ncd %s\n%s" % (self.path, text))
        tool.chmod(0o755)

    def common(self, old, new):
        "The script with another text at one place"
        script = self.path / "frrcommon.sh"
        text = script.read_text()
        assert old in text
        script.write_text(text.replace(old, new))

    def short_waits(self):
        "Nobody waits for long until another script has done its work"
        script = self.path / "frrcommon.sh"
        text = re.sub("(?m)^(LOCK_WAIT_[A-Z]*)=[0-9]*", r"\1=1", script.read_text())
        script.write_text(text)

    def put_dump(self):
        "What the kernel says of all devices. One on top of another has that one in it."
        (self.path / "links").write_text(
            "".join(
                "%d: %s%s: <BROADCAST,UP> mtu 1500 \\    link/ether 02:00:00:00:00:01\n"
                % (ifindex, name, "@if5" if ifindex > 9 else "")
                for name, ifindex in self.links.items()
            )
        )

    def rename_link(self, name, to):
        (self.path / "net" / name).rename(self.path / "net" / to)
        self.links[to] = self.links.pop(name)
        self.put_dump()

    def end_link(self, name):
        shutil.rmtree(self.path / "net" / name)
        del self.links[name]
        self.put_dump()

    def put_link(self, name, ifindex, members=()):
        self.links[name] = ifindex
        self.put_dump()
        link = self.path / "net" / name
        link.mkdir(parents=True)
        (link / "ifindex").write_text("%d\n" % ifindex)
        (link / "flags").write_text("0x1003\n")
        if members:
            (link / "bonding").mkdir()
            (link / "bonding" / "slaves").write_text(" ".join(members) + "\n")

    def put_tc(self, *batches):
        """
        What each batch leaves in the kernel at the ingress and at the egress of the port, the
        last one again and again. Of a batch it writes down the call, what it was given, and
        whether zebra was gone.
        """
        for hook in ("ingress", "egress"):
            self.kernel_has(hook, OPEN)
        batches = batches or ((CLOSED, CLOSED),)
        for number, leaves in enumerate(batches):
            for hook, rows in zip(("ingress", "egress"), leaves):
                self.kernel_has("%d.%s" % (number, hook), rows)
        self.put_tool(
            "tc",
            'if [ "$1 $2 $3" = "filter show dev" ]; then echo "$5" >> dumps.log; cat "rows.$5"; exit; fi\n'
            'kill -0 "$(cat started)" 2> /dev/null && echo alive >> tc.log\n'
            'echo "$1 $2" >> tc.log\n'
            'cat -- "$3" > batch\n'
            "[ -e meanwhile ] && . ./meanwhile && rm meanwhile\n"
            "n=$(cat batches 2> /dev/null || echo 0)\n"
            "cp rows.$n.ingress rows.ingress\n"
            "cp rows.$n.egress rows.egress\n"
            "[ $n -lt %d ] && echo $((n + 1)) > batches\n"
            "exit 1\n" % (len(batches) - 1),
        )

    def kernel_has(self, name, rows):
        text = "".join(
            "%s\n  action order 1: gact action drop\n" % ROWS[row] for row in rows
        )
        (self.path / ("rows.%s" % name)).write_text(text)

    def put_ip(self, works=True, dumps="cat links; exit", refuses=""):
        """
        It writes down what it was called with, but for the dumps. A link that it sets down
        is down, unless refuses says otherwise.
        """
        down = 'for link in net/*; do [ "$link" = "net/$4" ] && echo 0x1002 > "$link/flags"; done\n'
        self.put_tool(
            "ip",
            'if [ "$*" = "-o link" ]; then %s; fi\n' % dumps + 'echo "$@" >> ip.log\n'
            '[ "$1 $2 $5" = "link set down" ] || exit 0\n%s\n%s'
            % (refuses, down if works else "exit 2\n"),
        )

    def start(self, name, does, locks=True, collected=True):
        """
        It locks its pidfile as a daemon does, but for locks=False: then the file is an old one,
        and its number has gone to this process. collected=False: nobody asks how it ended.
        """
        ready = self.path / "ready"
        ready.unlink(missing_ok=True)
        self.put_tool(name.partition("-")[0], "exit 1")
        pidfile = os.open(self.path / ("%s.pid" % name), os.O_RDWR | os.O_CREAT, 0o644)

        def begin():
            # a shell sets no trap for a signal that was ignored when it began
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            if locks:
                fcntl.lockf(pidfile, fcntl.LOCK_EX | fcntl.LOCK_NB)

        self.process = subprocess.Popen(
            ["bash", "-c", "%s; touch ready; while :; do sleep .1; done" % does],
            cwd=self.path,
            preexec_fn=begin,
            pass_fds=(pidfile,),
        )
        os.close(pidfile)
        self.processes.append(self.process)
        if collected:
            threading.Thread(target=self.process.wait, daemon=True).start()
        while not ready.exists():
            time.sleep(0.01)
        for path in ("started", "%s.pid" % name):
            (self.path / path).write_text("%d\n" % self.process.pid)

    def kill(self):
        self.process.kill()
        self.process.wait()

    def put_grep(self):
        """
        The daemon that was started last is gone right behind a look of the script at who holds
        its pidfile: the one whose number is in the file ends-in, the next one is 1.
        """
        self.put_tool(
            "grep",
            '/bin/grep "$@"\n'
            "found=$?\n"
            '[ -e ends-in ] && case "$*" in *"WRITE +$(cat started) "*)\n'
            "\tleft=$(($(cat ends-in) - 1))\n"
            "\techo $left > ends-in\n"
            "\t[ $left -gt 0 ] || {\n"
            '\t\trm ends-in; kill -KILL "$(cat started)"\n'
            '\t\twhile kill -0 "$(cat started)" 2> /dev/null; do sleep .01; done\n'
            "\t} ;;\nesac\n"
            "exit $found\n",
        )

    def began(self):
        "When the process began, as the kernel counts it"
        with open("/proc/%d/stat" % self.process.pid) as stat:
            return int(stat.read().rpartition(")")[2].split()[19])

    def port_open(self, began=None):
        "The file of a zebra with the number of the process, that began then. False: it has no time"
        began = self.began() if began is None else began
        process = "# process %d %d\n" % (self.process.pid, began) if began else ""
        (self.path / "evpn-closed.tc").write_text(CLOSING % process)

    def stop(self, *args):
        "The exit code of the script, what it said, and how long it took."
        return self.script('daemon_stop "$@"', *args)

    def script(self, words, *args, env=None):
        begin = time.monotonic()
        done = subprocess.run(
            ["bash", "-c", ". ./frrcommon.sh; " + words, "bash"] + list(args),
            cwd=self.path,
            env={"PATH": os.environ["PATH"], "FRR_NO_ROOT": "yes", **(env or {})},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
            check=False,
        )
        return done.returncode, done.stdout.decode(), time.monotonic() - begin

    def calls(self, tool):
        log = self.path / ("%s.log" % tool)
        return log.read_text().splitlines() if log.exists() else []

    def tc_calls(self):
        return self.calls("tc")

    def tc_ports(self):
        "The devices that the last batch has commands for"
        batch = (self.path / "batch").read_text().splitlines()
        return {line.split()[3] for line in batch if not line.startswith("#")}

    def lives(self):
        return self.process.poll() is None


@pytest.fixture
def daemon(tmp_path):
    one = Daemon(tmp_path)
    yield one
    for process in one.processes:
        process.kill()
        process.wait()


def closed_once(daemon):
    return (
        daemon.tc_calls() == ["-force -batch"]
        and daemon.tc_ports() == {"bond1"}
        and (daemon.path / "evpn-closed.tc").exists()
    )


def closed_once_beside(daemon):
    "The same, and a process with the number that zebra had lives."
    return daemon.tc_calls() == ["alive", "-force -batch"] and daemon.tc_ports() == {
        "bond1"
    }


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


@pytest.mark.parametrize("dumps", [True, False], ids=["dumps", "hangs"])
def test_a_core_is_collected(daemon, dumps):
    """
    No thread of a zebra whose core is written runs any more: the ports close beside it, and
    the core gets its time. One that hangs in front of that is killed.
    """
    (daemon.path / "daemons").write_text("bgpd=yes\nFRR_COLLECT_CORE=1\n")
    (daemon.path / "status").write_text("Name:\tzebra\nCoreDumping:\t%d\n" % dumps)
    daemon.start("zebra", "trap 'sleep 4; touch core; exit 0' ABRT")
    daemon.port_open()
    code, said, seconds = daemon.stop("zebra")
    batch = "-force -batch"
    assert (daemon.path / "core").exists() == dumps
    assert daemon.tc_calls() == (["alive", batch] if dumps else [batch])
    assert ("killing it" in said) != dumps
    assert "they are closed now" in said
    assert code == 0
    assert seconds >= 4 if dumps else seconds < 4


def dead_with_an_open_port(daemon):
    daemon.start("zebra", STANDS)
    daemon.port_open()
    daemon.kill()


LINKS_DOWN = [
    "link property add dev bond1 altname frr-held-7",
    "link set dev bond1 down",
]


def test_the_second_batch_closes(daemon):
    daemon.put_tc((CLOSED, OPEN), (CLOSED, CLOSED))
    dead_with_an_open_port(daemon)
    _, said, _ = daemon.stop("zebra")
    assert len(daemon.tc_calls()) == 2
    assert daemon.calls("ip") == []
    assert "they are closed now" in said


@pytest.mark.parametrize(
    "leaves",
    [(OPEN, CLOSED), (CLOSED, OPEN), ((18,), CLOSED), (CLOSED, (19,)), ((), ())],
    ids=["accept-in", "accept-out", "no-drop-in", "no-drop-out", "nothing"],
)
def test_tc_does_not_close(daemon, leaves):
    "The links of the port go down, with the mark by which the next zebra sets them up."
    daemon.put_tc(leaves)
    dead_with_an_open_port(daemon)
    code, said, _ = daemon.stop("zebra", "--reallyall")
    assert "they are closed now" not in said
    assert daemon.calls("ip") == LINKS_DOWN
    assert "links of port bond1 are down" in said
    # as with each zebra that is found dead
    assert code == 1


def test_the_kernel_is_asked_once_for_each_hook(daemon):
    "Not once for each filter: a node can have many ports."
    dead_with_an_open_port(daemon)
    daemon.stop("zebra")
    assert sorted(daemon.calls("dumps")) == ["egress", "ingress"]


HANGS = "trap '' TERM\necho hangs >> hangs.log\nwhile :; do sleep 1; done\n"


def test_tc_hangs(daemon):
    "It is ended, and there is time left for the links."
    daemon.put_tool("tc", HANGS)
    dead_with_an_open_port(daemon)
    code, said, seconds = daemon.stop("zebra")
    assert daemon.calls("ip") == LINKS_DOWN
    assert "links of port bond1 are down" in said
    assert code == 1
    assert seconds < 9


@pytest.mark.parametrize("what", ["dump", "links"])
def test_ip_hangs(daemon, what):
    "The work ends all the same, and nobody says that the ports are closed."
    daemon.put_tc((OPEN, OPEN))
    if what == "links":
        for name, ifindex in (("bond2", 12), ("bond3", 13)):
            daemon.put_link(name, ifindex)
        daemon.put_tool(
            "ip", 'if [ "$*" = "-o link" ]; then cat links; exit; fi\n' + HANGS
        )
    else:
        daemon.put_tool("ip", HANGS)
    dead_with_an_open_port(daemon)
    closing = daemon.path / "evpn-closed.tc"
    text = closing.read_text().replace(END, "")
    if what == "links":
        closing.write_text(
            text + "".join(port_text("bond%d" % n, 10 + n) for n in (2, 3)) + END
        )
    code, said, seconds = daemon.stop("zebra")
    assert "may still be OPEN" in said
    assert "they are closed now" not in said
    assert code == 3
    assert seconds < 16


def test_a_port_without_commands(daemon):
    "What the file does not say is not done."
    dead_with_an_open_port(daemon)
    closing = daemon.path / "evpn-closed.tc"
    lines = closing.read_text().splitlines()
    closing.write_text(
        "".join("%s\n" % line for line in lines if not line.startswith("filter"))
    )
    code, said, _ = daemon.stop("zebra")
    assert "they are closed now" not in said
    assert daemon.calls("ip") == LINKS_DOWN
    assert code == 3


def port_text(name, ifindex):
    "What the file has for one port"
    port = CLOSING.partition("%s")[2].replace(END, "")
    return port.replace("bond1", name).replace("port 7 ", "port %d " % ifindex)


@pytest.mark.parametrize("behind", ["a command", "half of one", "the first port"])
def test_a_file_that_is_cut(daemon, behind):
    """
    Nobody knows what is missing. The commands that are there close nothing for sure: the
    links of each port go down, and the stop does not count as done.
    """
    daemon.put_link("bond2", 12)
    dead_with_an_open_port(daemon)
    closing = daemon.path / "evpn-closed.tc"
    text = closing.read_text().replace(END, "")
    if behind == "a command":
        text = text[: text.index("filter replace dev bond1 egress")]
    elif behind == "half of one":
        text = text[: -len("7\n")]
    closing.write_text(text)
    code, said, _ = daemon.stop("zebra")
    assert daemon.tc_calls() == []
    assert daemon.calls("ip") == LINKS_DOWN
    assert "is not whole" in said
    assert "may still be OPEN" in said
    assert code == 3


@pytest.mark.parametrize(
    "line", [line for line in CLOSING.splitlines() if line.startswith("filter")]
)
def test_a_port_without_one_of_its_commands(daemon, line):
    dead_with_an_open_port(daemon)
    closing = daemon.path / "evpn-closed.tc"
    closing.write_text(closing.read_text().replace(line + "\n", ""))
    code, said, _ = daemon.stop("zebra")
    assert daemon.calls("ip") == LINKS_DOWN
    assert "they are closed now" not in said
    assert code == 3


def test_a_link_goes_down_when_it_is_asked_again(daemon):
    daemon.put_tc((OPEN, OPEN))
    daemon.put_ip(refuses="[ -e refused ] || { touch refused; exit 2; }")
    dead_with_an_open_port(daemon)
    code, said, _ = daemon.stop("zebra")
    assert daemon.calls("ip") == LINKS_DOWN * 2
    assert "links of port bond1 are down" in said
    assert "may still be OPEN" not in said
    assert code == 1


def test_the_members_of_a_bond_go_down(daemon):
    daemon.put_tc((OPEN, OPEN))
    (daemon.path / "net" / "bond1" / "bonding").mkdir()
    (daemon.path / "net" / "bond1" / "bonding" / "slaves").write_text("eth1 eth2\n")
    daemon.put_link("eth1", 11)
    daemon.put_link("eth2", 12)
    # somebody has set this one down, and it stays down when the hold is over
    (daemon.path / "net" / "eth2" / "flags").write_text("0x1002\n")
    dead_with_an_open_port(daemon)
    daemon.stop("zebra", "--reallyall")
    assert daemon.calls("ip") == [
        "link property add dev eth1 altname frr-held-11",
        "link set dev eth1 down",
    ]


@pytest.mark.parametrize("how", ["dead", "stands"])
def test_a_port_that_stays_open_is_told(daemon, how):
    daemon.put_tc((OPEN, OPEN))
    daemon.put_ip(works=False)
    daemon.start("zebra", STANDS)
    daemon.port_open()
    if how == "dead":
        daemon.kill()
    code, said, _ = daemon.stop("zebra")
    assert "they are closed now" not in said
    assert "port bond1 of a single-active Ethernet segment may still be OPEN" in said
    assert code == 3


@pytest.mark.parametrize("closes", [True, False], ids=["closed", "open"])
@pytest.mark.parametrize("told", ["$?", "${still_running:-0}"], ids=["status", "word"])
def test_the_stop_of_all_fails_with_an_open_port(daemon, closes, told):
    "And only then: the status of the function and the word of it say the same."
    if closes:
        daemon.start("zebra", CLOSES)
        daemon.port_open()
    else:
        daemon.put_tc((OPEN, OPEN))
        daemon.put_ip(works=False)
        dead_with_an_open_port(daemon)
    assert stop_all(daemon, told) == (0 if closes else 1)


# bgpd has its sessions until it gets its signal: it writes down which ports were closed by then
SEES = "trap 'cat tc.log ip.log > seen 2> /dev/null; date +%s.%N > ended; exit 0' INT"


def seen_by_bgpd(daemon):
    return (daemon.path / "seen").read_text().splitlines()


def test_zebra_is_dead_when_all_are_stopped(daemon):
    "Another node opens its port soon behind the sessions of bgpd: this one is closed before."
    (daemon.path / "meanwhile").write_text("sleep 1; echo ends >> tc.log\n")
    daemon.start("bgpd", SEES)
    dead_with_an_open_port(daemon)
    code, said, _ = daemon.script(INIT_STOP)
    assert seen_by_bgpd(daemon) == ["-force -batch", "ends"]
    assert "they are closed now" in said
    # and nobody does it twice
    assert daemon.tc_calls() == ["-force -batch", "ends"]
    assert code == 0


def test_zebra_is_dead_and_tc_does_not_close(daemon):
    daemon.put_tc((OPEN, OPEN))
    (daemon.path / "meanwhile").write_text("sleep 1\n")
    daemon.start("bgpd", SEES)
    dead_with_an_open_port(daemon)
    daemon.script(INIT_STOP)
    assert seen_by_bgpd(daemon)[-2:] == LINKS_DOWN


@pytest.mark.parametrize("core", [False, True], ids=["stop", "core"])
def test_zebra_does_not_answer(daemon, core):
    "It is stopped alone, and its ports are closed, before bgpd hears of the stop."
    if core:
        (daemon.path / "daemons").write_text("bgpd=yes\nFRR_COLLECT_CORE=1\n")
        (daemon.path / "status").write_text("CoreDumping:\t1\n")
    daemon.put_tool("vtysh", "sleep 60")
    daemon.start("bgpd", SEES.replace("INT", "INT ABRT"))
    daemon.start("zebra", STANDS + "; trap 'touch core; exit 0' ABRT")
    daemon.port_open()
    code, said, seconds = daemon.script(INIT_STOP)
    assert "-force -batch" in seen_by_bgpd(daemon)
    assert (daemon.path / "core").exists() == core
    assert not daemon.lives()
    assert "does not answer" in said
    assert "they are closed now" in said
    assert code == 0
    assert 2 <= seconds < 5


@pytest.mark.parametrize("words", ["frrcommon_main stop all", INIT_STOP])
def test_the_end_of_zebra_is_said_once(daemon, words):
    "It has ended in front of the others. Behind them nobody looks for it."
    (daemon.path / "daemons").write_text("zebra=yes\n")
    daemon.put_tool("zebra", "")
    daemon.put_tool("vtysh", "sleep 60")
    daemon.start("zebra", STANDS)
    daemon.port_open()
    code, said, _ = daemon.script(words)
    assert not daemon.lives()
    assert said.count("Stopped zebra") == 1
    assert "Cannot stop zebra" not in said
    assert code == 0


@pytest.mark.parametrize("look", [1, 2])
def test_the_core_is_whole_while_the_script_looks(daemon, look):
    "zebra ends between two looks at one and the same process. It has ended, no more."
    (daemon.path / "daemons").write_text("bgpd=yes\nFRR_COLLECT_CORE=1\n")
    (daemon.path / "status").write_text("CoreDumping:\t1\n")
    daemon.put_tool("vtysh", "sleep 60")
    daemon.put_grep()
    daemon.start("bgpd", SEES.replace("INT", "INT ABRT"))
    daemon.start("zebra", "trap 'echo %d > ends-in; sleep 1; exit 0' ABRT" % look)
    daemon.port_open()
    code, said, _ = daemon.script(INIT_STOP)
    assert "they are closed now" in said
    assert "may still be OPEN" not in said
    assert "Cannot stop zebra" not in said
    assert "Stopped zebra" in said
    assert daemon.tc_calls() == ["alive", "-force -batch"]
    assert code == 0


def test_a_daemon_ends_while_the_script_looks(daemon):
    daemon.put_grep()
    daemon.start("bgpd", STANDS)
    (daemon.path / "ends-in").write_text("1\n")
    code, said, _ = daemon.stop("bgpd")
    assert "not running" in said
    assert code == 1


@pytest.mark.parametrize(
    "says", ["exit 0", "exit 1", None], ids=["ok", "fails", "none"]
)
def test_zebra_ends_with_all_others(daemon, says):
    "One that answers closes its ports itself. A vtysh that fails says nothing of zebra."
    if says:
        daemon.put_tool("vtysh", says)
    daemon.start("bgpd", SEES)
    daemon.start("zebra", CLOSES)
    daemon.port_open()
    code, said, seconds = daemon.script(INIT_STOP)
    assert daemon.tc_calls() == []
    assert "does not answer" not in said
    assert code == 0
    assert seconds < 2


#
# A stop of all: what holds true whatever zebra, tc, the links and the file do
#

# zebra: it closes its ports, is dead, does not answer, or nobody can say who it is
ZEBRAS = ("runs", "dead", "silent", "unknown")
FILES = ("whole", "cut", "none")


def says_who_it_is(daemon, began=None):
    "The file of a zebra that has Ethernet segments to give up"
    began = daemon.began() if began is None else began
    text = "# process %d %d\n" % (daemon.process.pid, began)
    (daemon.path / "evpn-served").write_text(text)


# zebra is asked, and gives its segments up
GIVES_UP = "trap 'echo asked >> asked.log; rm -f evpn-served' USR2; "
# or it does not
KEEPS = "trap 'echo asked >> asked.log' USR2; "


def put_state(daemon, zebra, filters, links, file, served):
    if not filters:
        daemon.put_tc((OPEN, OPEN))
    if not links:
        daemon.put_ip(works=False)
    daemon.start("bgpd", SEES)
    daemon.start("zebra", GIVES_UP + CLOSES if zebra == "runs" else KEEPS + STANDS)
    if served:
        says_who_it_is(daemon)
    if zebra == "silent":
        daemon.put_tool("vtysh", "sleep 60")
    if zebra == "unknown":
        # of zebra alone: what is asked for bgpd has its answer
        daemon.common(
            'locks="$(cat /proc/locks 2> /dev/null)"',
            '[ "$1" != "$V_PATH/zebra.pid" ] && locks="$(cat /proc/locks 2> /dev/null)"',
        )
    if file != "none":
        daemon.port_open()
    if file == "cut":
        closing = daemon.path / "evpn-closed.tc"
        closing.write_text(closing.read_text().replace(END, ""))
    if zebra == "dead":
        daemon.kill()


@pytest.mark.parametrize("served", [False, True], ids=["alone", "served"])
@pytest.mark.parametrize("file", FILES)
@pytest.mark.parametrize("links", [True, False], ids=["links", "no-links"])
@pytest.mark.parametrize("filters", [True, False], ids=["filters", "no-filters"])
@pytest.mark.parametrize("zebra", ZEBRAS)
def test_each_stop_of_all(daemon, zebra, filters, links, file, served):
    """
    bgpd gets its signal behind all that can be done for the ports, and it always gets it.
    The stop counts as done if zebra has ended and each port is known to be closed, or to
    have its links down. A zebra that runs and has segments to give up is asked for that
    once, and that takes 3 s at most.
    """
    put_state(daemon, zebra, filters, links, file, served)
    # nothing ends it that is not asked for its ports, and all that wait for it have an end
    stays = zebra == "unknown" or (zebra == "silent" and file == "none")
    if stays:
        daemon.common("cnt=1200", "cnt=20")
    works = file != "none" and zebra != "runs"
    by_filters = works and file == "whole" and filters
    want = (
        ["-force -batch"] * (1 if filters else 2) if works and file == "whole" else []
    )
    if works and not by_filters:
        # a link that does not go down is asked for once more
        want += LINKS_DOWN * (1 if links else 2)
    safe = not works or by_filters or (links and file == "whole")

    code, said, seconds = daemon.script(INIT_STOP)

    assert [line for line in seen_by_bgpd(daemon) if line != "alive"] == want
    # and nothing behind the signal
    calls = [line for line in daemon.tc_calls() + daemon.calls("ip") if line != "alive"]
    assert calls == want
    assert "Stopped bgpd" in said
    assert daemon.lives() == stays
    assert ("may still be OPEN" in said) == (
        not safe or (zebra == "unknown" and file != "none")
    )
    assert ("they are closed now" in said) == by_filters
    assert code == (0 if safe and not stays else 1)
    asked = served and zebra in ("runs", "silent")
    assert daemon.calls("asked") == (["asked"] if asked else [])
    assert seconds < (12 if asked else 9)


# whether the zebra that was started last lives when bgpd gets its signal
SEES_ZEBRA = SEES.replace(
    "exit 0", "kill -0 $(cat started) 2> /dev/null; echo $? > zebra-gone; exit 0"
)
WAITS = "touch waits; until [ -e begun ]; do sleep .02; done\n"


# what a new zebra does, and how many times the ports are closed then in all
SECOND = {"closes": (CLOSES, 1), "stands": (STANDS, 2), "dies": (STANDS, 2)}


def begins_meanwhile(daemon, second):
    "A new zebra begins while the script stands at WAITS. What the stop of all came to"
    stop = Meanwhile(daemon, INIT_STOP)
    while not (daemon.path / "waits").exists() and not stop.ended():
        time.sleep(0.01)
    daemon.start("zebra", SECOND[second][0])
    if second == "dies":
        daemon.kill()
    (daemon.path / "begun").touch()
    return stop.result()


def batches(daemon):
    return [line for line in daemon.tc_calls() if line != "alive"]


@pytest.mark.parametrize("second", SECOND)
@pytest.mark.parametrize("first", ["dead", "silent"])
def test_a_new_zebra_begins_while_the_ports_are_closed(daemon, first, second):
    """
    It has a signal of its own, and its ports are looked at anew, before bgpd hears of the
    stop: what was done for the zebra before says nothing of this one.
    """
    daemon.common("cnt=1200", "cnt=60")
    (daemon.path / "meanwhile").write_text(WAITS)
    daemon.start("bgpd", SEES_ZEBRA)
    if first == "dead":
        dead_with_an_open_port(daemon)
    else:
        daemon.put_tool("vtysh", "sleep 60")
        daemon.start("zebra", STANDS)
        daemon.port_open()
    code, said, _ = begins_meanwhile(daemon, second)
    assert not daemon.lives()
    assert (daemon.path / "zebra-gone").read_text() == "1\n"
    want = ["-force -batch"] * SECOND[second][1]
    assert [line for line in seen_by_bgpd(daemon) if line != "alive"] == want
    assert batches(daemon) == want
    assert "may still be OPEN" not in said
    assert code == 0


# it takes the lock on the pidfile, which has its number already, while the script stands at WAITS
BEGINS_LATE = """
import fcntl, os, signal, time
signal.signal(signal.SIGINT, signal.SIG_IGN)
pidfile = open("zebra.pid", "r+")
open("ready", "w").close()
while not os.path.exists("waits"):
    time.sleep(0.01)
fcntl.lockf(pidfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
open("begun", "w").close()
time.sleep(60)
"""


def test_a_new_zebra_has_the_number_of_the_dead_one(daemon):
    "As in a container. What was done for the one before does not count for it either."
    daemon.common("cnt=1200", "cnt=60")
    (daemon.path / "meanwhile").write_text(WAITS)
    daemon.start("bgpd", SEES_ZEBRA)
    dead_with_an_open_port(daemon)
    (daemon.path / "ready").unlink()
    daemon.process = subprocess.Popen(
        [sys.executable, "-c", BEGINS_LATE], cwd=daemon.path
    )
    daemon.processes.append(daemon.process)
    threading.Thread(target=daemon.process.wait, daemon=True).start()
    while not (daemon.path / "ready").exists():
        time.sleep(0.01)
    for path in ("started", "zebra.pid"):
        (daemon.path / path).write_text("%d\n" % daemon.process.pid)
    code, said, _ = daemon.script(INIT_STOP)
    assert not daemon.lives()
    assert (daemon.path / "zebra-gone").read_text() == "1\n"
    assert batches(daemon) == ["-force -batch"] * 2
    assert "may still be OPEN" not in said
    assert code == 0


@pytest.mark.parametrize("second", SECOND)
def test_a_new_zebra_begins_right_before_bgpd_is_told(daemon, second):
    "It ends with the others, in the 2 s that a zebra has for its ports."
    daemon.common("cnt=1200", "cnt=60")
    daemon.common(
        "\tfor dmninst in $reversed; do\n",
        "\t%s\tfor dmninst in $reversed; do\n" % WAITS,
    )
    daemon.start("bgpd", SEES)
    dead_with_an_open_port(daemon)
    code, said, seconds = begins_meanwhile(daemon, second)
    assert not daemon.lives()
    assert batches(daemon) == ["-force -batch"] * SECOND[second][1]
    assert ("Stopped zebra" in said) == (second != "dies")
    assert "may still be OPEN" not in said
    assert code == 0
    assert seconds < 4


def test_the_others_do_not_wait_for_a_core(daemon):
    "bgpd is told while the core is written, and zebra has its signal once."
    (daemon.path / "daemons").write_text("bgpd=yes\nFRR_COLLECT_CORE=1\n")
    (daemon.path / "status").write_text("CoreDumping:\t1\n")
    daemon.put_tool("vtysh", "sleep 60")
    daemon.start("bgpd", SEES_ZEBRA.replace("INT", "INT ABRT"))
    daemon.start(
        "zebra",
        "trap 'echo signal >> signals.log; { sleep 2; touch core; } &' ABRT;"
        " touch ready; while [ ! -e core ]; do sleep .1; done; exit 0",
    )
    daemon.port_open()
    code, said, _ = daemon.script(INIT_STOP)
    assert (daemon.path / "zebra-gone").read_text() == "0\n"
    assert daemon.calls("signals") == ["signal"]
    assert batches(daemon) == ["-force -batch"]
    assert not daemon.lives()
    assert "Stopped zebra" in said
    assert "may still be OPEN" not in said
    assert code == 0


@pytest.mark.parametrize(
    "words", ["daemon_stop zebra", INIT_STOP], ids=["zebra", "all"]
)
@pytest.mark.parametrize("does", [CLOSES, STANDS], ids=["closes", "stands"])
@pytest.mark.parametrize("ports", ["closed", "open"])
@pytest.mark.parametrize("by", ["environment", "configuration"])
def test_a_word_from_outside_counts_for_nothing(daemon, by, ports, does, words):
    "What a stop knows of zebra and its ports it has found out itself."
    daemon.common("cnt=1200", "cnt=60")
    daemon.start("zebra", does)
    daemon.port_open()
    words_from_outside = {
        "ports_are": ports,
        "ports_of": str(daemon.process.pid),
        "zebra_told": "%d %d" % (daemon.process.pid, daemon.began()),
        "zebra_sig": "KILL",
        "still_running": "1",
    }
    env = {}
    if by == "environment":
        env = words_from_outside
    else:
        with open(daemon.path / "daemons", "a") as config:
            for name, value in words_from_outside.items():
                config.write("%s='%s'\n" % (name, value))
    code, said, seconds = daemon.script(words, env=env)
    assert not daemon.lives()
    assert batches(daemon) == ([] if does == CLOSES else ["-force -batch"])
    assert "may still be OPEN" not in said
    assert code == 0
    assert seconds < 4


#
# In front of a stop of all zebra gives its Ethernet segments up
#

# it writes down when it is asked, and gives them up so many s later
ASKED = "trap 'date +%%s.%%N >> asked.log; sleep %s; rm -f evpn-served' USR2; "
NEVER = "trap 'date +%s.%N >> asked.log' USR2; "


def bgpd_waited(daemon):
    "How long bgpd ran on behind the request, in s"
    (asked,) = daemon.calls("asked")
    return float((daemon.path / "ended").read_text()) - float(asked)


@pytest.mark.parametrize(
    "words", [INIT_STOP, "frrcommon_main stop all"], ids=["init", "watchfrr"]
)
@pytest.mark.parametrize(
    "does, least, most",
    [
        (ASKED % 0, 2, 2.5),
        (ASKED % 0.2, 2, 2.5),
        (ASKED % 1, 2.5, 3),
        (ASKED % 2, 3, 3.5),
        (NEVER, 3, 3.5),
    ],
    ids=["at-once", "soon", "in-1s", "in-2s", "never"],
)
def test_zebra_gives_its_segments_up(daemon, does, least, most, words):
    """
    bgpd has 1.5 s behind that for what it tells the others, 2 s behind the request at least
    and 3 s at most. Then all get their signal.
    """
    (daemon.path / "daemons").write_text("bgpd=yes\nzebra=yes\n")
    daemon.start("bgpd", SEES)
    daemon.start("zebra", does + CLOSES)
    says_who_it_is(daemon)
    code, said, _ = daemon.script(words)
    # each stand-in looks for its signal 10 times in 1 s
    assert least - 0.2 <= bgpd_waited(daemon) <= most
    assert ("did not give its Ethernet segments up" in said) == (does == NEVER)
    assert not daemon.lives()
    assert "Stopped zebra" in said
    assert code == 0


@pytest.mark.parametrize("why", ["no file", "empty", "number", "begin", "lock", "dead"])
def test_nobody_is_asked(daemon, why):
    "The signal ends a process that does not know it: only the one that the file names has it."
    daemon.start("bgpd", SEES)
    daemon.start("zebra", ASKED % 0 + CLOSES, locks=why != "lock")
    if why == "empty":
        (daemon.path / "evpn-served").write_text("")
    elif why == "number":
        (daemon.path / "evpn-served").write_text("# process 1 %d\n" % daemon.began())
    elif why != "no file":
        says_who_it_is(daemon, daemon.began() - (why == "begin"))
    if why == "dead":
        daemon.kill()
    code, said, seconds = daemon.script(INIT_STOP)
    assert daemon.calls("asked") == []
    assert daemon.lives() == (why == "lock")
    assert "Ethernet segments up" not in said
    assert "Stopped bgpd" in said
    assert code == 0
    assert seconds < 2


@pytest.mark.parametrize(
    "words",
    ["daemon_stop zebra", "frrcommon_main stop zebra"],
    ids=["script", "watchfrr"],
)
def test_zebra_is_not_asked_when_it_is_stopped_alone(daemon, words):
    daemon.start("zebra", ASKED % 0 + CLOSES)
    says_who_it_is(daemon)
    code, _, seconds = daemon.script(words)
    assert daemon.calls("asked") == []
    assert not daemon.lives()
    assert code == 0
    assert seconds < 2


def test_zebra_dies_when_it_is_asked(daemon):
    "Nobody tells bgpd any more, so nobody waits, and its ports are closed as any time."
    daemon.start("bgpd", SEES)
    daemon.start("zebra", "trap 'date +%s.%N >> asked.log; exit 1' USR2")
    says_who_it_is(daemon)
    daemon.port_open()
    code, said, _ = daemon.script(INIT_STOP)
    assert bgpd_waited(daemon) < 1.5
    assert seen_by_bgpd(daemon) == ["-force -batch"]
    assert "they are closed now" in said
    assert code == 0


def test_a_zebra_that_hangs_makes_the_wait_no_longer(daemon):
    "3 s for the request, 2 s for the question, and then its ports are closed for it."
    daemon.put_tool("vtysh", "sleep 60")
    daemon.start("bgpd", SEES)
    daemon.start("zebra", STANDS + "; " + NEVER + "true")
    says_who_it_is(daemon)
    daemon.port_open()
    code, said, _ = daemon.script(INIT_STOP)
    assert 5 <= bgpd_waited(daemon) + 0.2 < 7
    assert [line for line in seen_by_bgpd(daemon) if line != "alive"] == [
        "-force -batch"
    ]
    assert "did not give its Ethernet segments up" in said
    assert code == 0


def test_the_word_of_a_stop_that_failed(daemon):
    daemon.put_tc((OPEN, OPEN))
    daemon.put_ip(works=False)
    dead_with_an_open_port(daemon)
    assert daemon.script("stop_daemons")[0] == 1


def test_nobody_asks_a_zebra_without_open_ports(daemon):
    daemon.put_tool("vtysh", "touch asked; sleep 60")
    daemon.start("zebra", "trap 'exit 0' INT")
    code, _, seconds = daemon.script(INIT_STOP)
    assert not (daemon.path / "asked").exists()
    assert code == 0
    assert seconds < 2


def test_zebra_does_not_even_end_when_it_is_killed(daemon):
    "The stop of the others does not wait for it for ever."
    daemon.common('kill "-$1"', '[ "$1" = KILL ] || kill "-$1"')
    daemon.common("cnt=1200", "cnt=200")
    daemon.put_tool("vtysh", "sleep 60")
    daemon.start("bgpd", SEES)
    daemon.start("zebra", STANDS)
    daemon.port_open()
    begin = time.time()
    code, said, _ = daemon.script(INIT_STOP)
    assert float((daemon.path / "ended").read_text()) - begin < 16
    assert "may still be OPEN" in said
    assert "Stopped bgpd" in said
    assert code == 1


def test_a_port_with_another_name(daemon):
    "Somebody has given the port another name behind the end of zebra. It is the same one."
    dead_with_an_open_port(daemon)
    daemon.rename_link("bond1", "uplink")
    _, said, _ = daemon.stop("zebra")
    assert daemon.tc_calls() == ["-force -batch"]
    assert daemon.tc_ports() == {"uplink"}
    assert daemon.calls("ip") == []
    assert "they are closed now" in said


def test_a_port_with_another_name_stays_open(daemon):
    daemon.put_tc((OPEN, OPEN))
    dead_with_an_open_port(daemon)
    daemon.rename_link("bond1", "uplink")
    _, said, _ = daemon.stop("zebra")
    assert "they are closed now" not in said
    assert daemon.calls("ip") == [
        "link property add dev uplink altname frr-held-7",
        "link set dev uplink down",
    ]


def test_the_name_of_a_port_is_that_of_another_device(daemon):
    "Nothing is done to a device that zebra has not opened."
    dead_with_an_open_port(daemon)
    daemon.rename_link("bond1", "uplink")
    daemon.put_link("bond1", 9)
    daemon.stop("zebra")
    assert daemon.tc_ports() == {"uplink"}


def test_a_port_is_gone_and_another_device_has_its_name(daemon):
    daemon.put_tc((OPEN, OPEN))
    dead_with_an_open_port(daemon)
    daemon.end_link("bond1")
    daemon.put_link("bond1", 9)
    daemon.stop("zebra")
    assert daemon.tc_ports() == set()
    assert daemon.calls("ip") == []


@pytest.mark.parametrize("how", [(), ("--quiet",), ("--reallyall",)])
def test_another_process_has_the_number_of_a_dead_zebra(daemon, how):
    "It does not hold the pidfile. It gets no signal, and the ports close at once."
    daemon.start("zebra", "trap 'touch signalled' INT", locks=False)
    daemon.port_open(began=daemon.began())
    code, said, seconds = daemon.stop("zebra", *how)
    assert daemon.lives()
    assert not (daemon.path / "signalled").exists()
    assert daemon.tc_ports() == {"bond1"}
    assert ("is another process" in said) == (how != ("--quiet",))
    assert code == 1
    assert seconds < 2


@pytest.mark.parametrize("name", ["bgpd", "zebra"])
def test_nobody_can_say_who_holds_the_pidfile(daemon, name):
    "Then nobody gets a signal, no port is touched, and the stop does not count as done."
    daemon.start(name, "trap 'touch signalled; exit 0' INT")
    (daemon.path / "frrcommon.sh").write_text(
        (daemon.path / "frrcommon.sh")
        .read_text()
        .replace("/proc/locks", "%s/none" % daemon.path)
    )
    daemon.port_open()
    code, said, seconds = daemon.stop(name)
    assert not (daemon.path / "signalled").exists()
    assert daemon.lives()
    assert daemon.tc_calls() == []
    assert ("may still be OPEN" in said) == (name == "zebra")
    assert code == 3
    assert seconds < 2


def test_the_lock_is_on_a_file_of_another_device(daemon):
    "The number of a file says nothing without the device that it is on."
    daemon.start("bgpd", "trap 'touch signalled; exit 0' INT", locks=False)
    number = os.stat(daemon.path / "bgpd.pid").st_ino
    (daemon.path / "locks").write_text(
        "1: POSIX  ADVISORY  WRITE %d ff:7f:%d 0 EOF\n" % (daemon.process.pid, number)
    )
    daemon.common("/proc/locks", "%s/locks" % daemon.path)
    code, said, _ = daemon.stop("bgpd")
    assert not (daemon.path / "signalled").exists()
    assert "is another process" in said
    assert code == 1


def test_nobody_says_which_device_a_file_is_on(daemon):
    "As behind a chroot, where the kernel does not show the mount. The number has to do then."
    daemon.common(" < /proc/self/mountinfo", " < %s/none" % daemon.path)
    daemon.start("bgpd", "trap 'exit 0' INT")
    code, said, _ = daemon.stop("bgpd")
    assert "Stopped bgpd" in said
    assert code == 0


@pytest.mark.parametrize("text", ["zebra", "no number"])
def test_a_pidfile_without_a_number(daemon, text):
    (daemon.path / "bgpd.pid").write_text(text + "\n")
    code, said, _ = daemon.stop("bgpd")
    assert "names no process" in said
    assert code == 1


def test_nobody_asks_how_a_daemon_ended(daemon):
    "In a container without an init its entry stays for ever. It has ended all the same."
    daemon.common("cnt=300", "cnt=30")
    daemon.start("bgpd", "trap 'exit 0' INT", collected=False)
    code, said, _ = daemon.stop("bgpd")
    assert "Stopped bgpd" in said
    assert "SIGKILL" not in said
    assert code == 0


@pytest.mark.parametrize("who", ["daemon", "another", "unknown"])
def test_the_status_is_that_of_the_daemon(daemon, who):
    daemon.start("bgpd", STANDS, locks=who != "another")
    if who == "unknown":
        (daemon.path / "frrcommon.sh").write_text(
            (daemon.path / "frrcommon.sh")
            .read_text()
            .replace("/proc/locks", "%s/none" % daemon.path)
        )
    code, _, _ = daemon.script("daemon_status bgpd")
    assert code == {"daemon": 0, "another": 1, "unknown": 4}[who]


def test_the_next_zebra_has_the_number_of_the_one_before(daemon):
    "It has not written its own file yet. In a container the numbers are the same each time."
    daemon.start("zebra", CLOSES)
    daemon.port_open(began=daemon.began() - 1)
    os.utime(daemon.path / "evpn-closed.tc", (1, 1))
    code, _, _ = daemon.stop("zebra")
    assert not daemon.lives()
    assert daemon.tc_calls() == []
    assert code == 0


def test_another_process_gets_the_number_while_the_script_waits(daemon):
    "It is not killed, and nobody waits for its end."
    common = daemon.path / "frrcommon.sh"
    common.write_text(
        common.read_text().replace("/proc/$1/stat", "%s/stat" % daemon.path)
    )
    (daemon.path / "stat").write_text("1 (a) b) S%s 41 0\n" % (" 0" * 18))
    daemon.start("zebra", "trap 'echo \"1 (a) b) S%s 42 0\" > stat' INT" % (" 0" * 18))
    daemon.port_open(began=41)
    code, said, seconds = daemon.stop("zebra")
    assert daemon.lives()
    assert "killing" not in said
    assert closed_once_beside(daemon)
    assert code == 0
    assert seconds < 2


def stop_all(daemon, told):
    "The exit code of a script that stops all daemons and ends with told"
    return subprocess.run(
        ["bash", "-c", ". ./frrcommon.sh; all_stop --reallyall; exit %s" % told],
        cwd=daemon.path,
        env={"PATH": os.environ["PATH"], "FRR_NO_ROOT": "yes"},
        timeout=60,
        check=False,
    ).returncode


def test_no_name_is_confirmed_for_a_port(daemon):
    "The kernel has the port, and it does not say that the name in its dump is that of it."
    dead_with_an_open_port(daemon)
    (daemon.path / "net" / "bond1" / "ifindex").unlink()
    code, said, _ = daemon.stop("zebra")
    assert "they are closed now" not in said
    assert (
        "port with index 7 of a single-active Ethernet segment may still be OPEN"
        in said
    )
    assert code == 3


def test_a_port_gets_another_name_behind_the_dump(daemon):
    "And another device gets the one it had: the commands are not for that one."
    dead_with_an_open_port(daemon)
    (daemon.path / "before").write_text((daemon.path / "links").read_text())
    daemon.put_ip(
        dumps="if [ -e before ]; then cat before; rm before; else cat links; fi; exit"
    )
    daemon.rename_link("bond1", "uplink")
    daemon.put_link("bond1", 9)
    _, said, _ = daemon.stop("zebra")
    assert daemon.tc_ports() == {"uplink"}
    assert "they are closed now" in said


def test_a_port_gets_another_name_in_front_of_tc(daemon):
    "What tc shows then is of the device that has the name now."
    dead_with_an_open_port(daemon)
    daemon.put_link("other", 9)
    (daemon.path / "meanwhile").write_text(
        "mv net/bond1 net/uplink; mv net/other net/bond1\n"
        "sed -i 's/bond1/uplink/; s/other/bond1/' links\n"
    )
    _, said, _ = daemon.stop("zebra")
    assert len(daemon.tc_calls()) == 2
    assert daemon.tc_ports() == {"uplink"}
    assert "they are closed now" in said


def test_the_name_of_a_port_reads_as_one_on_top_of_another_device(daemon):
    "ip writes NAME@LOWER, and a name can have an @ itself. There is a device NAME too."
    dead_with_an_open_port(daemon)
    daemon.rename_link("bond1", "bond1@a")
    daemon.put_link("bond1", 9)
    _, said, _ = daemon.stop("zebra")
    assert daemon.tc_ports() == {"bond1@a"}
    assert "they are closed now" in said


def test_a_port_on_top_of_another_device(daemon):
    "The kernel's name of it is told with the device below."
    daemon.end_link("bond1")
    daemon.put_link("bond1", 17)
    daemon.start("zebra", STANDS)
    daemon.port_open()
    closing = daemon.path / "evpn-closed.tc"
    closing.write_text(closing.read_text().replace("# port 7 ", "# port 17 "))
    daemon.kill()
    _, said, _ = daemon.stop("zebra")
    assert daemon.tc_ports() == {"bond1"}
    assert "they are closed now" in said


INTERRUPTED = "echo 'Dump was interrupted and may be inconsistent.' >&2; grep -v bond1 links; exit"


@pytest.mark.parametrize(
    "dumps", ["exit 1", "exit 0", INTERRUPTED], ids=["fails", "empty", "interrupted"]
)
def test_the_kernel_does_not_say_which_ports_there_are(daemon, dumps):
    "A port without a name is gone only when the kernel has told of all devices."
    daemon.put_ip(dumps=dumps)
    dead_with_an_open_port(daemon)
    code, said, _ = daemon.stop("zebra")
    assert "they are closed now" not in said
    assert (
        "port with index 7 of a single-active Ethernet segment may still be OPEN"
        in said
    )
    assert code == 3


def test_the_kernel_says_it_when_it_is_asked_again(daemon):
    once = "if [ ! -e asked ]; then touch asked; %s; fi; cat links; exit" % INTERRUPTED
    daemon.put_ip(dumps=once)
    dead_with_an_open_port(daemon)
    _, said, _ = daemon.stop("zebra")
    assert daemon.tc_ports() == {"bond1"}
    assert "they are closed now" in said


@pytest.mark.parametrize("told", ["$?", "${still_running:-0}"], ids=["status", "word"])
def test_the_state_of_a_link_cannot_be_read(daemon, told):
    "It is not taken for down, and the stop goes on to its end."
    daemon.put_tc((OPEN, OPEN))
    dead_with_an_open_port(daemon)
    flags = daemon.path / "net" / "bond1" / "flags"
    flags.unlink()
    flags.mkdir()
    assert stop_all(daemon, told) == 1


def test_the_file_does_not_say_when_zebra_began(daemon):
    "The pidfile says who zebra is, the file with the commands is not needed for that."
    daemon.start("zebra", CLOSES.replace("rm", "sleep 1; rm"))
    daemon.port_open(began=False)
    code, said, _ = daemon.stop("zebra")
    assert "another process" not in said
    assert not daemon.lives()
    assert daemon.tc_calls() == []
    assert code == 0


def test_the_kernel_does_not_say_when_zebra_began(daemon):
    "The number alone says nothing about who has it at the next signal."
    daemon.common("/proc/$1/stat", "%s/none" % daemon.path)
    daemon.start("zebra", "trap 'touch signalled; exit 0' INT")
    daemon.port_open()
    code, said, _ = daemon.stop("zebra")
    assert not (daemon.path / "signalled").exists()
    assert daemon.lives()
    assert "may still be OPEN" in said
    assert code == 3


class Meanwhile:
    "The words run in the script while the test does something else."

    def __init__(self, daemon, words):
        self.done = None
        self.thread = threading.Thread(target=self.run, args=(daemon, words))
        self.thread.start()

    def run(self, daemon, words):
        self.done = daemon.script(words)

    def ended(self):
        return self.done is not None

    def result(self):
        self.thread.join()
        return self.done


@pytest.fixture
def at_work(daemon):
    "Another script works on the daemons: at_work(fcntl.LOCK_SH) on one, LOCK_EX on all"
    fd = os.open(daemon.path, os.O_RDONLY)

    def work(how):
        fcntl.flock(fd, how | fcntl.LOCK_NB)

    yield work
    os.close(fd)


def test_the_stop_waits_for_a_start_that_is_under_way(daemon, at_work):
    "What that one starts is stopped too."
    at_work(fcntl.LOCK_SH)
    stop = Meanwhile(daemon, INIT_STOP)
    time.sleep(1)
    assert not stop.ended()
    daemon.start("bgpd", "trap 'exit 0' INT")
    at_work(fcntl.LOCK_UN)
    code, said, _ = stop.result()
    assert "Stopped bgpd" in said
    assert not daemon.lives()
    assert code == 0


def test_the_stop_does_not_wait_for_ever(daemon, at_work):
    "Whoever holds the lock: the daemons that run are stopped, and that is told."
    at_work(fcntl.LOCK_SH)
    daemon.short_waits()
    daemon.start("bgpd", "trap 'exit 0' INT")
    code, said, seconds = daemon.script(INIT_STOP)
    assert "still at work" in said
    assert not daemon.lives()
    assert code == 0
    assert seconds < 5


@pytest.mark.parametrize("words", ["start bgpd", "restart bgpd", "restart all"])
@pytest.mark.parametrize("held", [fcntl.LOCK_SH, fcntl.LOCK_EX], ids=["one", "all"])
def test_a_start_beside_another_script(daemon, at_work, held, words):
    "Two that work on one daemon each go beside each other, all others one by one."
    daemon.put_tool("bgpd", "[ -e /proc/$$/fd/9 ] && touch inherited; touch begun")
    daemon.short_waits()
    at_work(held)
    daemon.script("frrcommon_main " + words)
    beside = held == fcntl.LOCK_SH and words != "restart all"
    assert (daemon.path / "begun").exists() == beside
    at_work(fcntl.LOCK_UN)
    daemon.script("frrcommon_main " + words)
    assert (daemon.path / "begun").exists()
    # else it would hold the lock for as long as it runs
    assert not (daemon.path / "inherited").exists()


def test_a_daemon_that_begins_behind_the_stop(daemon):
    "Its pidfile stays, and the stop does not count as done."
    daemon.start("bgpd", "trap 'rm bgpd.pid; sleep 2; exit 0' INT")
    stop = Meanwhile(daemon, INIT_STOP)
    while (daemon.path / "bgpd.pid").exists() and not stop.ended():
        time.sleep(0.05)
    daemon.start("bgpd", "trap 'touch signalled' INT")
    code, said, _ = stop.result()
    assert daemon.lives()
    assert (daemon.path / "bgpd.pid").exists()
    assert "bgpd runs" in said
    assert code == 1


def test_a_daemon_that_does_not_end(daemon):
    "One that hangs in the kernel stays when it is killed. The script says so, and ends."
    daemon.common('kill "-$1"', '[ "$1" = KILL ] || kill "-$1"')
    daemon.common("cnt=300", "cnt=5")
    daemon.start("bgpd", STANDS)
    code, said, seconds = daemon.script(INIT_STOP)
    assert daemon.lives()
    assert "Failed to stop bgpd, pid %d still running" % daemon.process.pid in said
    assert "bgpd runs" in said
    assert (daemon.path / "bgpd.pid").exists()
    assert code == 1
    assert 10 <= seconds < 20


def test_an_instance_that_is_not_configured_any_more(daemon):
    daemon.start("ospfd-2", "trap 'exit 0' INT")
    (daemon.path / "daemons").write_text("ospfd=yes\nospfd_instances=1\n")
    code, said, _ = daemon.script(INIT_STOP)
    assert "Stopped ospfd-2" in said
    assert not daemon.lives()
    assert code == 0


def outlives_the_stop(daemon):
    "A zebra that hangs in the kernel does not even end when it is killed."
    daemon.common("proc_signal KILL", "true")
    daemon.common("cnt=1200", "cnt=25")
    daemon.start("zebra", STANDS)
    daemon.port_open()


def test_zebra_still_runs_with_an_open_port(daemon):
    outlives_the_stop(daemon)
    code, said, _ = daemon.stop("zebra")
    assert daemon.lives()
    assert daemon.tc_calls() == []
    assert "still running" in said
    assert "a port of a single-active Ethernet segment may still be OPEN" in said
    assert code == 3


@pytest.mark.parametrize("told", ["$?", "${still_running:-0}"], ids=["status", "word"])
def test_the_stop_of_all_fails_when_zebra_still_runs_with_an_open_port(daemon, told):
    outlives_the_stop(daemon)
    assert stop_all(daemon, told) == 1


def test_zebra_still_runs_and_its_ports_are_closed(daemon):
    "Its core takes longer than the script waits."
    outlives_the_stop(daemon)
    (daemon.path / "status").write_text("Name:\tzebra\nCoreDumping:\t1\n")
    code, said, _ = daemon.stop("zebra")
    assert daemon.lives()
    assert "they are closed now" in said
    assert "may still be OPEN" not in said
    assert code == 1


def test_a_port_that_is_gone(daemon):
    daemon.put_tc((OPEN, OPEN))
    dead_with_an_open_port(daemon)
    daemon.end_link("bond1")
    _, said, _ = daemon.stop("zebra")
    assert daemon.calls("ip") == []
    assert "they are closed now" in said


def test_a_file_without_a_port(daemon):
    dead_with_an_open_port(daemon)
    (daemon.path / "evpn-closed.tc").write_text("")
    code, said, _ = daemon.stop("zebra")
    assert "names no port" in said
    assert code == 3


DUMPS = "Name:\tbgpd\nCoreDumping:\t1\n"
KILLED = "bgpd, pid %d, still ran %d s behind SIG%s, SIGKILL is sent"


def ends_after(seconds, sig="INT"):
    "A daemon that needs so long for its end, and leaves a file when it is through"
    return "trap 'sleep %s; touch through; exit 0' %s" % (seconds, sig)


@pytest.mark.parametrize("how", [(), ("--quiet",), ("--reallyall",)])
def test_a_daemon_hangs(daemon, how):
    "It is killed 30 s behind its signal, and the next one can have its pidfile."
    daemon.start("bgpd", "true")
    daemon.process.send_signal(signal.SIGSTOP)
    code, said, seconds = daemon.stop("bgpd", *how)
    assert not daemon.lives()
    assert KILLED % (daemon.process.pid, 30, "INT") in said
    assert not (daemon.path / "bgpd.pid").exists()
    assert code == 0
    assert 30 <= seconds < 45


def test_a_daemon_ends_late(daemon):
    "It has nearly 30 s, and nobody cuts its end short."
    daemon.start("bgpd", ends_after(27))
    code, said, seconds = daemon.stop("bgpd")
    assert (daemon.path / "through").exists()
    assert "SIGKILL" not in said
    assert "Stopped bgpd" in said
    assert code == 0
    assert seconds >= 27


def test_two_daemons_hang(daemon):
    "They are waited for together."
    daemon.start("bgpd", STANDS)
    daemon.start("ospfd", STANDS)
    code, said, seconds = daemon.script(INIT_STOP)
    assert [one.poll() for one in daemon.processes] == [-signal.SIGKILL] * 2
    assert said.count("SIGKILL is sent") == 2
    assert code == 0
    assert 30 <= seconds < 45


def test_zebra_has_longer_than_the_others(daemon):
    "zebra without an open port: nobody kills it, however long it takes."
    daemon.common("cnt=300", "cnt=5")
    daemon.start("bgpd", STANDS)
    daemon.start("zebra", ends_after(6))
    code, said, seconds = daemon.script(INIT_STOP)
    assert "bgpd, pid" in said
    assert "zebra, pid" not in said
    assert (daemon.path / "through").exists()
    assert code == 0
    assert seconds >= 6


def test_zebra_hangs_without_an_open_port(daemon):
    "The script gives up at the end of its wait, and zebra runs on."
    daemon.common("cnt=300", "cnt=5")
    daemon.common("cnt=1200", "cnt=30")
    daemon.start("zebra", STANDS)
    code, said, seconds = daemon.stop("zebra")
    assert daemon.lives()
    assert "Failed to stop zebra, pid %d still running" % daemon.process.pid in said
    assert code == 1
    assert seconds >= 3


def test_zebra_has_120_s(daemon):
    "What the other tests shorten"
    text = (daemon.path / "frrcommon.sh").read_text()
    end = text[text.index("\nzebra_end() {") : text.index("\nzebra_has_ended() {")]
    assert "local cnt=1200 " in end


COLLECTS = "bgpd=yes\nFRR_COLLECT_CORE=1\n"


@pytest.mark.parametrize("how", ["stopped", "handler"])
def test_a_daemon_hangs_and_leaves_no_core(daemon, how):
    "The signal for a core does not end it. It is killed like any other that hangs."
    (daemon.path / "daemons").write_text(COLLECTS)
    daemon.start("bgpd", "trap '' ABRT" if how == "handler" else "true")
    if how == "stopped":
        daemon.process.send_signal(signal.SIGSTOP)
    code, said, seconds = daemon.stop("bgpd")
    assert not daemon.lives()
    assert KILLED % (daemon.process.pid, 30, "ABRT") in said
    assert code == 0
    assert 30 <= seconds < 45


@pytest.mark.parametrize("sig", ["INT", "ABRT"], ids=["its-own", "collected"])
@pytest.mark.parametrize("through", [True, False], ids=["whole", "hangs"])
def test_a_daemon_writes_a_core(daemon, through, sig):
    "It has crashed, or got the signal for a core. It has 120 s for what it has begun in 30."
    if sig == "ABRT":
        (daemon.path / "daemons").write_text(COLLECTS)
    (daemon.path / "status").write_text(DUMPS)
    daemon.common("cnt=300", "cnt=5")
    if not through:
        daemon.common("cnt=900", "cnt=20")
    daemon.start("bgpd", ends_after(3, sig) if through else "trap '' %s" % sig)
    code, said, seconds = daemon.stop("bgpd")
    assert not daemon.lives()
    assert (daemon.path / "through").exists() == through
    assert (KILLED % (daemon.process.pid, 120, sig) in said) != through
    assert code == 0
    assert seconds >= 2.5


def test_watchfrr_ends_the_script_beside_a_core(daemon):
    """
    watchfrr ends its command after 90 s, with all that the command has started. The core is
    written on. The next restart finds the same daemon, waits for its end and starts a new one.
    """
    (daemon.path / "daemons").write_text(COLLECTS)
    (daemon.path / "status").write_text(DUMPS)
    daemon.common("cnt=300", "cnt=5")
    daemon.start("bgpd", "trap 'touch dumps; sleep 6; touch through; exit 0' ABRT")
    daemon.put_tool("bgpd", "touch begun")
    restart = ". ./frrcommon.sh; frrcommon_main restart bgpd"
    with subprocess.Popen(
        ["bash", "-c", restart],
        cwd=daemon.path,
        env={"PATH": os.environ["PATH"], "FRR_NO_ROOT": "yes"},
        start_new_session=True,
    ) as first:
        while not (daemon.path / "dumps").exists():
            time.sleep(0.01)
        time.sleep(2)
        os.killpg(first.pid, signal.SIGTERM)
    assert daemon.lives()
    assert not (daemon.path / "begun").exists()
    _, said, _ = daemon.script("frrcommon_main restart bgpd")
    assert "Stopped bgpd" in said
    assert "SIGKILL" not in said
    assert (daemon.path / "through").exists()
    assert (daemon.path / "begun").exists()


def test_a_reload_asks_for_no_core(daemon):
    "watchfrr ends by itself at a reload, also where a stop is to leave a core."
    (daemon.path / "daemons").write_text(COLLECTS)
    daemon.start(
        "watchfrr", "trap 'touch core' ABRT; trap 'touch through; exit 0' USR1"
    )
    daemon.common("cnt=1200", "cnt=20")
    code, said, _ = daemon.stop("watchfrr", "--reload")
    assert (daemon.path / "through").exists()
    assert not (daemon.path / "core").exists()
    assert "Stopped watchfrr" in said
    assert code == 0


def test_a_reload_kills_nobody(daemon):
    daemon.common("cnt=300", "cnt=5")
    daemon.common("cnt=1200", "cnt=20")
    daemon.start("bgpd", "trap '' USR1")
    code, said, _ = daemon.stop("bgpd", "--reload")
    assert daemon.lives()
    assert "Failed to stop bgpd" in said
    assert code == 1
