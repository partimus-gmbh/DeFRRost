# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What tools/frrcommon.sh does with a configuration that the daemons cannot load:
no command that starts daemons stops one before. vtysh, the daemons and the
functions that start and stop them are stand-ins.
"""

import os
import subprocess

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(HERE, "..", "..", "tools")
LOGS = """
log_success_msg() { echo "$@"; }
log_warning_msg() { echo "$@"; }
log_failure_msg() { echo "$@"; }
"""
# what is started and stopped is written down and nothing else
QUIET = """
daemon_start() { echo "start $*" >> did; }
daemon_stop() { echo "stop $*" >> did; }
all_start() { echo "start all" >> did; }
all_stop() { echo "stop all" >> did; }
stop_frr() { echo "stop all" >> did; }
"""
# An old file has the word OLD, a line that nobody knows the word UNKNOWN. As
# vtysh each option --check-format has an answer and the worst one counts.
VTYSH = """
status=0
while [ $# -gt 0 ]; do
	case "$1" in
	--check-format)
		echo "check $2" >> asked
		[ -e "$2" ] || { echo "% nothing at $2"; status=2; }
		if grep -q OLD "$2"; then
			echo "% $2: old, in line 1"
			[ $status = 2 ] || status=1
		fi
		shift 2;;
	-C) shift;;
	-f)
		grep -n UNKNOWN "$2" | sed 's/\\([0-9]*\\):/line \\1: % Unknown command[4]: /'
		! grep -q UNKNOWN "$2" || status=2
		shift 2;;
	*) echo "vtysh: what is $1"; exit 9;;
	esac
done
exit $status
"""
REFUSED = "The configuration cannot be loaded, no daemon is stopped or started"


class Scripts:
    "The two scripts in a directory that is FRR's own for them."

    def __init__(self, path):
        self.path = path
        (path / "bin").mkdir()
        (path / "daemons").write_text("bgpd=yes\nospfd=yes\nldpd=no\n")
        for name in ("mgmtd", "zebra", "bgpd", "ospfd", "ldpd"):
            self.put_tool(name, "")
        self.put_tool("vtysh", VTYSH)
        text = self.read("frrcommon.sh.in")
        for name in ("e_frr_sysconfdir", "e_frr_runstatedir"):
            text = text.replace("@%s@" % name, str(path))
        for name in ("e_sbindir", "e_bindir"):
            text = text.replace("@%s@" % name, str(path / "bin"))
        text = text.replace("@e_vtysh_bin@", str(path / "bin" / "vtysh"))
        text = text.replace("@MGMT_ALWAYS_STARTED@", "mgmtd zebra")
        (path / "frrcommon.sh").write_text(LOGS + text + QUIET)
        (path / "frrinit.sh").write_text(self.read("frrinit.sh.in"))
        (path / "watchfrr.sh").write_text('. ./frrcommon.sh\nfrrcommon_main "$@"\n')

    @staticmethod
    def read(name):
        with open(os.path.join(TOOLS, name)) as script:
            return script.read()

    def put_tool(self, name, text):
        tool = self.path / "bin" / name
        tool.write_text("#!/bin/bash\ncd %s\n%s" % (self.path, text))
        tool.chmod(0o755)

    def put(self, name, text):
        (self.path / name).write_text(text)
        return str(self.path / name)

    def lines(self, name):
        path = self.path / name
        return path.read_text().splitlines() if path.exists() else []

    def run(self, command):
        done = subprocess.run(
            ["bash"] + command.split(),
            cwd=str(self.path),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
            check=False,
        )
        return done.returncode, done.stdout


@pytest.fixture
def scripts(tmp_path):
    return Scripts(tmp_path)


STARTS = [
    "frrinit.sh start",
    "frrinit.sh restart",
    "frrinit.sh force-reload",
    "frrinit.sh reload",
    "watchfrr.sh start all",
    "watchfrr.sh restart all",
    "watchfrr.sh restart bgpd",
    "watchfrr.sh start bgpd",
]


@pytest.mark.parametrize("command", STARTS)
def test_an_old_file_stops_nothing(scripts, command):
    path = scripts.put("frr.conf", "OLD\n")
    status, out = scripts.run(command)
    assert status == 1, out
    assert out.splitlines() == ["% " + path + ": old, in line 1", REFUSED]
    assert scripts.lines("did") == []


@pytest.mark.parametrize("command", [c for c in STARTS if not c.endswith(" reload")])
def test_a_file_of_today_is_started(scripts, command):
    path = scripts.put("frr.conf", "interface lo\n")
    status, out = scripts.run(command)
    assert status == 0, out
    assert REFUSED not in out
    assert scripts.lines("asked") == ["check " + path]
    assert [d for d in scripts.lines("did") if d.startswith("start")]


@pytest.mark.parametrize("command", ["frrinit.sh stop", "watchfrr.sh stop bgpd"])
def test_a_stop_asks_nobody(scripts, command):
    scripts.put("frr.conf", "OLD\n")
    status, out = scripts.run(command)
    assert status == 0, out
    assert scripts.lines("asked") == []
    assert scripts.lines("did")


def test_the_files_of_the_daemons(scripts):
    "Without frr.conf each enabled daemon has its file, or the backup of it."
    asked = [
        scripts.put("bgpd.conf", "OLD\n"),
        scripts.put("ospfd.conf.sav", "\n"),
    ]
    scripts.put("bgpd.conf.sav", "OLD\n")
    scripts.put("ldpd.conf", "OLD\n")
    status, out = scripts.run("frrinit.sh restart")
    assert status == 1, out
    assert scripts.lines("asked") == ["check " + path for path in asked]
    assert scripts.lines("did") == []
    # with frr.conf nobody reads them
    path = scripts.put("frr.conf", "\n")
    os.unlink(str(scripts.path / "asked"))
    assert scripts.run("frrinit.sh restart")[0] == 0
    assert scripts.lines("asked") == ["check " + path]


def test_no_file_at_all(scripts):
    assert scripts.run("frrinit.sh start")[0] == 0
    assert scripts.lines("asked") == []


def test_no_vtysh(scripts):
    "A router without vtysh starts as before."
    scripts.put("frr.conf", "OLD\n")
    os.unlink(str(scripts.path / "bin" / "vtysh"))
    assert scripts.run("frrinit.sh start")[0] == 0


def test_the_profile_is_asked_first(scripts):
    scripts.put("daemons", "frr_profile=datacenter\n")
    scripts.put("frr.conf", "OLD\n")
    status, out = scripts.run("frrinit.sh restart")
    assert status == 1
    assert "frr_profile=datacenter no longer selects" in out
    assert scripts.lines("asked") == []
    assert scripts.lines("did") == []
