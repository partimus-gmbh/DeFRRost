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
# frr-convert: a line with STAYS cannot be converted, the others without OLD
CONVERT = """
echo "convert $1" >> asked
if [ -d "$1" ]; then new=$1/frr.conf.converted; old=$(echo "$1"/*.conf)
else new=$1.converted; old=$1; fi
grep -n STAYS $old && { echo "a line stays"; exit 1; } >&2
grep -q -e OLD -e NOBODY $old || { echo "nothing to convert"; exit 0; }
sed -e s/OLD/new/ -e s/NOBODY/new/ $old > "$new"
echo "$new: converted"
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
        self.put_tool("frr-convert", CONVERT)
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


# what stops a mgmtd that has the configuration, and what does not
STOPS_MGMTD = [
    "frrinit.sh restart",
    "frrinit.sh force-reload",
    "frrinit.sh reload",
    "watchfrr.sh restart all",
    "watchfrr.sh restart",
    "watchfrr.sh restart mgmtd",
]
GOES_ON = [
    "frrinit.sh start",
    "watchfrr.sh start all",
    "watchfrr.sh start",
    "watchfrr.sh start mgmtd",
]


@pytest.mark.parametrize("command", STOPS_MGMTD)
def test_a_line_that_nobody_knows_stops_nothing(scripts, command):
    path = scripts.put("frr.conf", "interface lo\nUNKNOWN\n")
    status, out = scripts.run(command)
    assert status == 1, out
    assert out.splitlines() == [
        "%s has lines that no daemon knows:" % path,
        "line 2: % Unknown command[4]: UNKNOWN",
        REFUSED,
    ]
    assert scripts.lines("did") == []


@pytest.mark.parametrize("command", GOES_ON)
def test_a_start_says_which_line_nobody_knows(scripts, command):
    "It has nothing to lose, and a router that runs can be repaired from afar."
    path = scripts.put("frr.conf", "interface lo\nUNKNOWN\n")
    status, out = scripts.run(command)
    assert status == 0, out
    assert "%s has lines that no daemon knows:" % path in out
    assert "line 2: % Unknown command[4]: UNKNOWN" in out
    assert REFUSED not in out
    assert [d for d in scripts.lines("did") if d.startswith("start")]


@pytest.mark.parametrize("command", ["start", "restart"])
def test_one_daemon_beside_a_line_that_nobody_knows(scripts, command):
    "mgmtd runs on and has the configuration for it. watchfrr does this for a crash."
    scripts.put("frr.conf", "UNKNOWN\n")
    status, out = scripts.run("watchfrr.sh %s bgpd" % command)
    assert status == 0, out
    assert "no daemon knows" not in out
    assert "start bgpd" in scripts.lines("did")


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


UPGRADE = "watchfrr.sh config_upgrade"
NOT_CONVERTED = "%s is not converted, the lines above say why. Change them there."
RUNS_ON = "is not restarted: what runs goes on"


def upgrade(scripts):
    "What a package says that asks: its status, and that it touches no daemon."
    before = {p.name: p.read_bytes() for p in scripts.path.glob("*.conf")}
    status, out = scripts.run(UPGRADE)
    assert scripts.lines("did") == []
    assert {p.name: p.read_bytes() for p in scripts.path.glob("*.conf")} == before
    assert (RUNS_ON in out) == (status != 0), out
    return status, out


def test_an_upgrade_with_a_file_of_today(scripts):
    scripts.put("frr.conf", "interface lo\n")
    assert upgrade(scripts) == (0, "")
    assert not [a for a in scripts.lines("asked") if a.startswith("convert")]


@pytest.mark.parametrize("text", ["OLD\n", "a\nNOBODY UNKNOWN\n"], ids=["old", "line"])
def test_an_upgrade_writes_the_new_file_beside(scripts, text):
    """A policy of the old format, and a line that no daemon knows any more. For
    one such line mgmtd gets nothing of the file."""
    path = scripts.put("frr.conf", text)
    status, out = upgrade(scripts)
    assert status == 1, out
    new = scripts.path / "frr.conf.converted"
    assert "new" in new.read_text()
    assert "mv %s %s" % (new, path) in out
    if "UNKNOWN" in text:
        assert "line 2: % Unknown command[4]: NOBODY UNKNOWN" in out


def test_an_upgrade_after_the_new_file_has_its_name(scripts):
    path = scripts.put("frr.conf", "OLD\n")
    assert upgrade(scripts)[0] == 1
    os.replace(path + ".converted", path)
    assert upgrade(scripts) == (0, "")


def test_an_upgrade_asked_again(scripts):
    "The new file may have been changed by hand since: it is not written over."
    path = scripts.put("frr.conf", "OLD\n")
    new = scripts.path / "frr.conf.converted"
    new.write_text("by hand\n")
    status, out = upgrade(scripts)
    assert status == 1
    assert new.read_text() == "by hand\n"
    assert "%s was there before" % new in out
    assert "mv %s %s" % (new, path) in out


@pytest.mark.parametrize("text", ["OLD\nSTAYS\n", "UNKNOWN\n"], ids=["stays", "word"])
def test_an_upgrade_with_a_line_that_stays(scripts, text):
    "Nothing is written, the reason stands in front."
    path = scripts.put("frr.conf", text)
    status, out = upgrade(scripts)
    assert status == 1
    assert not (scripts.path / "frr.conf.converted").exists()
    assert NOT_CONVERTED % path in out
    assert "a line stays" in out or "line 1: % Unknown command[4]: UNKNOWN" in out


def test_an_upgrade_shows_a_few_lines(scripts):
    "A whole old file is lines that nobody knows."
    scripts.put("frr.conf", "UNKNOWN\n" * 100)
    out = upgrade(scripts)[1]
    assert out.count("Unknown command") == 5
    assert "... and 95 more" in out


@pytest.mark.parametrize("name", ["bgpd", "zebra", "mgmtd"])
def test_an_upgrade_with_a_file_that_no_daemon_reads(scripts, name):
    "bgpd.conf without frr.conf: FRR would come up with nothing of it."
    scripts.put("ospfd.conf", "router ospf\n")
    assert upgrade(scripts) == (0, "")
    scripts.put(name + ".conf", "! a comment\n\n")
    assert upgrade(scripts) == (0, "")
    scripts.put(name + ".conf", "! a comment\nNOBODY\n")
    status, out = upgrade(scripts)
    assert status == 1
    assert "%s/%s.conf is not read any more" % (scripts.path, name) in out
    assert (scripts.path / "frr.conf.converted").exists()


def test_an_upgrade_with_a_profile_in_the_daemons_file(scripts):
    "The start fails on it, so the restart has to be stopped before."
    scripts.put("daemons", "frr_profile=datacenter\n")
    scripts.put("frr.conf", "interface lo\n")
    status, out = upgrade(scripts)
    assert status == 1
    assert "frr_profile=datacenter no longer selects" in out
    assert scripts.lines("asked") == []


def test_an_upgrade_without_a_configuration(scripts):
    assert upgrade(scripts) == (0, "")
