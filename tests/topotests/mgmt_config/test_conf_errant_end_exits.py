# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# June 10 2023, Christian Hopps <chopps@labn.net>
#
# Copyright (c) 2023, LabN Consulting, L.L.C.
#
"""Test mgmtd parsing of configs.

This is a specific test suite to test the various behaviors of parsing
config files either redirected or with -f, and in particular the behavior of
errant exit and end in those files. The test files are crafted to have a specific
number of exits and ends, and the test verifies that the expected config is
applied after the file is processed.

So:

vtysh -f gives mgmtd its share of a file as one load request, which commits
whole or changes nothing: a top-level exit with lines behind it refuses the
read, so mgmtd keeps what it had and vtysh fails, naming the line. Zebra
gets its lines up to the exit as before. Redirected input goes line by line
to both:

               mgmtd  zebra
one exit file:    NONE   ONE: vty -f file
one exit redir:   ONE    ONE: vty < file
early exit file:  NONE   ONE: vty -f file
early exit redir: ONE    ONE: vty < file
early end file:   ALL    ALL: vty -f file
early end redir:  ONE    ONE: vty < file

Raw tests:

FAILED mgmt_config/test_config.py::test_mgmtd_one_exit_file - AssertionError: vtysh < didn't work after exit
FAILED mgmt_config/test_config.py::test_mgmtd_one_exit_redir - AssertionError: vtysh < didn't work after exit
FAILED mgmt_config/test_config.py::test_mgmtd_early_exit_file - AssertionError: vtysh -f didn't work after 1 exit
FAILED mgmt_config/test_config.py::test_mgmtd_early_exit_redir - AssertionError: vtysh < didn't work after 1 exits
FAILED mgmt_config/test_config.py::test_mgmtd_early_end_redir - AssertionError: vtysh < didn't work after 1 end

FAILED mgmt_config/test_config.py::test_zebra_one_exit_file - AssertionError: zebra second conf missing
FAILED mgmt_config/test_config.py::test_zebra_one_exit_redir - AssertionError: zebra second conf missing
FAILED mgmt_config/test_config.py::test_zebra_early_exit_file - AssertionError: zebra second conf missing
FAILED mgmt_config/test_config.py::test_zebra_early_exit_redir - AssertionError: zebra second conf missing
FAILED mgmt_config/test_config.py::test_zebra_early_end_redir - AssertionError: zebra second conf missing

Before fixed:

one exit file:    NONE: vty -f file
early exit file:  NONE: vty -f file

FAILED mgmt_config/test_config.py::test_mgmtd_one_exit_file - AssertionError: vtysh -f didn't work before exit
FAILED mgmt_config/test_config.py::test_mgmtd_one_exit_redir - AssertionError: vtysh < didn't work after exit
FAILED mgmt_config/test_config.py::test_mgmtd_early_exit_file - AssertionError: vtysh -f didn't work before exit
FAILED mgmt_config/test_config.py::test_mgmtd_early_exit_redir - AssertionError: vtysh < didn't work after 1 exits
FAILED mgmt_config/test_config.py::test_mgmtd_early_end_redir - AssertionError: vtysh < didn't work after 1 end

FAILED mgmt_config/test_config.py::test_zebra_one_exit_file - AssertionError: zebra second conf missing
FAILED mgmt_config/test_config.py::test_zebra_one_exit_redir - AssertionError: zebra second conf missing
FAILED mgmt_config/test_config.py::test_zebra_early_exit_file - AssertionError: zebra second conf missing
FAILED mgmt_config/test_config.py::test_zebra_early_exit_redir - AssertionError: zebra second conf missing
FAILED mgmt_config/test_config.py::test_zebra_early_end_redir - AssertionError: zebra second conf missing

"""
import os
from pathlib import Path

import pytest
from lib import topotest
from lib.common_config import retry, step
from lib.topogen import Topogen

pytestmark = [pytest.mark.staticd, pytest.mark.mgmtd]


@retry(retry_timeout=15, initial_wait=1)
def check_map(r1, prefix, expected=True):
    """The affinity map a test file names after prefix (A.B.0.0/24 is the
    map mA-B) is in mgmtd's running configuration (None), else why not."""
    a, b = prefix.split(".")[:2]
    line = "affinity-map m%s-%s bit-position %d" % (a, b, int(a) * 10 + int(b))
    if a == "12":
        line = "affinity-map m12 bit-position 12"
    showrun = r1.cmd_nostatus("vtysh -c 'show running'")
    if expected and line not in showrun:
        return f"Missing '{line}' in show running:\n{showrun}"
    if not expected and line in showrun:
        return f"Unexpected '{line}' in show running:\n{showrun}"
    return None


def check_show_running(r1, present=None, absent=None):
    showrun = r1.cmd_nostatus("vtysh -c 'show running'")

    for entry in present or []:
        if entry not in showrun:
            return f"Missing '{entry}' in show running:\n{showrun}"

    for entry in absent or []:
        if entry in showrun:
            return f"Unexpected '{entry}' in show running:\n{showrun}"

    return None


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {"s1": ("r1",)}

    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()

    tgen.gears["r1"].load_frr_config(
        os.path.join(os.path.dirname(__file__), "r1/frr-exits.conf"), daemons=["zebra"]
    )

    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def save_log_snippet(logfile, content, savepath=None):
    os.sync()
    os.sync()
    os.sync()

    with open(logfile, encoding="utf-8") as f:
        buf = f.read()
    assert content == buf[: len(content)]
    newcontent = buf[len(content) :]

    if savepath:
        with open(savepath, "w", encoding="utf-8") as f:
            f.write(newcontent)

    return buf


def mapname(lname):
    return lname.replace(".conf", "") + "-log.txt"


logbuf = ""


@pytest.fixture(scope="module")
def r1(tgen):
    return tgen.gears["r1"].net


@pytest.fixture(scope="module")
def confdir():
    return Path(os.environ["PYTEST_TOPOTEST_SCRIPTDIR"]) / "r1"


@pytest.fixture(scope="module")
def tempdir(r1):
    return Path(r1.rundir)


@pytest.fixture(scope="module")
def logpath(tempdir):
    return tempdir / "mgmtd.log"


@pytest.fixture(autouse=True, scope="function")
def cleanup_config(r1, tempdir, logpath):
    global logbuf

    logbuf = save_log_snippet(logpath, logbuf, "/dev/null")

    yield

    r1.cmd_nostatus("vtysh -c 'conf t' -c 'no evpn mh mac-holdtime 1000'")
    r1.cmd_nostatus("vtysh -c 'conf t' -c 'no evpn mh neigh-holdtime 1000'")
    r1.cmd_nostatus("vtysh -c 'conf t' -c 'no evpn mh startup-delay 100'")
    test_func = lambda: check_show_running(
        r1,
        absent=[
            "evpn mh mac-holdtime 1000",
            "evpn mh neigh-holdtime 1000",
            "evpn mh startup-delay 100",
        ],
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    logbuf = save_log_snippet(logpath, logbuf, "/dev/null")


def test_mgmtd_startup(r1):
    r1.cmd_nostatus(
        "vtysh -c 'debug mgmt client frontend' "
        "-c 'debug mgmt client backend' "
        "-c 'debug mgmt backend frontend datastore transaction'"
    )
    step("Verifying the affinity map of frr-exits.conf is present on r1")
    result = check_map(r1, "12.0.0.0/24", retry_timeout=3.0)
    assert result is None


def load_refused(r1, path):
    """vtysh -f of a file whose read an exit ends early: it fails and names
    the exit's line. Returns its output."""
    status, out, err = r1.cmd_status(f"vtysh -f {path}", warn=False)
    output = out + err
    print(output)
    assert status != 0, f"vtysh -f took {path}:\n{output}"
    assert "line 2: exit ends the read" in output, output
    assert "mgmtd's share of" in output and "was not submitted" in output, output
    return output


def test_mgmtd_one_exit_file(r1, confdir, tempdir, logpath):
    global logbuf

    conf = "one-exit.conf"
    step(f"load {conf} file with vtysh -f: mgmtd keeps what it had")
    load_refused(r1, confdir / conf)
    logbuf = save_log_snippet(logpath, logbuf, tempdir / mapname(conf))

    # expected=False: the retry waits for the map to be missing, check_map says why
    result1 = check_map(r1, "20.1.0.0/24", expected=False)
    result2 = check_map(r1, "20.2.0.0/24", expected=False)

    assert result1 is not None, "vtysh -f committed the line before the exit"
    assert result2 is not None, "vtysh -f committed the line after the exit"


def test_mgmtd_one_exit_redir(r1, confdir, tempdir, logpath):
    global logbuf

    conf = "one-exit2.conf"
    step(f"Redirect {conf} file into vtysh")
    output = r1.cmd_nostatus(f"vtysh < {confdir / conf}")
    logbuf = save_log_snippet(logpath, logbuf, tempdir / mapname(conf))
    print(output)

    result1 = check_map(r1, "21.1.0.0/24")
    result2 = check_map(r1, "21.2.0.0/24")

    assert result1 is None, "vtysh < didn't work before exit"
    assert result2 is not None, "vtysh < worked after exit, unexpected"


def test_mgmtd_early_exit_file(r1, confdir, tempdir, logpath):
    global logbuf

    conf = "early-exit.conf"
    step(f"load {conf} file with vtysh -f: mgmtd keeps what it had")
    load_refused(r1, confdir / conf)
    logbuf = save_log_snippet(logpath, logbuf, tempdir / mapname(conf))

    for prefix in ("13.1.0.0/24", "13.2.0.0/24", "13.3.0.0/24"):
        result = check_map(r1, prefix, expected=False)
        assert result is not None, f"vtysh -f committed the map of {prefix} in {conf}"


def test_mgmtd_early_exit_redir(r1, confdir, tempdir, logpath):
    global logbuf

    conf = "early-exit2.conf"
    step(f"Redirect {conf} file into vtysh")
    output = r1.cmd_nostatus(f"vtysh < {confdir / conf}")
    logbuf = save_log_snippet(logpath, logbuf, tempdir / mapname(conf))
    print(output)

    result1 = check_map(r1, "14.1.0.0/24")
    result2 = check_map(r1, "14.2.0.0/24")
    result3 = check_map(r1, "14.3.0.0/24")

    assert result1 is None, "vtysh < didn't work before exit"
    assert result2 is not None, "vtysh < worked after 1 exits, unexpected"
    assert result3 is not None, "vtysh < worked after 2 exits, unexpected"


def test_mgmtd_early_end_file(r1, confdir, tempdir, logpath):
    global logbuf

    conf = "early-end.conf"
    step(f"load {conf} file with vtysh -f ")
    output = r1.cmd_nostatus(f"vtysh -f {confdir / conf}")
    logbuf = save_log_snippet(logpath, logbuf, tempdir / mapname(conf))
    print(output)

    result1 = check_map(r1, "15.1.0.0/24")
    result2 = check_map(r1, "15.2.0.0/24")
    result3 = check_map(r1, "15.3.0.0/24")

    assert result1 is None, "vtysh -f didn't work before end"
    assert result2 is None, "vtysh -f didn't work after 1 end"
    assert result3 is None, "vtysh -f didn't work after 2 ends"


def test_mgmtd_early_end_redir(r1, confdir, tempdir, logpath):
    global logbuf

    conf = "early-end2.conf"
    step(f"Redirect {conf} file into vtysh")
    output = r1.cmd_nostatus(f"vtysh < {confdir / conf}")
    logbuf = save_log_snippet(logpath, logbuf, tempdir / mapname(conf))
    print(output)

    result1 = check_map(r1, "16.1.0.0/24")
    result2 = check_map(r1, "16.2.0.0/24")
    result3 = check_map(r1, "16.3.0.0/24")

    assert result1 is None, "vtysh < didn't work before end"
    assert result2 is not None, "vtysh < worked after 1 end, unexpected"
    assert result3 is not None, "vtysh < worked after 2 end, unexpected"


#
# Zebra
#


def test_zebra_one_exit_file(r1, confdir, tempdir, logpath):
    global logbuf

    conf = "one-exit-zebra.conf"
    step(f"load {conf} file with vtysh -f ")
    output = r1.cmd_nostatus(f"vtysh -f {confdir / conf}")
    logbuf = save_log_snippet(logpath, logbuf, tempdir / mapname(conf))
    print(output)

    test_func = lambda: check_show_running(
        r1,
        present=["evpn mh mac-holdtime 1000"],
        absent=["evpn mh neigh-holdtime 1000"],
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result


def test_zebra_one_exit_redir(r1, confdir, tempdir, logpath):
    global logbuf

    conf = "one-exit2-zebra.conf"
    step(f"Redirect {conf} file into vtysh")
    output = r1.cmd_nostatus(f"vtysh < {confdir / conf}")
    logbuf = save_log_snippet(logpath, logbuf, tempdir / mapname(conf))
    print(output)

    test_func = lambda: check_show_running(
        r1,
        present=["evpn mh mac-holdtime 1000"],
        absent=["evpn mh neigh-holdtime 1000"],
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result


def test_zebra_early_exit_file(r1, confdir, tempdir, logpath):
    global logbuf

    conf = "early-exit-zebra.conf"
    step(f"load {conf} file with vtysh -f ")
    output = r1.cmd_nostatus(f"vtysh -f {confdir / conf}")
    logbuf = save_log_snippet(logpath, logbuf, tempdir / mapname(conf))
    print(output)

    test_func = lambda: check_show_running(
        r1,
        present=["evpn mh mac-holdtime 1000"],
        absent=["evpn mh neigh-holdtime 1000", "evpn mh startup-delay 100"],
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result


def test_zebra_early_exit_redir(r1, confdir, tempdir, logpath):
    global logbuf

    conf = "early-exit2-zebra.conf"
    step(f"Redirect {conf} file into vtysh")
    output = r1.cmd_nostatus(f"vtysh < {confdir / conf}")
    logbuf = save_log_snippet(logpath, logbuf, tempdir / mapname(conf))
    print(output)

    test_func = lambda: check_show_running(
        r1,
        present=["evpn mh mac-holdtime 1000"],
        absent=["evpn mh neigh-holdtime 1000", "evpn mh startup-delay 100"],
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result


def test_zebra_early_end_file(r1, confdir, tempdir, logpath):
    global logbuf

    conf = "early-end-zebra.conf"
    step(f"load {conf} file with vtysh -f ")
    output = r1.cmd_nostatus(f"vtysh -f {confdir / conf}")
    logbuf = save_log_snippet(logpath, logbuf, tempdir / mapname(conf))
    print(output)

    test_func = lambda: check_show_running(
        r1,
        present=[
            "evpn mh mac-holdtime 1000",
            "evpn mh neigh-holdtime 1000",
            "evpn mh startup-delay 100",
        ],
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result


def test_zebra_early_end_redir(r1, confdir, tempdir, logpath):
    global logbuf

    conf = "early-end2-zebra.conf"
    step(f"Redirect {conf} file into vtysh")
    output = r1.cmd_nostatus(f"vtysh < {confdir / conf}")
    logbuf = save_log_snippet(logpath, logbuf, tempdir / mapname(conf))
    print(output)

    test_func = lambda: check_show_running(
        r1,
        present=["evpn mh mac-holdtime 1000"],
        absent=["evpn mh neigh-holdtime 1000", "evpn mh startup-delay 100"],
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result
