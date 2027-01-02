#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the sender of a load request meets, through the real vtysh.

A line vtysh takes as mgmtd's and mgmtd refuses: refused with its number.
A candidate with changes: refused, the engine named. Another load's commit
runs: busy, vtysh tries again up to its bound and names the holder, one
still trying when the first ends commits. vtysh killed before its submit:
nothing changes; after it: the load commits. A backend that starts while
a load holds running gets its first configuration after the load. Last,
zebra ends during the apply: committed with problems, zebra named, status
2. The helpers are those of test_mgmt_load_request.py and
test_mgmt_load_request_vtysh.py.
"""

import os
import re
import signal
import subprocess
import sys
import time

import pytest
from lib.md_cli import md_ok
from lib.mgmt_apply_order import HOLD, held, hook, wait
from lib.topogen import Topogen
from lib.topolog import logger

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=wrong-import-position
from test_mgmt_load_request import (  # pylint: disable=unused-import
    hold,
    mgmtd_log,
    release,
    skip_on_failure,
    zebra_holds,
)
from test_mgmt_load_request_vtysh import (
    answers,
    descriptions,
    lo_text,
    mgmtd_ended,
    vtysh_run,
    write_file,
)

pytestmark = [pytest.mark.mgmtd]

L3VPN = '{"frr-services:services": {"l3vpn": [{"name": "%s", "vrf": "owed"}]}}\n'


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def popen_vtysh(node, args):
    "vtysh with args on node in the background: the process."
    return node.net.popen(
        ["vtysh"] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def ended(proc, what):
    "The exit status and output of the background vtysh proc."
    try:
        out, _ = proc.communicate(timeout=120)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    logger.info("%s:\n%s", what, out)
    return proc.returncode, out


def test_refused_line_named(tgen):
    """A line vtysh takes as mgmtd's that mgmtd refuses (a pipe action is
    no configuration): the request is refused with the line's number,
    running stays, the status is 1."""
    r1 = tgen.gears["r1"]
    before = descriptions(r1)
    path = write_file(
        r1,
        "f8.conf",
        "interface lo\n description refused\nexit\ninterface r1-eth0\n"
        " description a | b\nexit\n",
    )
    rc, out = vtysh_run(r1, "-f %s" % path)
    assert answers(out) == ["load-answer refused reason=classic-line line=5"], out
    assert rc == 1, out
    assert descriptions(r1) == before


def test_dirty_names_the_engine(tgen):
    """A candidate with changes not committed refuses the request, the
    answer names the engine, the changes stay, the status is 1."""
    r1 = tgen.gears["r1"]
    before = descriptions(r1)
    md_ok(
        r1,
        ["edit-config global", '/configure services l3vpn "D1" vrf d1', "quit-config"],
    )
    try:
        path = write_file(r1, "f9.conf", lo_text("dirty"))
        rc, out = vtysh_run(r1, "-f %s" % path)
        assert answers(out) == ["load-answer refused reason=dirty names=md-cli"], out
        assert rc == 1, out
        assert descriptions(r1) == before
    finally:
        md_ok(r1, ["edit-config global", "discard", "quit-config"])


def submits(node):
    """How often mgmtd took a load request's submit word (the vty logs every
    command). A busy answer does not end the request, it is not logged: a
    sender's submit taken again is its retry after a busy answer."""
    return mgmtd_log(node).count("XFRR_load_submit ")


def test_busy_retried_to_its_bound(tgen):
    """A load while another one's commit runs is answered busy: vtysh
    says once whom it waits for and tries again, after its bound it
    prints the holder and exits 1; one that is still trying when the
    first ends commits."""
    r1 = tgen.gears["r1"]
    hold(r1)
    first = popen_vtysh(r1, ["-f", write_file(r1, "b1.conf", lo_text("first"))])
    later = None
    try:
        wait(lambda: zebra_holds(r1), "the first load's commit did not reach zebra")
        start = time.monotonic()
        rc, out = vtysh_run(r1, "-f %s" % write_file(r1, "b2.conf", lo_text("second")))
        took = time.monotonic() - start
        assert rc == 1, out
        got = answers(out)
        assert len(got) == 1 and got[0].startswith("load-answer busy holder=load:"), out
        waits = [w for w in out.splitlines() if " waits: mgmtd is held by " in w]
        assert len(waits) == 1 and waits[0].startswith("% the load of "), out
        assert waits[0].endswith(" held by " + got[0].split("holder=")[1]), out
        assert took >= 50, "vtysh stopped trying after %.1f s" % took

        taken = submits(r1)
        later = popen_vtysh(r1, ["-f", write_file(r1, "b3.conf", lo_text("third"))])
        wait(
            lambda: None if submits(r1) > taken + 1 else "no submit sent again",
            "the third load was not answered busy",
        )
    finally:
        release(r1)
    rc, out = ended(first, "first load")
    assert rc == 0 and answers(out) == ["load-answer committed"], out
    rc, out = ended(later, "third load")
    assert rc == 0 and answers(out) == ["load-answer committed"], out
    assert descriptions(r1).get("lo") == "third", descriptions(r1)


def test_busy_past_the_bound_ends_before_the_lines(tgen):
    """A load busy past its bound ends at mgmtd before the other daemons
    get their lines: vtysh closes its connection, mgmtd ends the request
    it kept for another submit and logs it. vtysh runs under gdb and stops
    where the other daemons' lines of the file begin (not those of its own
    vtysh.conf, read first: 't' at 1 is /tmp); the busy answer is what it
    reports, status 1."""
    r1 = tgen.gears["r1"]
    # the first load is held: the only request that can end meanwhile
    gone = "Configuration load of session-id [0-9]* txn-id [0-9]* ended: "
    log = os.path.join(r1.gearlogdir, "mgmtd.log")
    hold(r1)
    first = popen_vtysh(r1, ["-f", write_file(r1, "b4.conf", lo_text("first"))])
    try:
        wait(lambda: zebra_holds(r1), "the first load's commit did not reach zebra")
        before = len(re.findall(gone, mgmtd_log(r1)))
        path = write_file(r1, "b5.conf", lo_text("second"))
        out = r1.cmd(
            "gdb -q -batch -ex 'handle SIGPIPE nostop noprint pass'"
            " -ex 'break vtysh_apply_lines if config_file_path[1] == 116' -ex run"
            " -ex 'shell for i in $(seq 50); do"
            ' [ $(grep -c "%s" %s) -gt %d ] && break; sleep 0.2; done;'
            ' echo "ended at the lines: $(grep -c "%s" %s)"\''
            " -ex continue -ex 'print $_exitcode' --args vtysh --no-fork -f %s 2>&1"
            % (gone, log, before, gone, log, path)
        )
        logger.info("vtysh under gdb:\n%s", out)
    finally:
        release(r1)
    rc, first_out = ended(first, "first load")
    assert rc == 0 and answers(first_out) == ["load-answer committed"], first_out
    got = answers(out)
    assert len(got) == 1 and got[0].startswith("load-answer busy holder=load:"), out
    assert re.search(r"^\$1 = 1$", out, re.M), out
    at_lines = re.search(r"^ended at the lines: (\d+)$", out, re.M)
    assert at_lines, "vtysh never got to the other daemons' lines:\n" + out
    assert int(at_lines.group(1)) == before + 1, (
        "mgmtd still held the busy request when the lines began:\n" + out
    )


def test_sender_killed_after_submit(tgen):
    """vtysh killed while its submitted load commits: the load commits,
    its answer is in mgmtd's log."""
    r1 = tgen.gears["r1"]
    before = mgmtd_ended(r1, "load-answer committed")
    hold(r1)
    proc = popen_vtysh(r1, ["-f", write_file(r1, "k1.conf", lo_text("killed"))])
    try:
        wait(lambda: zebra_holds(r1), "the load's commit did not reach zebra")
        proc.kill()
        proc.wait(timeout=30)
    finally:
        release(r1)
    wait(
        lambda: (
            None if mgmtd_ended(r1, "load-answer committed") > before else "not logged"
        ),
        "the answer of the load whose sender was killed is not in the log",
    )
    assert descriptions(r1).get("lo") == "killed", descriptions(r1)


def test_sender_killed_before_submit(tgen):
    """vtysh killed after the begin and the chunks, before the submit:
    mgmtd drops the request, running stays, the next load commits. vtysh
    stops where it writes any line to a daemon, when the line is the
    submit word ("XFRR_load_submit": 'l' at 5, 's' at 10)."""
    r1 = tgen.gears["r1"]
    before = descriptions(r1)
    path = write_file(r1, "k2.conf", lo_text("never-submitted"))
    out = r1.cmd(
        "gdb -q -batch -ex 'handle SIGPIPE nostop noprint pass'"
        " -ex 'break vtysh_client_run if line[5] == 108 && line[10] == 115'"
        " -ex run -ex kill --args vtysh -f %s 2>&1" % path
    )
    logger.info("vtysh under gdb:\n%s", out)
    assert "XFRR_load_submit" in out, "vtysh did not stop before its submit:\n" + out
    assert answers(out) == [], out
    assert descriptions(r1) == before

    rc, out = vtysh_run(r1, "-f %s" % write_file(r1, "k3.conf", lo_text("after")))
    assert rc == 0 and answers(out) == ["load-answer committed"], out
    assert descriptions(r1).get("lo") == "after", descriptions(r1)


def initial_config(node, daemon):
    "daemon's Initial-Config line of `show mgmt backend-adapter all`."
    current = None
    for line in node.vtysh_cmd("show mgmt backend-adapter all").splitlines():
        key, _, value = line.partition(":")
        if key.strip() == "Client":
            current = value.strip()
        elif key.strip() == "Initial-Config" and current == daemon:
            return value.strip()
    return None


def test_backend_registers_during_a_load(tgen):
    """staticd starts while a load holds running: it gets its first
    configuration after the load, with the load's model-driven part."""
    r1 = tgen.gears["r1"]
    path = write_file(
        r1,
        "s1.conf",
        lo_text("owed") + "yang-config json\n" + L3VPN % "OWED",
    )
    r1.net.killRouterDaemons(["staticd"])
    hold(r1)
    proc = popen_vtysh(r1, ["-f", path])
    try:
        wait(lambda: zebra_holds(r1), "the load's commit did not reach zebra")
        error = r1.net.startRouterDaemons(["staticd"], replay_config=False)
        assert error == "", "starting staticd: %s" % error
    finally:
        release(r1)
    rc, out = ended(proc, "the load")
    assert rc == 0 and answers(out) == ["load-answer committed"], out
    wait(
        lambda: (
            None
            if initial_config(r1, "staticd") == "sent"
            else "staticd: %s" % initial_config(r1, "staticd")
        ),
        "staticd did not get its first configuration",
    )
    assert descriptions(r1).get("lo") == "owed", descriptions(r1)
    running = r1.vtysh_cmd(
        "show mgmt datastore-contents running xpath /frr-services:services json"
    )
    assert "OWED" in running, running


def test_backend_lost_during_the_apply(tgen):
    """zebra ends while it applies the load: the load is committed with
    problems, zebra named, the status is 2. Last: zebra does not come
    back."""
    r1 = tgen.gears["r1"]
    hook(r1, "zebra", HOLD)
    proc = popen_vtysh(r1, ["-f", write_file(r1, "z1.conf", lo_text("lost"))])
    wait(lambda: held(r1, "zebra"), "the load's apply did not reach zebra")
    zebra = [p for name, p in r1.net.listDaemons() if name == "zebra"]
    assert len(zebra) == 1, "zebra: %s" % zebra
    assert zebra[0].signal(signal.SIGKILL), "zebra ended before SIGKILL"
    r1.net.daemonsEndedByTest(["zebra"])
    rc, out = ended(proc, "the load")
    got = answers(out)
    assert len(got) == 1, out
    match = re.match(r"load-answer committed-with-problems names=(\S+)$", got[0])
    assert match and "zebra" in match.group(1).split(","), out
    assert rc == 2, out


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
