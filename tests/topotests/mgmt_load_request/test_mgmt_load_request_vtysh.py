#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A file loaded by vtysh: mgmtd's share goes as one load request.

vtysh reads the file once, captures mgmtd's share with a parse that sends
nothing, submits it as one request and prints mgmtd's answer, the line
"load-answer ...". Only then do the other daemons get their lines, mgmtd
left out, whatever the answer was. Each case runs the real vtysh: `-f`
with and without a fork (a merge), `copy FILE running-config` (a merge),
`-b` (a replace), a file whose share changes nothing, and a file with a
line no command matches (nothing is submitted, the other daemons still get
their lines).
"""

import json
import os
import re

import pytest
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
ENDED = r"Configuration load of session-id \d+ txn-id \d+ ended: %s$"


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


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def write_file(node, name, text):
    "Write text to the file name in node's log directory, its path."
    path = os.path.join(node.gearlogdir, name)
    with open(path, "w") as f:
        f.write(text)
    return path


def vtysh_run(node, args):
    "vtysh with args on node: its exit status and its output."
    out = node.cmd('vtysh %s 2>&1; echo "rc=$?"' % args)
    lines = out.rstrip().splitlines()
    logger.info("vtysh %s:\n%s", args, out)
    assert lines and lines[-1].startswith("rc="), out
    return int(lines[-1][3:]), "\n".join(lines[:-1])


def answers(out):
    "The answer lines vtysh printed."
    return [line.strip() for line in out.splitlines() if "load-answer" in line]


def descriptions(node):
    out = node.vtysh_cmd(
        "show mgmt datastore-contents running xpath /frr-interface:lib json"
    )
    tree = json.loads(out).get("frr-interface:lib", {}) if out.strip() else {}
    return {i["name"]: i.get("description") for i in tree.get("interface", [])}


def mgmtd_ended(node, answer):
    "How often mgmtd logged a load request that ended with answer."
    with open(
        os.path.join(node.gearlogdir, "mgmtd.log"), encoding="utf-8", errors="replace"
    ) as f:
        text = f.read()
    return len(re.findall(ENDED % re.escape(answer), text, re.MULTILINE))


def lo_text(description):
    return "interface lo\n description %s\nexit\n" % description


def test_file_merge_is_one_request(tgen):
    """`vtysh -f` with a fork: mgmtd's share is one request, its answer is
    printed before the daemons' vtysh fork."""
    r1 = tgen.gears["r1"]
    before = mgmtd_ended(r1, "load-answer committed")
    path = write_file(r1, "f1.conf", lo_text("viaf"))
    rc, out = vtysh_run(r1, "-f %s" % path)
    assert rc == 0, out
    assert answers(out) == ["load-answer committed"], out
    assert out.index("load-answer") < out.index("Waiting for children"), out
    assert descriptions(r1).get("lo") == "viaf", descriptions(r1)
    assert mgmtd_ended(r1, "load-answer committed") == before + 1


def test_file_again_is_unchanged(tgen):
    "The same file again changes nothing: committed unchanged, status 0."
    r1 = tgen.gears["r1"]
    path = os.path.join(r1.gearlogdir, "f1.conf")
    rc, out = vtysh_run(r1, "-f %s" % path)
    assert rc == 0, out
    assert answers(out) == ["load-answer committed unchanged"], out
    assert descriptions(r1).get("lo") == "viaf", descriptions(r1)


def test_no_fork_merge(tgen):
    "`vtysh --no-fork -f`: the same request, the same answer."
    r1 = tgen.gears["r1"]
    path = write_file(r1, "f2.conf", lo_text("nofork"))
    rc, out = vtysh_run(r1, "--no-fork -f %s" % path)
    assert rc == 0, out
    assert answers(out) == ["load-answer committed"], out
    assert descriptions(r1).get("lo") == "nofork", descriptions(r1)


def test_unmatched_line_submits_nothing(tgen):
    """A line no command matches: nothing goes to mgmtd, the other daemons
    get their lines, the status is the request's, 1."""
    r1 = tgen.gears["r1"]
    for fork in ("", "--no-fork "):
        holdtime = 1601 if fork else 1602
        path = write_file(
            r1,
            "f3.conf",
            lo_text("never")
            + "no-such-command 1\nevpn mh mac-holdtime %d\n" % holdtime,
        )
        rc, out = vtysh_run(r1, "%s-f %s" % (fork, path))
        assert rc == 1, out
        assert answers(out) == [], out
        assert descriptions(r1).get("lo") == "nofork", descriptions(r1)
        zebra = r1.vtysh_cmd("show running-config zebra")
        assert "evpn mh mac-holdtime %d" % holdtime in zebra, zebra


def test_copy_is_one_request(tgen):
    "`copy FILE running-config` merges mgmtd's share as one request."
    r1 = tgen.gears["r1"]
    path = write_file(r1, "f4.conf", lo_text("viacopy"))
    rc, out = vtysh_run(r1, "-c 'copy %s running-config'" % path)
    assert answers(out) == ["load-answer committed"], out
    assert rc == 0, out
    assert descriptions(r1).get("lo") == "viacopy", descriptions(r1)


def test_boot_replaces(tgen):
    """`vtysh -b` replaces mgmtd's share with frr.conf's: what the file
    lacks goes."""
    r1 = tgen.gears["r1"]
    saved = r1.cmd_raises("cat /etc/frr/frr.conf")
    saved += "" if saved.endswith("\n") else "\n"
    r1.cmd_raises(
        "printf 'interface r1-eth0\\n description booted\\nexit\\n' > /etc/frr/frr.conf"
    )
    try:
        rc, out = vtysh_run(r1, "-b")
    finally:
        r1.cmd_raises("cat > /etc/frr/frr.conf << 'EOF'\n%sEOF" % saved)
    assert rc == 0, out
    assert answers(out) == ["load-answer committed"], out
    got = descriptions(r1)
    assert got.get("r1-eth0") == "booted" and not got.get("lo"), got
