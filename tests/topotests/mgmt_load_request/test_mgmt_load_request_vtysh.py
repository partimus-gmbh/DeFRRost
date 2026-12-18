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
with and without a fork (a merge), `-b` (a replace), a file whose share
changes nothing, and a file with a line no command matches (nothing is
submitted, the other daemons still get their lines). A load is one vtysh
process: `copy FILE running-config` is no command. `--load-mgmtd-replace
-f` sends mgmtd's share alone as a replace without its direct lines,
connects to mgmtd alone, exits 0, 2, 1 or 3, and takes no option that
leaves mgmtd out. A file that holds a NUL byte is not loaded, as one
that cannot be read.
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


def test_copy_to_running_is_no_command(tgen):
    """A load is one vtysh process: `copy FILE running-config` is no
    command and loads nothing, `vtysh -f` loads the same file as one
    request."""
    r1 = tgen.gears["r1"]
    path = write_file(r1, "f4.conf", lo_text("viacopy"))
    rc, out = vtysh_run(r1, "-c 'copy %s running-config'" % path)
    assert rc != 0, out
    assert "Unknown command" in out, out
    assert answers(out) == [], out
    assert descriptions(r1).get("lo") != "viacopy", descriptions(r1)
    rc, out = vtysh_run(r1, "-f %s" % path)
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


def mgmtd_running(node):
    return node.cmd("vtysh -d mgmtd -c 'show running-config' 2>&1")


def test_mgmtd_replace_alone(tgen):
    """`--load-mgmtd-replace -f`: mgmtd's share alone, a replace, its
    direct lines not run, nothing to any other daemon."""
    r1 = tgen.gears["r1"]
    path = write_file(
        r1,
        "f5.conf",
        lo_text("alone") + "evpn mh mac-holdtime 1701\nbanner motd line replace-skip\n",
    )
    rc, out = vtysh_run(r1, "--load-mgmtd-replace -f %s" % path)
    assert rc == 0, out
    assert answers(out) == ["load-answer committed"], out
    got = descriptions(r1)
    assert got.get("lo") == "alone" and not got.get("r1-eth0"), got
    zebra = r1.vtysh_cmd("show running-config zebra")
    assert "evpn mh mac-holdtime 1701" not in zebra, zebra
    assert "replace-skip" not in mgmtd_running(r1)

    rc, out = vtysh_run(r1, "--load-mgmtd-replace -f %s" % path)
    assert rc == 0, out
    assert answers(out) == ["load-answer committed unchanged"], out


def test_mgmtd_replace_connects_to_mgmtd_alone(tgen):
    """`--load-mgmtd-replace -f` connects to mgmtd alone: zebra's socket
    path holding no socket stops nothing, the replace commits."""
    r1 = tgen.gears["r1"]
    path = write_file(r1, "f6.conf", lo_text("unbroken"))
    sock = "/var/run/frr/zebra.vty"
    r1.cmd_raises("mv %s %s.away && touch %s" % (sock, sock, sock))
    try:
        rc, out = vtysh_run(r1, "--load-mgmtd-replace -f %s" % path)
    finally:
        r1.cmd_raises("rm -f %s && mv %s.away %s" % (sock, sock, sock))
    assert rc == 0, out
    assert answers(out) == ["load-answer committed"], out
    assert descriptions(r1).get("lo") == "unbroken", descriptions(r1)


def test_mgmtd_replace_runs_no_handler_of_vtysh(tgen):
    """The parse that captures mgmtd's share runs no handler of vtysh's
    own but those that only move the node: `output file` in a file opens
    nothing in a replace of mgmtd's share, and the replace commits."""
    r1 = tgen.gears["r1"]
    written = "/tmp/vtysh-output-file"
    r1.cmd("rm -f " + written)
    path = write_file(r1, "f7.conf", "output file %s\n" % written + lo_text("nofile"))
    rc, out = vtysh_run(r1, "--load-mgmtd-replace -f %s" % path)
    assert rc == 0, out
    assert answers(out) == ["load-answer committed"], out
    assert descriptions(r1).get("lo") == "nofile", descriptions(r1)
    listed = r1.cmd("ls %s 2>&1" % written)
    assert "No such file" in listed, "the capture opened the output file: " + listed


def test_mgmtd_replace_not_submitted(tgen):
    """A line no command matches, or a file that cannot be read: nothing is
    submitted, the status is 1."""
    r1 = tgen.gears["r1"]
    before = descriptions(r1)
    path = write_file(r1, "f6.conf", lo_text("never") + "no-such-command 1\n")
    for name in (path, os.path.join(r1.gearlogdir, "no-such.conf")):
        rc, out = vtysh_run(r1, "--load-mgmtd-replace -f %s" % name)
        assert rc == 1, out
        assert answers(out) == [], out
        assert "mgmtd's share of %s was not submitted" % name in out, out
        assert descriptions(r1) == before


def test_mgmtd_replace_section_not_one_object(tgen):
    """A section with bytes behind its object: the load is refused as a
    section refusal, the status is 1, running stays."""
    r1 = tgen.gears["r1"]
    before = descriptions(r1)
    path = write_file(
        r1, "f7.conf", lo_text("garbage") + "yang-config json\n{}GARBAGE\n"
    )
    rc, out = vtysh_run(r1, "--load-mgmtd-replace -f %s" % path)
    assert answers(out) == ["load-answer refused reason=section"], out
    assert rc == 1, out
    assert descriptions(r1) == before


def test_mgmtd_replace_excludes_leaving_mgmtd_out(tgen):
    "It takes no option that leaves mgmtd out, and needs a file."
    r1 = tgen.gears["r1"]
    path = os.path.join(r1.gearlogdir, "f5.conf")
    for args in (
        "--load-mgmtd-replace --deliver-not-mgmtd -f %s" % path,
        "--load-mgmtd-replace -d zebra -f %s" % path,
        "--load-mgmtd-replace -C -f %s" % path,
        "--load-mgmtd-replace -b",
        "--load-mgmtd-replace",
    ):
        rc, out = vtysh_run(r1, args)
        assert rc == 1, out
        assert answers(out) == [], out
        assert "--load-mgmtd-replace takes -f FILE, and none of" in out, out


@pytest.mark.parametrize(
    "how", ["-f %s", "--load-mgmtd-replace -f %s"], ids=["file", "mgmtd-replace"]
)
def test_file_with_a_nul_byte_is_not_loaded(tgen, how):
    """A file with a NUL byte behind its divider is not loaded at all:
    nothing is committed, no line reaches a daemon, and vtysh says and
    exits as for a file it cannot read (a directory)."""
    r1 = tgen.gears["r1"]
    before = descriptions(r1)
    committed = [
        mgmtd_ended(r1, a)
        for a in ("load-answer committed", "load-answer committed unchanged")
    ]
    path = os.path.join(r1.gearlogdir, "nul.conf")
    with open(path, "wb") as f:
        f.write(lo_text("nul").encode() + b"yang-config json\0GARBAGE\n")
    rc, out = vtysh_run(r1, how % path)
    assert "Could not read the configuration file %s" % path in out, out
    assert "NUL byte" in out, out
    assert answers(out) == [], out
    unreadable = os.path.join(r1.gearlogdir, "unreadable.d")
    os.makedirs(unreadable, exist_ok=True)
    rc_dir, out_dir = vtysh_run(r1, how % unreadable)
    assert "Could not read the configuration file" in out_dir, out_dir
    assert rc == rc_dir != 0, (rc, rc_dir, out, out_dir)
    assert descriptions(r1) == before
    assert committed == [
        mgmtd_ended(r1, a)
        for a in ("load-answer committed", "load-answer committed unchanged")
    ]
