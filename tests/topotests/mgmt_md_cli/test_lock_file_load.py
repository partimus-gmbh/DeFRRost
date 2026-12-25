#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A file load is one load request, and it cannot start while another
session holds an engine:

- a file of text only, loaded while an exclusive MD-CLI session holds the
  model-driven candidate, waits for that session and names it, and loads
  once the session leaves;
- the vtysh whose own MD-CLI session is in the exclusive mode loads no
  file from its legacy CLI, a load would wait for that session: a load is
  one vtysh process of its own, `copy FILE running-config` is no command;
- a file of a YANG section only, and one whose text part has no
  configuration line, load their section.
"""

import json
import os
import re
import sys

import pytest
from lib.md_cli import terminal
from lib.mgmt_apply_order import wait
from lib.mgmt_edit import rejections
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.static_sids import sid_text
from lock_lib import (
    ROUTING,
    contents,
    l3vpn,
    names,
    reset,
    routing,
    services_data,
)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

DIVIDER = "yang-config json"
FILE = "/tmp/lock-load.conf"
OUT = "/tmp/lock-load.out"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"]
    )
    tgen.start_router()
    # a terminal of mgmtd's vty without a password
    tgen.gears["r1"].vtysh_cmd("configure terminal\nline vty\nno login", daemon="mgmtd")
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


HOLDERS = {"shell": "vtysh -c 'show mgmt datastore candidate'"}


def holder_of(text, engine):
    "The session id that holds engine's lock in the output of HOLDERS, None if free."
    for line in text.splitlines():
        found = re.search(r"Locked:\s+(\w+) Session-ID: (\d+) .*Engine: (\S+)", line)
        if found and found.group(3) == engine:
            return int(found.group(2)) if found.group(1) == "True" else None
    raise AssertionError("no lock of %s in:\n%s" % (engine, text))


def test_text_file_waits_for_exclusive_md_session(tgen):
    """An exclusive MD-CLI session holds the model-driven candidate with
    T45 not committed. A file of text only loaded meanwhile waits and
    names the session's id, and loads its sid once the session left.
    T45 is never committed."""
    r1 = tgen.gears["r1"]
    sid = "fcbb:bbbb:1:fe42::/64"
    write_daemon_file(r1, FILE, sid_text(sid))
    start = (
        "rm -f {0}; setsid sh -c 'timeout 120 vtysh -f {1} > {0} 2>&1;"
        " echo rc=$? >> {0}' < /dev/null > /dev/null 2>&1 &".format(OUT, FILE)
    )
    # until the load ended or printed why it waits, at most 60 s
    waiting = (
        "for i in $(seq 120); do grep -q rc= {0} && break;"
        " grep -q '^%' {0} && break; sleep 0.5; done; cat {0}".format(OUT)
    )
    ended = (
        "for i in $(seq 120); do grep -q rc= {0} && break; sleep 0.5; done;"
        " cat {0}".format(OUT)
    )
    try:
        res = terminal(
            r1,
            [
                {"send": "/!md-cli"},
                {"send": "edit-config exclusive"},
                {"send": l3vpn("T45")},
                HOLDERS,
                {"shell": start},
                {"shell": waiting},
                contents("running", ROUTING),
                {"send": "quit-config"},
                {"shell": ended},
            ],
        )
        holder = holder_of(res[3], "md-cli")
        assert holder is not None, "the exclusive session holds no lock:\n" + res[3]
        assert "rc=" not in res[5], (
            "a file load ran while an exclusive MD-CLI session held the "
            "model-driven candidate:\n" + res[5]
        )
        assert str(holder) in res[5], "the load does not name the holder %s:\n%s" % (
            holder,
            res[5],
        )
        assert sid not in res[6], "the load applied before the holder left"
        assert "rc=0" in res[8], res[8]
        assert sid in routing(r1), routing(r1)
        assert names(r1) == [] and names(r1, "candidate") == []
    finally:
        r1.cmd("rm -f %s %s" % (FILE, OUT))
        reset(r1, [sid])


def test_no_load_from_own_exclusive_session(tgen):
    """A vtysh in the exclusive mode of the MD-CLI switches to the legacy
    CLI and asks to copy a file of text to running: no such command, a
    load in this vtysh would wait for its own session. The SID stays out."""
    r1 = tgen.gears["r1"]
    sid = "fcbb:bbbb:1:fe43::/64"
    write_daemon_file(r1, FILE, sid_text(sid))
    try:
        res = terminal(
            r1,
            [
                {"send": "/!md-cli"},
                {"send": "edit-config exclusive"},
                {"send": "/!legacy-cli"},
                {"send": "copy %s running-config" % FILE},
                contents("running", ROUTING),
                {"send": "/!md-cli"},
                {"send": "quit-config"},
            ],
        )
        assert sid not in res[4], (
            "copy from the vtysh of an exclusive MD-CLI session loaded:\n" + res[3]
        )
        assert rejections(res[3]), "the copy was not refused:\n" + res[3]
        assert "Unknown command" in res[3], res[3]
    finally:
        r1.cmd("rm -f " + FILE)
        reset(r1, [sid])


def load_file(node, text):
    "vtysh -f of a file with text: exit status and output."
    write_daemon_file(node, FILE, text)
    status, out, err = node.net.cmd_status("timeout 120 vtysh -f " + FILE, warn=False)
    return status, out + err


def test_section_only_file(tgen):
    "A file of the divider and a section, no text: the section loads."
    r1 = tgen.gears["r1"]
    try:
        status, out = load_file(
            r1, DIVIDER + "\n" + json.dumps(services_data("T46")) + "\n"
        )
        assert status == 0 and not rejections(out), out
        assert names(r1) == ["T46"] and names(r1, "candidate") == ["T46"]
    finally:
        r1.cmd("rm -f " + FILE)
        reset(r1)


def test_empty_text_part(tgen):
    """A file whose text part has comments and empty lines only, then a
    section: the section loads."""
    r1 = tgen.gears["r1"]
    try:
        status, out = load_file(
            r1,
            "!\n! nothing but comments\n\n!\n"
            + DIVIDER
            + "\n"
            + json.dumps(services_data("T47"))
            + "\n",
        )
        assert status == 0 and not rejections(out), out
        assert names(r1) == ["T47"]
    finally:
        r1.cmd("rm -f " + FILE)
        reset(r1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
