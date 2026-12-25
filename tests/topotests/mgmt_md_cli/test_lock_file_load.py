#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A file load holds both engines from its start to its end.

vtysh loads a file in one session (configure terminal file-lock, the text
lines, XFRR_end_configuration, then the YANG section in a commit of its
own, end). Nothing of another session may come between its parts, and the
load cannot start while another session holds an engine:

- an MD-CLI commit between the load's text and its section is refused and
  names the load's session; after the load it commits;
- a file of text only, loaded while an exclusive MD-CLI session holds the
  model-driven candidate, waits for that session and names it, and loads
  once the session leaves;
- `copy FILE running-config` from the vtysh whose own MD-CLI session is in
  the exclusive mode is refused: the load would wait for that session;
- a file of a YANG section only, and one whose text part has no
  configuration line, load their section.
"""

import base64
import json
import os
import re
import sys

import pytest
from lib.md_cli import terminal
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
    names_in,
    reset,
    routing,
    services_data,
    sid_steps,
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
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def section_steps(data, replace=False):
    "The terminal steps that send data as the YANG section and load it."
    code = base64.b64encode(json.dumps(data).encode("utf-8")).decode("ascii")
    load = "XFRR_yang_section_load" + (" replace" if replace else "")
    return [{"send": "XFRR_yang_section_data " + code}, {"send": load}]


def md_commit(name):
    "A shell step: an exclusive MD-CLI session commits l3vpn name, then its status."
    line = l3vpn(name).replace('"', '\\"')
    return {
        "shell": 'vtysh -c /!md-cli -c "edit-config exclusive" -c "%s" -c commit'
        " -c quit-config 2>&1; echo rc=$?" % line
    }


# A shell step: the holders of the candidate's locks, as mgmtd shows them.
HOLDERS = {"shell": "vtysh -c 'show mgmt datastore candidate'"}


def holder_of(text, engine):
    "The session id that holds engine's lock in the output of HOLDERS, None if free."
    for line in text.splitlines():
        found = re.search(r"Locked:\s+(\w+) Session-ID: (\d+) .*Engine: (\S+)", line)
        if found and found.group(3) == engine:
            return int(found.group(2)) if found.group(1) == "True" else None
    raise AssertionError("no lock of %s in:\n%s" % (engine, text))


def test_md_commit_between_text_and_section(tgen):
    """A file load commits its text, then an MD-CLI commit of T43 is
    refused and names the load's session, then the load's section T44
    loads. After the load T43 commits."""
    r1 = tgen.gears["r1"]
    sid = "fcbb:bbbb:1:fe41::/64"
    try:
        res = terminal(
            r1,
            [
                {"send": "configure terminal file-lock"},
                {"send": "XFRR_start_configuration"},
            ]
            + sid_steps(sid)
            + [
                {"send": "XFRR_end_configuration"},
                HOLDERS,
                md_commit("T43"),
                contents("running"),
            ]
            + section_steps(services_data("T44"))
            + [contents("running"), {"send": "end"}],
        )
        assert not rejections(res[9]), res[9]
        load = holder_of(res[10], "legacy-cli")
        assert load is not None, "the load holds no lock:\n" + res[10]
        between = names_in(res[12])
        assert "T43" not in between, (
            "an MD-CLI commit went between the text and the section of a file "
            "load: running %s\n%s" % (between, res[11])
        )
        assert "rc=0" not in res[11] and rejections(res[11]), res[11]
        assert str(load) in res[11], "the refusal does not name the load %s:\n%s" % (
            load,
            res[11],
        )
        assert not rejections(res[14]), res[14]
        assert names_in(res[15]) == ["T44"], res[15]
        assert sid in routing(r1), routing(r1)
        out = r1.cmd(md_commit("T43")["shell"])
        assert "rc=0" in out and not rejections(out), out
        assert names(r1) == ["T43", "T44"], names(r1)
    finally:
        reset(r1, [sid])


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


def test_copy_refused_from_own_exclusive_session(tgen):
    """A vtysh in the exclusive mode of the MD-CLI switches to the legacy
    CLI and copies a file of text to running: refused, the load would wait
    for this vtysh's own session. The SID stays out."""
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
