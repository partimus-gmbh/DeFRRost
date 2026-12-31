#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A choice that changes its case in the candidate. The route distinguisher of
a bridge domain is one: auto-index, as2 or ipv4 (frr-services). RFC 7950
section 7.9: the creation of a node of one case deletes the nodes of the
other cases. So the last one written is the one that is there, whatever
wrote it (a line, edit, load merge, a native edit) and whether the other is
from the same session or committed: compare shows it as gone before the
commit, discard brings it back, and the commit takes the candidate. An edit
whose data holds two cases is refused and changes nothing.
"""

import json
import os

import pytest
from lib.md_cli import md, md_ok
from lib.mgmt_edit import datastore, mgmtd_sound, native_edit_ok, native_edit_refused
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
EVPN = ROOT + "/vpls[name='A']/domain[name='dc']/evpn"
LINE = '/configure services vpls "A" domain "dc" evpn rd '
FILE = "/tmp/choice-load.json"

CASES = {
    "auto-index": {"auto-index": 5},
    "as2": {"as2": {"administrator": 65000, "assigned-number": 7}},
    "ipv4": {"ipv4": {"administrator": "192.0.2.1", "assigned-number": 9}},
}
TWO = dict(CASES["auto-index"], **CASES["as2"])
# the lines that write each case
LINES = {
    "auto-index": [LINE + "auto-index 5"],
    "as2": [LINE + "as2 administrator 65000", LINE + "as2 assigned-number 7"],
    "ipv4": [LINE + "ipv4 administrator 192.0.2.1", LINE + "ipv4 assigned-number 9"],
}
# text that compare shows for a case, and for none of the others
SHOWN = {"auto-index": "auto-index", "as2": "65000", "ipv4": "192.0.2.1"}
PAIRS = [(a, b) for a in CASES for b in CASES if a != b]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"]
    )
    tgen.start_router()
    session(tgen.gears["r1"], ['/configure vrf "default" type underlay'])
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def dumps(data):
    return json.dumps(data, separators=(",", ":"))


def tree(rd):
    "The services with the bridge domain A in the domain dc, and its rd."
    evpn = {"vni": 10}
    if rd:
        evpn["rd"] = rd
    domain = {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
    vpls = {"name": "A", "domain": [{"name": "dc", "evpn": evpn}]}
    return {MODULE: {"domain": [domain], "vpls": [vpls]}}


def rd_of(node, name="running"):
    "The route distinguisher in a datastore, None where unset."
    data = datastore(node, name, ROOT)[MODULE]
    return data["vpls"][0]["domain"][0]["evpn"].get("rd")


def session(node, lines, end="commit"):
    "Lines in an exclusive session, all accepted: its output."
    return md_ok(node, ["edit-config exclusive"] + lines + [end, "quit-config"])


def start(node, rd):
    "running holds rd alone."
    session(node, ["edit replace %s %s" % (ROOT, dumps(tree(rd)))])
    assert rd_of(node) == rd


def merge(rd):
    return "edit merge %s/rd %s" % (EVPN, dumps({"frr-services:rd": rd}))


def changed(out, sign, case):
    "Whether compare shows a line of case with sign."
    return any(
        line.startswith(sign) and SHOWN[case] in line for line in out.splitlines()
    )


@pytest.mark.parametrize("first,second", PAIRS)
def test_lines_of_one_session(tgen, first, second):
    "Two cases by lines of one session: the last one stays, and commits."
    r1 = tgen.gears["r1"]
    start(r1, None)
    out = session(r1, LINES[first] + LINES[second] + ["compare"])
    assert changed(out, "+", second), out
    assert not changed(out, "+", first), out
    assert rd_of(r1) == CASES[second]
    mgmtd_sound(r1)


@pytest.mark.parametrize("first,second", PAIRS)
def test_line_over_the_committed_case(tgen, first, second):
    "compare shows the committed case as gone before the commit."
    r1 = tgen.gears["r1"]
    start(r1, CASES[first])
    out = session(r1, LINES[second] + ["compare"])
    assert changed(out, "-", first), out
    assert changed(out, "+", second), out
    assert rd_of(r1) == CASES[second]


@pytest.mark.parametrize("first,second", PAIRS)
def test_edits_of_one_session(tgen, first, second):
    "The same by edit merge."
    r1 = tgen.gears["r1"]
    start(r1, None)
    out = session(r1, [merge(CASES[first]), merge(CASES[second]), "compare"])
    assert changed(out, "+", second), out
    assert not changed(out, "+", first), out
    assert rd_of(r1) == CASES[second]


def test_load_merge_over_a_line(tgen):
    "A file that load merge reads takes the case of the session's line out."
    r1 = tgen.gears["r1"]
    start(r1, None)
    write_daemon_file(r1, FILE, dumps(tree(CASES["as2"])))
    session(r1, LINES["auto-index"] + ["load merge " + FILE])
    assert rd_of(r1) == CASES["as2"]


def test_discard_brings_the_case_back(tgen):
    "Nothing of the other case stays when the session drops its changes."
    r1 = tgen.gears["r1"]
    start(r1, CASES["auto-index"])
    session(r1, LINES["as2"], end="discard")
    assert rd_of(r1) == CASES["auto-index"]
    assert rd_of(r1, "candidate") == CASES["auto-index"]


def test_refused_line_keeps_the_case(tgen):
    "A line that is refused takes nothing out."
    r1 = tgen.gears["r1"]
    start(r1, CASES["auto-index"])
    line = LINE + "ipv4 administrator none"
    out = md(r1, ["edit-config exclusive", line, "compare", "commit", "quit-config"])
    assert "%" in out, out
    assert not changed(out, "-", "auto-index"), out
    assert rd_of(r1) == CASES["auto-index"]


def test_edit_with_two_cases(tgen):
    "Data of two cases is refused, by edit and by the native edit."
    r1 = tgen.gears["r1"]
    message = "two cases of one choice"
    start(r1, CASES["ipv4"])
    out = md(r1, ["edit-config exclusive", merge(TWO), "commit", "quit-config"])
    assert message in out, out
    assert rd_of(r1) == CASES["ipv4"]
    assert rd_of(r1, "candidate") == CASES["ipv4"]
    data = {"frr-services:rd": TWO}
    native_edit_refused(r1, "merge", EVPN + "/rd", data, message, [ROOT])


def test_native_edit_changes_the_case(tgen):
    "mgmtd's native edit, committed with it."
    r1 = tgen.gears["r1"]
    start(r1, CASES["ipv4"])
    for case in ("as2", "auto-index", "ipv4"):
        native_edit_ok(r1, "merge", EVPN + "/rd", {"frr-services:rd": CASES[case]})
        assert rd_of(r1) == CASES[case]
    mgmtd_sound(r1)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
