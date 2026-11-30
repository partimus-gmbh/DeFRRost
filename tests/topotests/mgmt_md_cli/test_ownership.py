#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Module ownership: every YANG module belongs to one CLI engine, the MD-CLI
for a model-driven module, the legacy CLI for every other one. A commit
takes the locks of its engine only and commits only the modules its engine
owns, from the one shared candidate.

frr-services is model-driven, frr-staticd is not. Each test leaves one
engine's edits uncommitted in the candidate, or holds its locks, while the
other engine commits:

- a legacy command next to a global MD-CLI session with an edit not
  committed: the route is applied, the MD-CLI edit stays in the candidate
  and does not reach running;
- a legacy command that a backend refuses next to such a session: the
  legacy part of the candidate goes back to running, the MD-CLI edit stays;
- a legacy command and a file loaded with vtysh -f next to an exclusive
  MD-CLI session: both are applied, the exclusive session's edit is not;
- an MD-CLI commit while a legacy file load holds its locks and has a
  route pending: the commit takes, the pending route stays out of running
  until the file load ends.
"""

import json
import os

import pytest
from lib import topotest
from lib.md_cli import md_ok, terminal
from lib.mgmt_edit import datastore, rejections
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
ROUTING = "/frr-routing:routing"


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


#
# helpers
#


def l3vpn(name):
    "The MD-CLI line that adds l3vpn name with a VRF of the same name."
    return '/configure services l3vpn "%s" vrf %s' % (name, name.lower())


def contents(name, xpath):
    "A shell step: the configuration below xpath in datastore name, as JSON."
    return {
        "shell": "vtysh -c 'show mgmt datastore-contents %s xpath %s json'"
        % (name, xpath)
    }


def legacy(lines):
    "A shell step: lines in the legacy configuration mode of a vtysh -c run."
    args = " ".join("-c '%s'" % line for line in ["configure terminal"] + lines)
    return {"shell": "vtysh " + args}


def l3vpns(text):
    "The names of the l3vpn entries in the JSON of a contents() step."
    data = json.loads(text)
    return [e["name"] for e in data.get(MODULE, {}).get("l3vpn", [])]


def has_route(node, prefix):
    out = json.loads(node.vtysh_cmd("show ip route %s json" % prefix))
    return prefix in out


def expect_route(node, prefix, present=True):
    _, result = topotest.run_and_expect(
        lambda: has_route(node, prefix), present, count=30, wait=1
    )
    assert result == present, "%s: route %s %s" % (
        node.name,
        prefix,
        "missing" if present else "still there",
    )


def no_route(node, prefix):
    "Remove the static blackhole route to prefix."
    node.vtysh_cmd("configure terminal\nno ip route %s blackhole" % prefix)
    expect_route(node, prefix, False)


def services(node, name="running"):
    return datastore(node, name, ROOT).get(MODULE, {})


#
# tests
#


def test_legacy_commit_leaves_global_md_edits(tgen):
    """A legacy command commits the legacy modules only: the edit of a
    global MD-CLI session that is not committed stays in the candidate and
    does not reach running."""
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config global"},
            {"send": l3vpn("T40")},
            legacy(["ip route 198.51.100.0/24 blackhole"]),
            contents("running", ROOT),
            contents("candidate", ROOT),
            {"send": "discard"},
            {"send": "quit-config"},
        ],
    )
    assert not rejections(res[3]), res[3]
    expect_route(r1, "198.51.100.0/24")
    assert "T40" not in l3vpns(res[4]), (
        "a legacy commit took the MD-CLI edit: " + res[4]
    )
    assert "T40" in l3vpns(res[5]), "the MD-CLI edit left the candidate: " + res[5]
    assert services(r1) == {}
    assert services(r1, "candidate") == {}
    no_route(r1, "198.51.100.0/24")


def test_refused_legacy_commit_keeps_md_edits(tgen):
    """A legacy command that staticd refuses (a gateway next to the
    blackhole of 192.0.2.0/24) puts the legacy modules of the candidate back
    to running, and leaves the edit of a global MD-CLI session alone."""
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config global"},
            {"send": l3vpn("T41")},
            legacy(["ip route 192.0.2.0/24 10.10.10.1"]),
            contents("candidate", ROOT),
            contents("running", ROUTING),
            contents("candidate", ROUTING),
            {"send": "discard"},
            {"send": "quit-config"},
        ],
    )
    assert "blackhole and non-blackhole" in res[3], res[3]
    assert "T41" in l3vpns(res[4]), (
        "a refused legacy commit dropped the MD-CLI edit: " + res[4]
    )
    assert json.loads(res[5]) == json.loads(
        res[6]
    ), "the refused legacy edit stayed in the candidate:\nrunning %s\ncandidate %s" % (
        res[5],
        res[6],
    )
    assert services(r1, "candidate") == {}


def test_exclusive_md_leaves_legacy_free(tgen):
    """An exclusive MD-CLI session holds the locks of the MD-CLI only: a
    legacy command and a file loaded with vtysh -f are applied meanwhile,
    and neither takes the session's edit along."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("printf 'ip route 203.0.113.0/24 blackhole\\n' > /tmp/legacy.conf")
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config exclusive"},
            {"send": l3vpn("T42")},
            legacy(["ip route 198.51.100.0/24 blackhole"]),
            {"shell": "timeout 30 vtysh -f /tmp/legacy.conf; echo exit=$?"},
            contents("running", ROOT),
            {"send": "quit-config"},
        ],
    )
    assert "Exclusive mode" in res[1], res[1]
    assert not rejections(res[3]), res[3]
    assert "exit=0" in res[4] and not rejections(res[4]), res[4]
    expect_route(r1, "198.51.100.0/24")
    expect_route(r1, "203.0.113.0/24")
    assert "T42" not in l3vpns(res[5]), res[5]
    assert services(r1) == {}
    assert services(r1, "candidate") == {}
    no_route(r1, "198.51.100.0/24")
    no_route(r1, "203.0.113.0/24")


def test_md_commit_next_to_legacy_file_load(tgen):
    """A legacy file load holds the locks of the legacy CLI with a route
    pending: an MD-CLI commit takes meanwhile and leaves the route out of
    running, the end of the file load applies it."""
    r1 = tgen.gears["r1"]
    md_commit = (
        "vtysh -c '/!md-cli' -c 'edit-config exclusive' -c '%s'"
        " -c 'commit' -c 'quit-config'" % l3vpn("T43")
    )
    res = terminal(
        r1,
        [
            {"send": "configure terminal file-lock"},
            {"send": "XFRR_start_configuration"},
            {"send": "ip route 198.51.100.0/24 blackhole"},
            {"shell": md_commit},
            contents("running", ROUTING),
            {"send": "XFRR_end_configuration"},
            {"send": "end"},
        ],
    )
    assert not rejections(res[3]), res[3]
    assert [e["name"] for e in services(r1)["l3vpn"]] == ["T43"]
    assert "198.51.100.0/24" not in res[4], "an MD-CLI commit took the pending route"
    expect_route(r1, "198.51.100.0/24")

    md_ok(
        r1,
        [
            "edit-config exclusive",
            "delete /configure services",
            "commit",
            "quit-config",
        ],
    )
    assert services(r1) == {}
    no_route(r1, "198.51.100.0/24")
