#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A line of the MD-CLI that fails changes nothing, also on a candidate whose
data tree is empty: the edit of a line creates the ancestors of what it
changes, and a failure removes them again.

A global session keeps its place below a list entry that a discard has
removed. A native session deletes the whole candidate, so its tree is
empty, and the session's commit finds nothing to commit. A line at the
kept place creates a key below the missing key chain and gives it an
algorithm that is checked only when the change is applied. The candidate
is read through another connection after the refused line, then the
session commits: running and the candidate must both hold no key chain.
"""

import os
import re

import pytest
from lib.md_cli import terminal
from lib.mgmt_edit import FE_CLIENT, datastore
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

KEY_CHAINS = "/frr-key-chain:key-chains"
SHOW_CANDIDATE = (
    "vtysh -c 'show mgmt datastore-contents candidate xpath %s json'" % KEY_CHAINS
)


# The prompt's line before "admin@r1# ": its mark and its place.
PROMPT = re.compile(r"^(\*?)\(gl\)\[(.*)\]\nadmin@r1# ", re.M)


def prompt(out):
    "The mark and the place of the last prompt in out."
    found = PROMPT.findall(out)
    assert found, out
    return found[-1]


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


def test_failed_line_on_empty_candidate(tgen):
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config global"},
            {"send": '/configure key-chains key-chain "KC"'},
            {"send": "discard"},
            {"shell": FE_CLIENT + " --edit delete / --candidate"},
            {"shell": SHOW_CANDIDATE},
            {"send": "commit"},
            {"send": "key 1 algorithm bogus"},
            {"shell": SHOW_CANDIDATE},
            {"send": "commit"},
            {"send": "quit-config"},
        ],
    )
    # the place below the key chain stays after the discard
    assert "%" not in res[2], res[2]
    assert prompt(res[3])[0] == "" and "KC" in prompt(res[3])[1], res[3]
    # the candidate's tree is empty, nothing to commit
    assert re.search(r"^CHANGED$", res[4], re.M), res[4]
    assert '"KC"' not in res[5], res[5]
    assert "%" not in res[6], res[6]
    assert prompt(res[6]) == prompt(res[3]), res[6]
    # the line is refused when its second change is applied
    assert "%" in res[7], res[7]
    # and it left nothing behind: not in the candidate, not in the prompt
    assert '"KC"' not in res[8], res[8]
    assert prompt(res[7]) == prompt(res[3]), res[7]
    # the commit after it decides on what the candidate holds
    assert "%" not in res[9], res[9]
    running = datastore(r1, "running", KEY_CHAINS)
    candidate = datastore(r1, "candidate", KEY_CHAINS)
    assert running == candidate, (running, candidate)
    assert "KC" not in str(candidate), candidate
