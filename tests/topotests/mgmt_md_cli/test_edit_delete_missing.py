#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A delete or a remove by XPath of a node that is not there changes nothing:
`edit delete` is refused, `edit remove` succeeds, and in both cases the
candidate and the mark of a candidate that may differ stay as they were.

Each is sent by the MD-CLI's edit line and by the native frontend's edit,
once on a clean candidate and once on one that holds a change. The
candidate is read through another connection, the mark from the prompt.
A remove of a node that is there takes it out and nothing else.
"""

import os
import re
import shlex

import pytest
from lib.md_cli import terminal
from lib.mgmt_edit import FE_CLIENT
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

KEY_CHAINS = "/frr-key-chain:key-chains"
MISSING = KEY_CHAINS + "/key-chain[name='NONE']"
PRESENT = KEY_CHAINS + "/key-chain[name='KC']"
SHOW = "vtysh -c 'show mgmt datastore-contents candidate xpath %s json'" % KEY_CHAINS

# The prompt's line before "admin@r1# ": its mark and its place.
PROMPT = re.compile(r"^(\*?)\(gl\)\[(.*)\]\nadmin@r1# ", re.M)


def mark(out):
    "The mark of the last prompt in out."
    found = PROMPT.findall(out)
    assert found, out
    return found[-1][0]


def native(op, xpath):
    "A native edit of the candidate only, as a terminal step."
    return {
        "shell": "%s --edit %s %s --candidate" % (FE_CLIENT, op, shlex.quote(xpath))
    }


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


def missing_steps():
    "The four edits of a missing node, then the candidate and the prompt."
    return [
        {"send": "edit delete " + MISSING},
        {"shell": SHOW},
        {"send": "edit remove " + MISSING},
        {"shell": SHOW},
        native("delete", MISSING),
        {"shell": SHOW},
        native("remove", MISSING),
        {"shell": SHOW},
        {"send": "pwd"},
    ]


def check_missing(res, before, want_mark):
    "The results of missing_steps(): nothing changed, the mark as before."
    delete, show1, remove, show2, ndelete, show3, nremove, show4, pwd = res
    assert "%" in delete and mark(delete) == want_mark, delete
    assert "%" not in remove and mark(remove) == want_mark, remove
    assert ndelete.startswith("REFUSED"), ndelete
    assert "REFUSED" not in nremove, nremove
    for show in (show1, show2, show3, show4):
        assert show == before, (before, show)
    assert mark(pwd) == want_mark, pwd


def test_delete_of_a_missing_node(tgen):
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config global"},
            {"shell": SHOW},
        ]
        + missing_steps()
        + [
            {"send": '/configure key-chains key-chain "KC"'},
            {"shell": SHOW},
        ]
        + missing_steps()
        + [
            {"send": "edit remove " + PRESENT},
            {"shell": SHOW},
            {"send": "discard"},
            {"send": "quit-config"},
        ],
    )
    # a clean candidate: no mark before and after
    assert mark(res[1]) == "", res[1]
    clean = res[2]
    assert '"KC"' not in clean, clean
    check_missing(res[3:12], clean, "")
    # a candidate that holds a change: the mark stays
    assert "%" not in res[12] and mark(res[12]) == "*", res[12]
    changed = res[13]
    assert '"KC"' in changed, changed
    check_missing(res[14:23], changed, "*")
    # a remove of a node that is there takes it out
    assert "%" not in res[23], res[23]
    assert '"KC"' not in res[24], res[24]
    assert "%" not in res[25], res[25]
