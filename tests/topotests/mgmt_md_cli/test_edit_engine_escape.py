#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A remove by XPath is admitted for the engine of the XPath's first module,
and it cannot reach the data of the other engine: an XPath that starts in
a model-driven module and leads into a legacy one, by a parent step or by
a union, is undone and refused. The legacy interface stays in the
candidate, the mark of a candidate that may differ stays as it was.

Sent by the MD-CLI's edit line and by the native frontend's edit of the
candidate. Data of the MD-CLI's edit is held to the same.
"""

import json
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
LO = "/frr-interface:lib/interface[name='lo']"
ESCAPES = [
    KEY_CHAINS + "/.." + LO,
    KEY_CHAINS + "/key-chain[name='NONE']|" + LO,
]
SHOW = (
    "vtysh -c 'show mgmt datastore-contents candidate xpath /frr-interface:lib json'"
    " -c 'show mgmt datastore-contents candidate xpath %s json'" % KEY_CHAINS
)
NOT_MD = "of frr-interface:lib, which is not model-driven"
OUTSIDE = "reaches modules outside the md-cli of its xpath"

# The prompt's line before "admin@r1# ": its mark and its place.
PROMPT = re.compile(r"^(\*?)\(gl\)\[(.*)\]\nadmin@r1# ", re.M)


def mark(out):
    "The mark of the last prompt in out."
    found = PROMPT.findall(out)
    assert found, out
    return found[-1][0]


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


def test_remove_cannot_leave_its_engine(tgen):
    r1 = tgen.gears["r1"]
    steps = [
        {"send": "/!md-cli"},
        {"send": "edit-config global"},
        {"send": '/configure key-chains key-chain "KC"'},
        {"shell": SHOW},
    ]
    for xpath in ESCAPES:
        steps += [
            {"send": "edit remove " + xpath},
            {"shell": SHOW},
            {
                "shell": "%s --edit remove %s --candidate"
                % (FE_CLIENT, shlex.quote(xpath))
            },
            {"shell": SHOW},
            {"send": "pwd"},
        ]
    steps += [{"send": "discard"}, {"send": "quit-config"}]
    res = terminal(r1, steps)

    before = res[3]
    assert '"lo"' in before and '"KC"' in before, before
    assert mark(res[2]) == "*", res[2]
    for i in range(len(ESCAPES)):
        line, show1, nat, show2, pwd = res[4 + 5 * i : 9 + 5 * i]
        assert NOT_MD in line and mark(line) == "*", line
        assert nat.startswith("REFUSED") and OUTSIDE in nat, nat
        assert show1 == before, (before, show1)
        assert show2 == before, (before, show2)
        assert mark(pwd) == "*", pwd


def test_data_cannot_leave_its_engine(tgen):
    """Data that holds a legacy module beside the key chains is refused
    before any of it is merged, and leaves the candidate unmarked. Data the
    candidate holds already marks it, until a commit finds no difference."""
    chain = {"frr-key-chain:key-chains": {"key-chain": [{"name": "KD"}]}}
    legacy = {"frr-interface:lib": {"interface": [{"name": "dummy9"}]}}
    merge = "edit merge %s " % KEY_CHAINS
    res = terminal(
        tgen.gears["r1"],
        [
            {"send": "/!md-cli"},
            {"send": "edit-config global"},
            {"shell": SHOW},
            {"send": merge + json.dumps(dict(chain, **legacy))},
            {"shell": SHOW},
            {"send": merge + json.dumps(chain)},
            {"send": "commit"},
            {"send": merge + json.dumps(chain)},
            {"send": "commit"},
            {"send": "edit remove " + KEY_CHAINS},
            {"send": "commit"},
            {"send": "quit-config"},
        ],
    )
    assert NOT_MD in res[3] and mark(res[3]) == "", res[3]
    assert res[4] == res[2], (res[2], res[4])
    assert [mark(out) for out in res[5:11]] == ["*", "", "*", "", "*", ""], res[5:11]
