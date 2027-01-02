#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A validate-only commit and the first configuration of a backend exclude
each other, as any commit and a first configuration do.

A native frontend validates its candidate with the candidate's lock only
(lib/fe_client.py, Session.commit()). While staticd applies its first
configuration, kept by `mgmt backend test hold-apply`, mgmtd refuses such
a validation as busy: it sends staticd nothing and staticd keeps its
connection and its first configuration. Once staticd has applied it, the
same validation succeeds.
"""

import copy
import json
import os
import shlex
import sys

import pytest
from lib import topotest
from lib.mgmt_apply_order import HOLD, RELEASE, apply_state, held, hook, wait
from lib.mgmt_edit import datastore
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import (
    LOADED,
    SID,
    held_ok,
    sid_ok,
    run_ok,
    startup_config,
    wait_first_config,
)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

PROPOSED = "fcbb:bbbb:1:fe08::/64"
BUSY = "held by mgmtd for the initial configuration of a backend"
# staticd's error when a second transaction comes while one is open
SECOND_TXN = "was in progress"

# A frontend session that locks the candidate, merges data at the root
# into it, validates it by a validate-only commit and takes the SID out
# of the candidate again. It prints VALID or REFUSED and mgmtd's reason.
VALIDATE = r"""
import socket, sys

sys.path.insert(0, sys.argv[1])
from lib import fe_client as fe

xpath, data = sys.argv[2:4]
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect("/var/run/frr/mgmtd_fe.sock")
sess = fe.Session(sock)
sess.lock(True, fe.CANDIDATE_DS)
with open(data, encoding="utf-8") as f:
    sess.edit("merge", "/", f.read(), candidate=True)
try:
    sess.commit(fe.COMMIT_ACTION_VALIDATE)
    print("VALID")
except fe.NativeMessageError as error:
    print("REFUSED %s" % error.errstr.decode("utf-8", "replace"))
sess.edit("remove", xpath, candidate=True)
sess.close()
"""


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    # the test loads frr.conf itself, late
    r1.net.skip_unified_vtysh = True
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def proposal(router):
    """The routing tree of running with the static SID of the configuration
    renamed to PROPOSED, written to a file, and the xpath of that SID. It
    concerns staticd only."""
    tree = datastore(router, "running", "/frr-routing:routing")
    proto = tree["frr-routing:routing"]["control-plane-protocols"][
        "control-plane-protocol"
    ][0]
    sids = proto["frr-staticd:staticd"]["segment-routing"]["srv6"]["static-sids"]
    assert [e["sid"] for e in sids["sid"]] == [SID], sids
    entry = copy.deepcopy(sids["sid"][0])
    entry["sid"] = PROPOSED
    sids["sid"] = [entry]
    path = os.path.join(router.gearlogdir, "proposed-sid.json")
    with open(path, "w", encoding="utf-8") as out:
        json.dump(tree, out)
    xpath = (
        "/frr-routing:routing/control-plane-protocols/control-plane-protocol"
        "[type='%s'][name='%s'][vrf='%s']/frr-staticd:staticd"
        "/segment-routing/srv6/static-sids/sid[sid='%s']"
        % (proto["type"], proto["name"], proto["vrf"], PROPOSED)
    )
    return path, xpath


def validate(router, data, xpath):
    "A validate-only commit of data through a native session: its answer."
    script = topotest.get_file(VALIDATE)
    out = router.cmd_raises(
        " ".join(
            shlex.quote(arg)
            for arg in ("python3", script, os.path.dirname(CWD), xpath, data)
        )
    )
    return out.strip()


def staticd_log(router):
    with open(os.path.join(router.gearlogdir, "staticd.log"), "rb") as log:
        return log.read().decode("utf-8", "replace")


def test_validate_while_a_first_config_is_applied(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_ok(r1)
    hook(r1, "staticd", HOLD)
    run_ok(r1, "vtysh -b -d mgmtd")
    assert startup_config(r1) == LOADED
    wait(lambda: held(r1, "staticd"), "staticd keeps the apply of its first config")

    data, xpath = proposal(r1)
    answer = validate(r1, data, xpath)
    assert answer.startswith("REFUSED") and BUSY in answer, (
        "a validate-only commit while staticd applies its first "
        "configuration was answered: %s" % answer
    )
    state = apply_state(r1, "staticd")
    assert state.get("connected") and state.get("held"), (
        "staticd lost the first configuration it applies: %s" % state
    )
    assert SECOND_TXN not in staticd_log(r1)

    hook(r1, "staticd", RELEASE)
    wait_first_config(r1)
    answer = validate(r1, data, xpath)
    assert answer == "VALID", answer
    assert SECOND_TXN not in staticd_log(r1)
    sid_ok(r1)
    assert PROPOSED not in json.dumps(
        datastore(r1, "candidate", "/frr-routing:routing")
    )
