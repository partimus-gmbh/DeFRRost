#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A batch of classic commands in bgpd's own vty and a commit of mgmtd in the
middle of it.

r1 runs bgpd --model. A session of bgpd's vty socket (the one vtysh uses,
lib/vty_recorder.py) starts a batch (XFRR_start_configuration) and stages
the description of an interface (frr-interface, which bgpd's vty holds
itself): the command waits for its commit in the shared candidate. mgmtd commits a BGP change meanwhile, which bgpd applies to
running and to its subtrees of the shared candidate
(be_client_shared_candidate_sync(), lib/mgmt_be_client.c). Then the batch
ends (XFRR_end_configuration), or the session closes with the batch still
open. Both the staged command and the BGP change must hold: the batch is
neither dropped as stale nor committed over the BGP subtree of mgmtd.

The session runs in a child process inside the router (SESSION below). It
and the test take turns through two FIFOs, and the child hands its replies
back through a third: no step waits for a time.
"""

import json
import os

import pytest
from lib import topotest, vty_recorder
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"
# A classic command of bgpd's own vty that waits for its commit in a batch,
# read back from bgpd's running configuration: the first test sets the
# description five, the batches three and four
IFNAME = "r1-eth0"


def description_lines(text):
    "The lines that set the description of IFNAME, back to the config node."
    return ["interface %s" % IFNAME, "description %s" % text, "exit"]


# bounds a FIFO step: it fails the test rather than hang it
FIFO_WAIT = "timeout 120 "

# The child: argv is the topotests directory, the FIFOs staged, go and
# result, how the batch ends ("end" or "close") and the lines it stages,
# separated by ";".
SESSION = r"""
import json, sys

sys.path.insert(0, sys.argv[1])
from lib.vty_recorder import Session, text

staged, go, result, ending, commands = sys.argv[2:7]
replies = {}
session = Session.connect("bgpd")
try:
    starts = ["enable", "configure terminal", "XFRR_start_configuration"]
    for line in starts + commands.split(";"):
        reply = session.run(line)
        replies[line] = [text(reply.output), reply.code]
    with open(staged, "w") as fifo:
        fifo.write("staged\n")
    with open(go) as fifo:
        fifo.read()
    if ending == "end":
        for line in ("XFRR_end_configuration", "end"):
            reply = session.run(line)
            replies[line] = [text(reply.output), reply.code]
finally:
    session.close()
with open(result, "w") as fifo:
    fifo.write(json.dumps(replies))
"""


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def bgpd_session(router, lines):
    """lines, after enable, in one session of bgpd's own vty socket: the
    replies of lines as [text, code]. vtysh is not in between: its `show
    running-config` merges what the daemons print with its own lines."""
    steps = [["s", "bgpd", line] for line in ["enable"] + lines]
    replies = vty_recorder.run_steps(router, steps)[1:]
    return [[vty_recorder.text(reply.output), reply.code] for reply in replies]


def bgpd_description(router):
    """The description of IFNAME in bgpd's running configuration
    (show configuration running), None without one."""
    out = bgpd_session(router, ["show configuration running json"])[0][0]
    tree = json.loads(out) if out.strip() else {}
    for entry in tree.get("frr-interface:lib", {}).get("interface", []):
        if entry.get("name") == IFNAME:
            return entry.get("description")
    return None


def state_text(router):
    "bgpd's state as the text of the classic commands, lines stripped."
    out = router.vtysh_cmd("show bgp state-text")
    return [line.strip() for line in out.splitlines()]


def batch_around_a_commit(router, ending, lines, path, data):
    """The child stages lines in a batch of bgpd's vty, mgmtd commits data
    (a merge at path), the batch ends as ending says. Returns the
    child's replies and bgpd's description of IFNAME between the staging and
    the commit of mgmtd."""
    fifos = {
        name: "/tmp/shared-candidate.%s" % name for name in ("staged", "go", "result")
    }
    script = topotest.get_file(SESSION)
    router.cmd_raises(
        "chmod 0644 %s; rm -f %s; mkfifo %s"
        % (script, " ".join(fifos.values()), " ".join(fifos.values()))
    )
    router.cmd_raises(
        "setsid python3 %s %s %s %s %s %s '%s' > /tmp/shared-candidate.log 2>&1"
        " < /dev/null &"
        % (
            script,
            os.path.dirname(CWD),
            fifos["staged"],
            fifos["go"],
            fifos["result"],
            ending,
            ";".join(lines),
        )
    )
    router.cmd_raises(FIFO_WAIT + "cat " + fifos["staged"])
    staged = bgpd_description(router)
    edit_ok(router, "merge", path, data)
    router.cmd_raises(FIFO_WAIT + "sh -c 'echo go > %s'" % fifos["go"])
    out = router.cmd_raises(FIFO_WAIT + "cat " + fifos["result"])
    return json.loads(out), staged


def test_bgpd_is_a_backend(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    # the start for the batches: bgpd holds the description five
    lines = ["configure terminal"] + description_lines("five") + ["end"]
    for output, code in bgpd_session(r1, lines):
        assert code == 0, "code %s: %s" % (code, output)
    assert bgpd_description(r1) == "five"


def test_a_batch_that_ends_after_a_commit_of_mgmtd(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    replies, staged = batch_around_a_commit(
        r1,
        "end",
        description_lines("three"),
        BGP,
        {MODULE: {"autonomous-system": 65001}},
    )
    for line, (output, code) in replies.items():
        assert code == 0, "%r: code %s: %s" % (line, code, output)
    # the staged description is not applied, the one committed before it is
    why = "the staged command did not wait: description %s" % staged
    assert staged == "five", why
    assert bgpd_description(r1) == "three", "the batch was lost: %s" % replies
    assert "router bgp 65001" in state_text(r1), "the commit of mgmtd was undone"


def test_a_session_that_closes_in_its_batch_after_a_commit_of_mgmtd(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    replies, staged = batch_around_a_commit(
        r1,
        "close",
        description_lines("four"),
        TOP,
        {MODULE: {"view": [{"name": "v1", "autonomous-system": 65010}]}},
    )
    for line, (output, code) in replies.items():
        assert code == 0, "%r: code %s: %s" % (line, code, output)
    why = "the staged command did not wait: description %s" % staged
    assert staged == "three", why
    assert bgpd_description(r1) == "four", "the batch was lost: %s" % replies
    shown = state_text(r1)
    assert "router bgp 65010 view v1" in shown, "the commit of mgmtd was undone"
    assert "router bgp 65001" in shown, "the commit of mgmtd was undone"
