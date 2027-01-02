#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The startup configuration arrives as a load request.

frr.conf exists and no `vtysh -b` runs: mgmtd holds zebra's first
configuration until a load ends. A load answered busy ends nothing, the
replace that commits releases zebra, and mgmtd shows that before its
sender reads the answer. Then mgmtd restarts alone under zebra, which
holds configuration: a refused load completes the startup configuration
but does not make running whole, nor does a merge; a replace that changes
nothing does. After another restart a replace committed with problems (a
direct line fails) does too. After a last restart, while a load has begun and not
submitted, frame words outside the enable node and a chunk without a
request on another connection end no request: the startup configuration
stays incomplete until that load ends. The helpers are those of
test_mgmt_load_request.py.
"""

import json
import os
import re
import subprocess
import sys

import pytest
from lib import topotest
from lib.mgmt_apply_order import apply_state, wait
from lib.topogen import Topogen
from lib.topolog import logger

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from test_mgmt_load_request import (  # pylint: disable=unused-import
    CLIENT,
    client_cmd,
    descriptions,
    ended,
    frames,
    hold,
    load,
    payload,
    release,
    refused_without_request,
    replace_text,
    send,
    skip_on_failure,
    submit_answer,
    zebra_holds,
)

pytestmark = [pytest.mark.mgmtd]

WAITING = "waiting for a load of /etc/frr/frr.conf"
LOADED = "complete: a configuration load ended"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra"])
    # frr.conf is there, its load comes as a request of the test
    r1.net.skip_unified_vtysh = True
    tgen.start_router()
    with open(os.path.join(r1.gearlogdir, "load_client.py"), "w") as f:
        f.write(CLIENT)
    yield tgen
    tgen.stop_topology()


def adapters_text(node):
    return node.vtysh_cmd("show mgmt backend-adapter all")


def field(node, name):
    "mgmtd's line name of `show mgmt backend-adapter all`, None without one."
    found = re.search(r"^\s*%s:\s*(.*?)\s*$" % name, adapters_text(node), re.M)
    return found.group(1) if found else None


def zebra_initial(node):
    "zebra's Initial-Config line."
    current = None
    for line in adapters_text(node).splitlines():
        key, _, value = line.partition(":")
        if key.strip() == "Client":
            current = value.strip()
        elif key.strip() == "Initial-Config" and current == "zebra":
            return value.strip()
    return None


def wait_zebra(node, state):
    "zebra is connected and mgmtd shows its first configuration as state."

    def check():
        if not apply_state(node, "zebra").get("connected"):
            return "zebra is not connected"
        got = zebra_initial(node)
        return None if got == state else "zebra's Initial-Config: %s" % got

    ok, why = topotest.run_and_expect(check, None, count=60, wait=0.5)
    assert ok, "%s\n%s" % (why, adapters_text(node))


def gate_ok(node, startup, running):
    "mgmtd's Startup-Config and Running-Config lines, now: no wait."
    text = adapters_text(node)
    got = (field(node, "Startup-Config"), field(node, "Running-Config"))
    assert got[0] is not None and got[0].startswith(startup), text
    assert got[1] is not None and got[1].startswith(running), text


def restart_mgmtd(node):
    "mgmtd alone again, zebra keeps running and holds its configuration."
    node.net.killRouterDaemons(["mgmtd"])
    error = node.net.startRouterDaemons(["mgmtd"], replay_config=False)
    assert error == "", "starting mgmtd: %s" % error


def test_held_before_any_load(tgen):
    "No load came: zebra, which holds nothing, has no first configuration."
    r1 = tgen.gears["r1"]
    wait_zebra(r1, "held")
    gate_ok(r1, WAITING, "not whole")
    assert not apply_state(r1, "zebra").get("initialConfig")


def test_busy_is_not_terminal(tgen):
    """A load answered busy while another one's commit runs ends nothing:
    zebra stays held. The replace that commits releases it, and mgmtd
    shows the startup configuration complete and running whole as soon as
    the sender has the answer."""
    r1 = tgen.gears["r1"]
    hold(r1)
    first = r1.net.popen(
        client_cmd(r1, frames(payload(replace_text("first")))),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    second = None
    try:
        wait(lambda: zebra_holds(r1), "the first load's commit did not reach zebra")
        # the busy sender stays: one that goes ends its request
        second = r1.net.popen(
            client_cmd(r1, frames(payload(replace_text("second"))), "wait"),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        code, answer, text = submit_answer(json.loads(second.stdout.readline()))
        assert answer.startswith("load-answer busy holder=load:"), text
        gate_ok(r1, WAITING, "not whole")
        assert zebra_initial(r1) == "held", adapters_text(r1)
    finally:
        release(r1)
        out, _ = first.communicate(timeout=60)
    try:
        logger.info("first load: %s", out)
        code, answer, text = submit_answer(json.loads(out))
        assert answer == "load-answer committed", text
        gate_ok(r1, LOADED, "whole")
        wait_zebra(r1, "sent")
    finally:
        if second:
            second.stdin.close()
            second.wait(timeout=30)
    assert descriptions(r1) == {"r1-eth0": "first"}
    out = r1.vtysh_cmd("show interface r1-eth0 json")
    assert json.loads(out)["r1-eth0"].get("description") == "first", out


def test_refused_completes_not_whole(tgen):
    """mgmtd restarts under zebra, which holds configuration: a refused
    load completes the startup configuration, running is not whole and
    zebra keeps what it holds."""
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_zebra(r1, "held")
    gate_ok(r1, WAITING, "not whole")
    data = payload(["interface r1-eth0", " description refused", "do show version"])
    code, answer, text = load(r1, data)
    assert answer == "load-answer refused reason=classic-line line=3", text
    gate_ok(r1, LOADED, "not whole")
    wait_zebra(r1, "not in sync")


def test_merge_does_not_make_whole(tgen):
    "A merge commits, running is not whole: zebra keeps what it holds."
    r1 = tgen.gears["r1"]
    data = payload(["interface lo", " description merged", ("x", "exit")])
    code, answer, text = load(r1, data, mode="merge")
    assert answer == "load-answer committed", text
    gate_ok(r1, LOADED, "not whole")
    wait_zebra(r1, "not in sync")


def test_unchanged_replace_makes_whole(tgen):
    """A replace of what running holds commits unchanged and makes running
    whole: zebra gets running."""
    r1 = tgen.gears["r1"]
    data = payload(["interface lo", " description merged", ("x", "exit")])
    code, answer, text = load(r1, data)
    assert answer == "load-answer committed unchanged", text
    gate_ok(r1, LOADED, "whole")
    wait_zebra(r1, "sent")


def test_with_problems_replace_makes_whole(tgen):
    """After another restart a replace whose direct line fails commits
    with problems and makes running whole."""
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_zebra(r1, "held")
    data = payload(replace_text("problems") + ["banner motd file /nonexistent/motd"])
    code, answer, text = load(r1, data, direct="direct-run")
    assert answer == "load-answer committed-with-problems line=3", text
    gate_ok(r1, LOADED, "whole")
    wait_zebra(r1, "sent")
    assert descriptions(r1) == {"r1-eth0": "problems"}


def test_frames_beside_a_begun_load_end_nothing(tgen):
    """mgmtd restarts under zebra and a load begins and sends its first
    chunk, not its submit. A bare chunk word and a whole load from a
    connection in the view node, and a chunk from another connection in
    the enable node that has no request, end no request: the startup
    configuration stays incomplete and zebra held. It completes when the
    begun load ends."""
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_zebra(r1, "held")
    gate_ok(r1, WAITING, "not whole")
    begun = r1.net.popen(
        client_cmd(r1, frames(payload(replace_text("begun")))[:2], "wait"),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        out = json.loads(begun.stdout.readline())
        assert [code for _, code, _ in out] == [0, 0], out
        before = len(ended(r1))
        view = frames(payload(replace_text("view")))
        replies = send(r1, ["XFRR_load_chunk"] + view, cli_node="view")
        for frame, code, text in replies:
            assert code != 0 and "load-answer" not in text, replies
        refused_without_request(send(r1, ["XFRR_load_chunk 1 QUFB"])[0])
        assert len(ended(r1)) == before
        gate_ok(r1, WAITING, "not whole")
        assert zebra_initial(r1) == "held", adapters_text(r1)
    finally:
        begun.stdin.close()
        begun.wait(timeout=30)
    wait(lambda: None if len(ended(r1)) > before else "no end", "the load did not end")
    gate_ok(r1, LOADED, "not whole")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
