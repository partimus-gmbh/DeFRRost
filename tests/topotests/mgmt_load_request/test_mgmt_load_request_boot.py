#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
`vtysh -b` is the first load: mgmtd holds zebra's first configuration
until it ends.

frr.conf exists and no `vtysh -b` ran at the start. `vtysh -b --no-fork`
submits mgmtd's share of frr.conf first: the replace commits, running is
whole, zebra gets its first configuration, then zebra's own line, without
waiting for a gate that only the request opens. After mgmtd restarts alone
under zebra, `vtysh -b` with a vtysh per daemon does the same. A boot
file with an unknown command submits nothing, yet its request ends at
mgmtd at once: the gate completes, running stays empty and not whole, a
zebra that holds nothing gets its first configuration without waiting for
the bound. The helpers are those of test_mgmt_load_request_gate.py and
test_mgmt_load_request_vtysh.py.
"""

import os
import sys
import time

import pytest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=wrong-import-position
from test_mgmt_load_request import (  # pylint: disable=unused-import
    mgmtd_log,
    skip_on_failure,
)
from test_mgmt_load_request_gate import (
    LOADED,
    WAITING,
    gate_ok,
    restart_mgmtd,
    wait_zebra,
)
from lib import topotest
from test_mgmt_load_request_vtysh import answers, descriptions, vtysh_run

pytestmark = [pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra"])
    # frr.conf is there, its load is the `vtysh -b` of a test
    r1.net.skip_unified_vtysh = True
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def boot(node, args, description, holdtime):
    """`vtysh args` over a frr.conf of r1-eth0's description and zebra's
    holdtime: the replace commits, running is whole, zebra has its line."""
    saved = node.cmd_raises("cat /etc/frr/frr.conf")
    saved += "" if saved.endswith("\n") else "\n"
    node.cmd_raises(
        "printf 'interface r1-eth0\\n description %s\\nexit\\n"
        "evpn mh mac-holdtime %d\\n' > /etc/frr/frr.conf" % (description, holdtime)
    )
    try:
        start = time.monotonic()
        rc, out = vtysh_run(node, args)
        took = time.monotonic() - start
    finally:
        node.cmd_raises("cat > /etc/frr/frr.conf << 'EOF'\n%sEOF" % saved)
    assert rc == 0, out
    assert answers(out) == ["load-answer committed"], out
    assert took < 30, "vtysh %s took %.1f s" % (args, took)
    gate_ok(node, LOADED, "whole")
    wait_zebra(node, "sent")
    assert descriptions(node).get("r1-eth0") == description, descriptions(node)
    zebra = node.vtysh_cmd("show running-config zebra")
    assert "evpn mh mac-holdtime %d" % holdtime in zebra, zebra


def test_boot_without_fork_first(tgen):
    "`vtysh -b --no-fork` is the first load and opens the gate."
    r1 = tgen.gears["r1"]
    wait_zebra(r1, "held")
    gate_ok(r1, WAITING, "not whole")
    boot(r1, "-b --no-fork", "nofork", 1711)


def test_boot_with_fork_after_restart(tgen):
    "After mgmtd restarts alone, `vtysh -b` with a fork opens the gate."
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_zebra(r1, "held")
    boot(r1, "-b", "forked", 1712)


def test_boot_with_an_unknown_command(tgen):
    """`vtysh -b` of a file with an unknown command: nothing is submitted,
    the request ends at mgmtd at once, the gate completes not whole, a
    fresh zebra gets its first configuration and its own line."""
    r1 = tgen.gears["r1"]
    ended = "ended: load-answer refused reason=request"
    # zebra fresh as well: it holds nothing, the gate's completion is its start
    r1.net.killRouterDaemons(["mgmtd", "zebra"])
    error = r1.net.startRouterDaemons(["mgmtd", "zebra"], replay_config=False)
    assert error == "", "starting mgmtd and zebra: %s" % error
    wait_zebra(r1, "held")
    gate_ok(r1, WAITING, "not whole")
    before = mgmtd_log(r1).count(ended)

    saved = r1.cmd_raises("cat /etc/frr/frr.conf")
    saved += "" if saved.endswith("\n") else "\n"
    r1.cmd_raises(
        "printf 'interface r1-eth0\\n description unknown\\nexit\\n"
        "evpn mh mac-holdtime 1713\\nno-such-command at all\\n' > /etc/frr/frr.conf"
    )
    try:
        start = time.monotonic()
        rc, out = vtysh_run(r1, "-b")
        wait_zebra(r1, "sent")
        took = time.monotonic() - start
    finally:
        r1.cmd_raises("cat > /etc/frr/frr.conf << 'EOF'\n%sEOF" % saved)
    assert rc != 0, out
    assert "no-such-command at all" in out, out
    assert answers(out) == [], out
    assert took < 10, "zebra's first configuration came after %.1f s" % took
    gate_ok(r1, LOADED, "not whole")

    def logged():
        count = mgmtd_log(r1).count(ended)
        return None if count == before + 1 else "%d request ends logged" % count

    ok, why = topotest.run_and_expect(logged, None, count=20, wait=0.5)
    assert ok, why
    assert descriptions(r1) == {}, descriptions(r1)
    zebra = r1.vtysh_cmd("show running-config zebra")
    assert "evpn mh mac-holdtime 1713" in zebra, zebra


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
