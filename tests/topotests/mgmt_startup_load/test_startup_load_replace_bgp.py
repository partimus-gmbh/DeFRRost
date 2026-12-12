#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A backend's first configuration replaces what it holds of a leaf that
follows the profile of defaults.

r1 runs mgmtd, zebra, staticd and bgpd in model mode. A view sets
ebgp-requires-policy explicitly to true under traditional. mgmtd restarts
alone. A bgpd in model mode lives for one connection to mgmtd, so it ends
with the old mgmtd and keeps nothing across the restart: a new bgpd
starts, and the file loaded next holds the same view without the leaf and
the profile datacenter. bgpd ends with the leaf unset, so the view follows
datacenter (no policy required), as in mgmtd.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import (
    BACKENDS,
    in_sync_ok,
    restart_mgmtd,
    run_ok,
    wait_connected,
    wait_first_config,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.staticd]

DAEMONS = BACKENDS + ["bgpd"]
FRR_CONF = "/etc/frr/frr.conf"
VIEW = "v1"


def config(profile, requires_policy):
    "frr.conf: the view, the leaf set where requires_policy is not None."
    view = {
        "name": VIEW,
        "autonomous-system": 65100,
        "neighbor": [{"address": "192.0.2.3", "remote-as": 65003}],
    }
    if requires_policy is not None:
        view["ebgp-requires-policy"] = requires_policy
    section = {"frr-bgp:bgp": {"view": [view]}}
    if profile:
        section["frr-defaults:defaults"] = {"profile": "frr-defaults:" + profile}
    return "!\nyang-config json\n" + json.dumps(section, indent=2) + "\n"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        daemons=["zebra", "staticd", ("bgpd", "--model")],
    )
    # the tests load frr.conf themselves
    r1.net.skip_unified_vtysh = True
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def load_ok(router, text, command):
    topotest.write_daemon_file(router, FRR_CONF, text)
    run_ok(router, command)


def bgpd_leaf(router):
    "bgpd's own ebgp-requires-policy of the view, None where unset."
    out = run_ok(router, "vtysh -d bgpd -c 'show configuration running json bgpd'")
    for view in json.loads(out).get("frr-bgp:bgp", {}).get("view", []):
        if view.get("name") == VIEW:
            return view.get("ebgp-requires-policy")
    return "no view"


def view_lines(router):
    "The lines of the view in bgpd's state text, stripped."
    lines, inside = [], False
    for line in router.vtysh_cmd("show bgp state-text").splitlines():
        if line.startswith("router bgp "):
            inside = line.split()[-1] == VIEW
        elif line.strip() == "exit" and not line.startswith(" "):
            inside = False
        elif inside:
            lines.append(line.strip())
    return lines


def leaf_ok(router, want):
    def check():
        got = bgpd_leaf(router)
        return None if got == want else "bgpd's ebgp-requires-policy %s" % got

    ok, why = topotest.run_and_expect(check, None, count=60, wait=0.5)
    assert ok, why


def test_view_with_the_leaf_set(tgen):
    r1 = tgen.gears["r1"]
    load_ok(r1, config(None, True), "vtysh -b")
    wait_first_config(r1, DAEMONS)
    leaf_ok(r1, True)


def bgpd_gone(router):
    "None once no bgpd runs on router."
    running = [name for name, _ in router.net.listDaemons()]
    return "bgpd still runs" if "bgpd" in running else None


def test_new_bgpd_drops_the_leaf_mgmtd_no_longer_has(tgen):
    """After a restart of mgmtd alone, bgpd ends and a new one starts, the
    file holds the view without the leaf and datacenter: bgpd holds the
    leaf unset and runs the view without the policy requirement, as the
    profile says."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    ok, why = topotest.run_and_expect(lambda: bgpd_gone(r1), None, count=40, wait=0.5)
    assert ok, "%s after mgmtd restarted" % why
    error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", "starting bgpd: %s" % error
    wait_connected(r1, DAEMONS)
    load_ok(r1, config("datacenter", None), "vtysh -b -d mgmtd")
    leaf_ok(r1, None)
    in_sync_ok(r1, DAEMONS)

    def follows():
        lines = view_lines(r1)
        if not lines:
            return "no view %s in the state text" % VIEW
        if "bgp ebgp-requires-policy" in lines:
            return "the view requires a policy against datacenter: %s" % lines
        return None

    ok, why = topotest.run_and_expect(follows, None, count=40, wait=0.5)
    assert ok, why


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
