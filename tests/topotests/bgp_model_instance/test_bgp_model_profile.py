#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The profile of defaults, the leaf /frr-defaults:defaults/profile, at run
time.

r1 runs bgpd in model mode (bgpd --model) and zebra. The leaf is set and
deleted through the native edit and the MD-CLI, and through the YANG
section of a file (vtysh -f): unset means traditional, a change reaches
bgpd and zebra at once (profile_lib.py says how each is read). What the
bgp tree does not write is the default of the profile as it is now: the
base instance and a view follow a change, a value the tree writes stays.
A file with `yang-config json replace` and no leaf puts the profile back
to traditional. The text line `frr defaults` exists in no daemon: a file
that carries it fails, the profile stays. A profile the identities do not
know is refused.

bgpd's switches are also read from `show bgp state-text`: it compares
with the profile as it is now, so a value that follows the profile is not
shown, one that does not is shown as the classic line.
"""

import os
import sys

import pytest
from lib.md_cli import md_ok
from lib.mgmt_edit import edit_ok, edit_refused
from lib.topogen import Topogen
from lib.topotest import write_daemon_file
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from profile_lib import (
    BGP,
    DEFAULTS,
    FRR_CONF,
    MODULE,
    PEER_BASE,
    PEER_VIEW,
    VIEW,
    backoff,
    hold,
    instances_ok,
    running_profile,
    section,
    set_profile,
    wait_bgpd,
    with_section,
    zebra_ok,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
]

# the key of the base instance in blocks()
BASE = ""


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def adapters(router):
    return router.vtysh_cmd("show mgmt backend-adapter all")


@retry(retry_timeout=30)
def wait_backend(router):
    out = adapters(router)
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def blocks(router):
    """The instances of the state text: the view name (BASE for the base
    instance) to the lines of its block, its `router bgp` line first, each
    line stripped."""
    out = router.vtysh_cmd("show bgp state-text")
    found = {}
    current = None
    for line in out.splitlines():
        line = line.rstrip()
        if line.startswith("router bgp "):
            words = line.split()
            key = words[words.index("view") + 1] if "view" in words else BASE
            current = found.setdefault(key, [])
            current.append(line)
        elif line == "exit":
            current = None
        elif current is not None:
            current.append(line.strip())
    return found


@retry(retry_timeout=30)
def wait_instances(router):
    "The base instance (AS 65001) and the view run."
    got = blocks(router)
    want = {BASE: "router bgp 65001", VIEW: "router bgp 65100 view %s" % VIEW}
    for name, first in want.items():
        if name not in got or got[name][0] != first:
            return "no %r in the state text: %s" % (first, got)
    return None


def timers(lines):
    "The timer lines of an instance's block."
    return [line for line in lines if line.startswith("timers bgp")]


# Lines the classic writer prints for an instance that holds the values of
# the profile traditional while the profile is datacenter (bgpd/bgp_vty.c,
# bgp_state_text_write()): an instance that follows the profile has none.
NOT_FOLLOWED_DATACENTER = [
    "timers bgp 60 180",
    "no bgp log-neighbor-changes",
    "bgp ebgp-requires-policy",
    "no bgp deterministic-med",
]


# the bgp tree of instances_ok(), for a section that replaces the model
TREE = {
    "frr-services:services": {
        "l3vpn": [
            {
                "name": "default",
                "frr-bgp:bgp": {
                    "autonomous-system": 65001,
                    "neighbor": [{"address": "192.0.2.2", "remote-as": 65002}],
                },
            }
        ]
    },
    "frr-bgp:bgp": {
        "view": [
            {
                "name": VIEW,
                "autonomous-system": 65100,
                "neighbor": [{"address": "192.0.2.3", "remote-as": 65003}],
            }
        ]
    },
}


def profile_is(router, profile):
    "bgpd and zebra hold profile, mgmtd's running holds the leaf as set."
    assert wait_bgpd(router, profile) is None
    zebra_ok(router, profile)


def test_bgpd_is_a_backend_in_model_mode(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_backend(tgen.gears["r1"]) is None


def test_unset_is_traditional(tgen):
    """No leaf: bgpd and zebra hold traditional."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    instances_ok(r1)
    assert wait_instances(r1) is None
    assert running_profile(r1) is None
    profile_is(r1, "traditional")


def test_each_profile_and_unset_again(tgen):
    """datacenter, traditional written, then the leaf deleted: bgpd and
    zebra follow each step."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    for profile in ("datacenter", "traditional", "datacenter"):
        set_profile(r1, profile)
        assert running_profile(r1) == profile
        profile_is(r1, profile)
    set_profile(r1, None)
    assert running_profile(r1) is None
    profile_is(r1, "traditional")


def test_the_md_cli_sets_and_deletes_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    md_ok(
        r1,
        [
            "edit-config exclusive",
            "/configure defaults profile datacenter",
            "commit",
            "quit-config",
        ],
    )
    assert running_profile(r1) == "datacenter"
    profile_is(r1, "datacenter")
    md_ok(
        r1,
        [
            "edit-config exclusive",
            "delete /configure defaults profile",
            "commit",
            "quit-config",
        ],
    )
    assert running_profile(r1) is None
    profile_is(r1, "traditional")


def test_an_unknown_profile_is_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    data = {"frr-defaults:defaults": {"profile": "frr-defaults:bogus"}}
    edit_refused(r1, "merge", DEFAULTS, data, "bogus", DEFAULTS)
    assert running_profile(r1) is None
    profile_is(r1, "traditional")


def test_the_instances_follow_a_change_of_the_profile(tgen):
    """No timers are written: under datacenter the base instance and the
    view hold the timers and switches of datacenter, under traditional
    those of traditional again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    for name, lines in blocks(r1).items():
        assert timers(lines) == [], (name, lines)

    set_profile(r1, "datacenter")
    assert wait_bgpd(r1, "datacenter") is None
    got = blocks(r1)
    for name in (BASE, VIEW):
        shown = [line for line in NOT_FOLLOWED_DATACENTER if line in got[name]]
        assert shown == [], (name, got[name])
        assert timers(got[name]) == [], (name, got[name])

    set_profile(r1, None)
    assert wait_bgpd(r1, "traditional") is None
    got = blocks(r1)
    for name in (BASE, VIEW):
        assert timers(got[name]) == [], (name, got[name])


def test_a_written_timer_stays_at_a_change_of_the_profile(tgen):
    """The base instance writes its timers, the view does not: at a change
    of the profile the base instance keeps them and the view follows."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    written = {"neighbor-defaults": {"timers": {"keepalive": 10, "holdtime": 30}}}
    edit_ok(r1, "merge", BGP, {MODULE: written})
    assert timers(blocks(r1)[BASE]) == ["timers bgp 10 30"]

    set_profile(r1, "datacenter")
    assert wait_bgpd_view(r1, 9) is None
    got = blocks(r1)
    assert timers(got[BASE]) == ["timers bgp 10 30"], got[BASE]
    assert timers(got[VIEW]) == [], got[VIEW]

    set_profile(r1, "traditional")
    assert wait_bgpd_view(r1, 180) is None
    got = blocks(r1)
    assert timers(got[BASE]) == ["timers bgp 10 30"], got[BASE]
    assert timers(got[VIEW]) == [], got[VIEW]
    edit_ok(r1, "delete", BGP + "/neighbor-defaults/timers")
    set_profile(r1, None)
    assert timers(blocks(r1)[BASE]) == []
    assert wait_bgpd(r1, "traditional") is None


@retry(retry_timeout=30)
def wait_bgpd_view(router, seconds):
    got = hold(router, VIEW, PEER_VIEW)
    return None if got == seconds else "the view's neighbor holds %s s" % got


@retry(retry_timeout=30)
def wait_backoff(router, want):
    "The neighbors of the base instance and the view resolve the backoff as want."
    got = (backoff(router, None, PEER_BASE), backoff(router, VIEW, PEER_VIEW))
    return None if got == want else "the neighbors resolve the backoff as %s" % (got,)


def test_a_neighbor_default_follows_the_profile(tgen):
    """The connect retry backoff of neighbor-defaults, a leaf the neighbors
    inherit: unset, the neighbors of the base instance (an l3vpn) and of
    the view follow the profile. Written on the base instance, its
    neighbor keeps it and the view's follows."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backoff(r1, (True, True)) is None
    set_profile(r1, "datacenter")
    assert wait_backoff(r1, (False, False)) is None
    written = {"neighbor-defaults": {"timers": {"connect-retry-backoff": True}}}
    edit_ok(r1, "merge", BGP, {MODULE: written})
    assert wait_backoff(r1, (True, False)) is None
    set_profile(r1, "traditional")
    assert wait_backoff(r1, (True, True)) is None
    edit_ok(
        r1,
        "merge",
        BGP,
        {MODULE: {"neighbor-defaults": {"timers": {"connect-retry-backoff": False}}}},
    )
    assert wait_backoff(r1, (False, True)) is None
    edit_ok(r1, "delete", BGP + "/neighbor-defaults/timers/connect-retry-backoff")
    set_profile(r1, None)
    assert wait_backoff(r1, (True, True)) is None


def load(router, text):
    "vtysh -f a file with text: (exit status, output)."
    path = "/tmp/profile.conf"
    write_daemon_file(router, path, text)
    status, out, err = router.net.cmd_status("vtysh -f %s" % path, warn=False)
    return status, out + err


def test_the_section_of_a_file_sets_it(tgen):
    """A file whose section sets datacenter: bgpd and zebra follow. The
    same file with `yang-config json replace` and no leaf: traditional
    again, which is what a replace of the model-driven part means."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    status, out = load(r1, with_section("!", section("datacenter")))
    assert status == 0, out
    assert running_profile(r1) == "datacenter"
    profile_is(r1, "datacenter")

    # the replace takes the bgp tree too: give it back in the same section
    status, out = load(r1, with_section("!", TREE, replace=True))
    assert status == 0, out
    assert running_profile(r1) is None
    profile_is(r1, "traditional")


def test_the_text_line_fails(tgen):
    """`frr defaults datacenter` in a file is an unknown command: the load
    fails and names it, the profile stays."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    status, out = load(r1, "frr defaults datacenter\n")
    assert status != 0, out
    assert "Unknown command" in out and "frr defaults" in out, out
    assert running_profile(r1) is None
    profile_is(r1, "traditional")
    status, out = load(r1, "frr version 10.0\n")
    assert status != 0, out
    assert "Unknown command" in out, out


RELOAD = "/usr/lib/frr/frr-reload.py"


def reload(router, mode, text):
    "frr-reload.py --mode on a file with text: (exit status, output)."
    path = "/tmp/profile-reload.conf"
    write_daemon_file(router, path, text)
    status, out, err = router.net.cmd_status(
        "%s --%s %s" % (RELOAD, mode, path), warn=False
    )
    return status, out + err


def test_frr_reload_keeps_the_profile(tgen):
    """A reload of a file whose section sets datacenter: bgpd and zebra
    follow, and a preview of the same file finds nothing to load, so the
    leaf makes no perpetual difference. The file without the leaf puts the
    profile back to traditional."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    text = r1.cmd_raises("cat " + FRR_CONF)
    data = dict(TREE)
    data.update(section("datacenter"))
    status, out = reload(r1, "reload", with_section(text, data))
    assert status == 0, out
    assert running_profile(r1) == "datacenter"
    profile_is(r1, "datacenter")
    status, out = reload(r1, "test", with_section(text, data))
    assert status == 0, out
    assert "YANG Section To Load" not in out, out

    status, out = reload(r1, "reload", with_section(text, TREE))
    assert status == 0, out
    assert running_profile(r1) is None
    profile_is(r1, "traditional")
