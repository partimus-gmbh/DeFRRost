#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The profile of defaults (`frr defaults`) and its version (`frr version`)
against the instances of the BGP model that exist already.

r1 runs bgpd in model mode (bgpd --model). What the tree does not write is
the default of the profile as it is now: a change of the profile or its
version reaches every instance of the model in the same step, the base
instance and a view, and a value the tree writes stays. That also holds
when bgpd restarts, takes the instance from mgmtd and only then the profile
from the configuration file. r2 runs bgpd as before: an instance that
exists keeps the values it was made with.

bgpd's state is read from `show bgp state-text` (r1) and the running
configuration (r2). Both compare with the profile as it is now (the SAVE_
values of bgpd/bgp_vty.c): a value that follows the profile is not shown,
one that does not is shown as the classic line.
"""

import json

import pytest
from lib.mgmt_edit import config, edit_ok, edits_ok
from lib.topogen import Topogen
from lib.topotest import write_daemon_file
from munet.testing.util import retry

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: r2's classic instance keeping its values (from line 308)"
    ),
]

# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"
# the key of the base instance in blocks()
BASE = ""
VIEW = "v1"
FRR_CONF = "/etc/frr/frr.conf"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config(extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def local_as(router):
    "The AS of the base instance of router, None when it has none."
    try:
        return json.loads(router.vtysh_cmd("show ip bgp json")).get("localAS")
    except ValueError:
        return None


@retry(retry_timeout=30)
def wait_local_as(router, want):
    got = local_as(router)
    return None if got == want else "AS %s where %s was due" % (got, want)


def adapters(router):
    return router.vtysh_cmd("show mgmt backend-adapter all")


@retry(retry_timeout=30)
def wait_backend(router):
    out = adapters(router)
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


@retry(retry_timeout=30)
def wait_no_backend(router):
    out = adapters(router)
    return None if "bgpd" not in out else "bgpd is still a backend of mgmtd: %s" % out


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

# Lines the classic writer prints for an instance that follows the profile
# traditional of a configuration written by FRR 7.0: each of these defaults
# changed after 7.0 (bgpd/bgp_vty.c, the FRR_CFG_DEFAULT_BOOL with a
# match_version), and the writer compares with the defaults of this version.
FOLLOWED_VERSION_7_0 = [
    "no bgp network import-check",
    "no bgp ebgp-requires-policy",
    "no bgp suppress-duplicates",
    "no bgp graceful-restart notification",
    "no bgp hard-administrative-reset",
    "no bgp enforce-first-as",
]


def profile(router, name):
    "Set the profile of defaults in every daemon of router."
    config(router, "configure terminal\nfrr defaults %s\n" % name)


def version(router, number):
    "Set the version of the defaults in every daemon of router."
    config(router, "configure terminal\nfrr version %s\n" % number)


def running_version(router):
    "The version the running configuration is written by (lib/command.c)."
    found = [
        line.split()[2]
        for line in router.vtysh_cmd("show running-config").splitlines()
        if line.startswith("frr version ")
    ]
    assert found, "no frr version line in the running configuration"
    return found[0]


def test_bgpd_is_a_backend_in_model_mode(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_backend(tgen.gears["r1"]) is None


def test_the_instances_follow_a_change_of_the_profile(tgen):
    """No timers are written: after `frr defaults datacenter` the base
    instance and the view hold the timers and switches of datacenter, and
    after `frr defaults traditional` those of traditional again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    view = {"name": VIEW, "autonomous-system": 65100}
    edits_ok(
        r1,
        [
            ("merge", BGP, {MODULE: {"autonomous-system": 65001}}),
            ("merge", TOP, {MODULE: {"view": [view]}}),
        ],
    )
    assert wait_instances(r1) is None
    for name, lines in blocks(r1).items():
        assert timers(lines) == [], (name, lines)

    profile(r1, "datacenter")
    got = blocks(r1)
    for name in (BASE, VIEW):
        # no "timers bgp 60 180" and no switches
        shown = [line for line in NOT_FOLLOWED_DATACENTER if line in got[name]]
        assert shown == [], (name, got[name])
        assert timers(got[name]) == [], (name, got[name])

    profile(r1, "traditional")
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

    profile(r1, "datacenter")
    got = blocks(r1)
    assert timers(got[BASE]) == ["timers bgp 10 30"], got[BASE]
    # no "timers bgp 60 180"
    assert timers(got[VIEW]) == [], got[VIEW]

    profile(r1, "traditional")
    got = blocks(r1)
    assert timers(got[BASE]) == ["timers bgp 10 30"], got[BASE]
    assert timers(got[VIEW]) == [], got[VIEW]
    edit_ok(r1, "delete", BGP + "/neighbor-defaults/timers")
    assert timers(blocks(r1)[BASE]) == []


def test_the_instances_follow_a_change_of_the_version(tgen):
    """`frr version 7.0` gives the defaults of a configuration written by
    7.0, and the instances take them; the version of the running build gives
    those of now again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    now = running_version(r1)
    got = blocks(r1)
    for name in (BASE, VIEW):
        shown = [line for line in FOLLOWED_VERSION_7_0 if line in got[name]]
        assert shown == [], (name, got[name])

    version(r1, "7.0")
    got = blocks(r1)
    for name in (BASE, VIEW):
        # all of them are shown
        missing = [line for line in FOLLOWED_VERSION_7_0 if line not in got[name]]
        assert missing == [], (name, got[name])

    version(r1, now)
    got = blocks(r1)
    for name in (BASE, VIEW):
        shown = [line for line in FOLLOWED_VERSION_7_0 if line in got[name]]
        assert shown == [], (name, got[name])


def test_the_profile_of_the_file_after_a_restart_of_bgpd(tgen):
    """The order of a restart of bgpd alone: bgpd takes the instance from
    mgmtd with the profile it starts with (traditional), then the load of
    frr.conf gives it `frr defaults datacenter`. The load of the file is
    held back (skip_unified_vtysh) until the instances run, so the order is
    forced. The instances hold the timers of datacenter after the load."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    original = r1.cmd_raises("cat %s" % FRR_CONF)
    write_daemon_file(r1, FRR_CONF, "frr defaults datacenter\n" + original)
    try:
        r1.net.skip_unified_vtysh = True
        try:
            r1.net.killRouterDaemons(["bgpd"])
            assert wait_no_backend(r1) is None
            r1.net.startRouterDaemons(["bgpd"])
        finally:
            r1.net.skip_unified_vtysh = False
        assert wait_backend(r1) is None
        assert wait_local_as(r1, 65001) is None
        assert wait_instances(r1) is None

        status, out, err = r1.net.cmd_status("vtysh -f %s" % FRR_CONF, warn=False)
        what = "the load of %s: exit %s" % (FRR_CONF, status)
        assert status == 0, "%s\n%s" % (what, out + err)
        got = blocks(r1)
        for name in (BASE, VIEW):
            # no "timers bgp 60 180"
            assert timers(got[name]) == [], (name, got[name])
    finally:
        write_daemon_file(r1, FRR_CONF, original)
        profile(r1, "traditional")
    got = blocks(r1)
    for name in (BASE, VIEW):
        assert timers(got[name]) == [], (name, got[name])


def running_lines(router):
    out = router.vtysh_cmd("show running-config")
    return [line.strip() for line in out.splitlines()]


def test_a_classic_instance_keeps_its_values(tgen):
    """Classic bgpd as before: an instance made under traditional keeps
    60/180 when the profile becomes datacenter, which the running
    configuration then shows."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    config(r2, "configure terminal\nrouter bgp 65010\n")
    assert wait_local_as(r2, 65010) is None
    assert timers(running_lines(r2)) == []

    profile(r2, "datacenter")
    assert "timers bgp 60 180" in running_lines(r2), running_lines(r2)

    profile(r2, "traditional")
    assert timers(running_lines(r2)) == []
    config(r2, "configure terminal\nno router bgp 65010\n")
    assert wait_local_as(r2, None) is None
