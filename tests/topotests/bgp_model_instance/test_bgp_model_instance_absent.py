#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The rules of the instances that read only the configuration are decided
by mgmtd, also while bgpd is away.

r1 runs bgpd in model mode (bgpd --model). bgpd is stopped and mgmtd
refuses what bgpd would refuse of the base instance and of a view, with
bgpd's texts, from the same code (bgpd/bgp_model_rules.c). What it
accepts, bgpd takes at its start in full: mgmtd commits nothing that
bgpd refuses, so no bgpd that starts afterwards refuses the initial
transfer. With bgpd
back, the same edits are refused with the same texts. What bgpd holds is
read from "show bgp state-text".

The rules that read bgpd's start options or what bgpd runs stay in bgpd
and are not tested here.
"""

import pytest
from lib.mgmt_edit import config_loads_ok, edits_ok, edits_refused
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
SERVICES = "/frr-services:services"
MODULE = "frr-bgp:bgp"

# mgmtd's warning on a refused initial transfer (mgmtd/mgmt_txn_cfg.c)
INIT_FAILED = "Initial config of 'bgpd' failed"

# The texts of bgpd/bgp_model_rules.c.
ROUTER_ID = (
    "router-id 0.0.0.0 is no BGP identifier: remove router-id to let zebra choose one"
)
MESSAGE = "% Shutdown message size exceeded 255"
WAIT = "%Failed: update-delay less than the establish-wait!"
NOT_BUILT = "is not built yet in bgpd, remove it from the configuration"
NOT_OF_VIEW = "view v1: a view installs no routes in the RIB and has no %s, remove it"

# 128 characters of 2 bytes each in UTF-8: the YANG length (characters)
# takes it, the message (bytes) does not.
TOO_LONG = "é" * 128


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


@retry(retry_timeout=30)
def wait_no_backend(router):
    out = adapters(router)
    return None if "bgpd" not in out else "bgpd is still a backend of mgmtd: %s" % out


# The lines of an instance block of the state text that are compared.
SHOWN = ("bgp router-id", "update-delay")


def instances(router):
    """The instances of bgpd's state text: the `router bgp` line of each
    block to its lines that start with one of SHOWN, sorted."""
    out = router.vtysh_cmd("show bgp state-text")
    found = {}
    current = None
    for line in out.splitlines():
        line = line.rstrip()
        if line.startswith("router bgp "):
            current = found.setdefault(line, [])
        elif line == "exit":
            current = None
        elif current is not None and line.strip().startswith(SHOWN):
            current.append(line.strip())
    return {head: sorted(lines) for head, lines in found.items()}


@retry(retry_timeout=30)
def wait_instances(router, want):
    got = instances(router)
    return None if got == want else "bgpd shows %s where %s was due" % (got, want)


def instances_are(router, want):
    """A check for edit_refused(): bgpd's instances are want. It asserts by
    itself."""

    def check():
        got = instances(router)
        assert got == want, "bgpd shows %s where %s was due" % (got, want)

    return check


def mgmtd_log(router):
    return router.run("cat %s/mgmtd.log" % router.gearlogdir)


def view(**leaves):
    "The view v1 with AS 65010 and leaves, as a list of the instance."
    entry = {"name": "v1", "autonomous-system": 65010}
    entry.update(leaves)
    return [entry]


def edits(base=None, top=None):
    """The merges of one commit: base into the BGP of l3vpn default, with
    its AS (an instance that writes a leaf needs one, its rules come after
    that), and top into /frr-bgp:bgp."""
    out = []
    if base is not None:
        out.append(("merge", BGP, {MODULE: dict({"autonomous-system": 65001}, **base)}))
    if top is not None:
        out.append(("merge", TOP, {MODULE: top}))
    return out


# What bgpd refuses of the instances: the merges of the commit and the
# text of the rule.
REFUSED = [
    (edits({"router-id": "0.0.0.0"}), ROUTER_ID),
    (edits({"shutdown-message": TOO_LONG}), MESSAGE),
    # the wait of the instance, the delay of all instances
    (
        edits(
            {"update-delay": {"establish-wait": 20}},
            {"all-instances": {"update-delay": {"maximum-delay": 10}}},
        ),
        WAIT,
    ),
    (edits({"srv6": {"locator": "loc1"}}), NOT_BUILT),
    (
        edits(top={"all-instances": {"mrt-dump": {"updates": {"interval": 60}}}}),
        "all-instances/mrt-dump/updates: interval without a path: "
        "the dump needs a path",
    ),
    (edits(top={"view": view(**{"router-id": "0.0.0.0"})}), "view v1: " + ROUTER_ID),
    (
        edits(top={"view": view(**{"shutdown-message": TOO_LONG})}),
        "view v1: " + MESSAGE,
    ),
    # the delay of the view, the wait of all instances
    (
        edits(
            top={
                "view": view(**{"update-delay": {"maximum-delay": 10}}),
                "all-instances": {"update-delay": {"establish-wait": 20}},
            }
        ),
        "view v1: " + WAIT,
    ),
    (edits(top={"view": view(srv6={"locator": "loc1"})}), NOT_BUILT),
    (
        edits(top={"view": view(**{"advertise-after-fib-install": True})}),
        NOT_OF_VIEW % "advertise-after-fib-install",
    ),
    (
        edits(top={"view": view(**{"graceful-restart": {"rib-stale-time": 60}})}),
        NOT_OF_VIEW % "graceful-restart/rib-stale-time",
    ),
]

IDS = [
    "router-id-zero",
    "shutdown-message-too-long",
    "update-delay-pair",
    "srv6-not-built",
    "mrt-dump-no-path",
    "view-router-id-zero",
    "view-shutdown-message-too-long",
    "view-update-delay-pair",
    "view-srv6-not-built",
    "view-fib-install",
    "view-rib-stale-time",
]

# What mgmtd accepts while bgpd is away, and what bgpd shows of it: the
# base instance takes the delay of all instances with its own wait, the
# view takes the delay alone.
ACCEPTED = edits(
    {"router-id": "10.9.9.9", "update-delay": {"establish-wait": 20}},
    {"all-instances": {"update-delay": {"maximum-delay": 90}}, "view": view()},
)
HELD = {
    "router bgp 65001": ["bgp router-id 10.9.9.9", "update-delay 90 20"],
    "router bgp 65010 view v1": ["update-delay 90"],
}


def test_the_configuration_loads(tgen):
    "vtysh -f /etc/frr/frr.conf exits 0 on the model-mode router."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    config_loads_ok(tgen.gears["r1"])


def test_bgpd_stops(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    assert wait_instances(r1, {}) is None
    r1.net.killRouterDaemons(["bgpd"])
    assert wait_no_backend(r1) is None


@pytest.mark.parametrize("commit,message", REFUSED, ids=IDS)
def test_mgmtd_refuses_while_bgpd_is_away(tgen, commit, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" not in adapters(r1)
    edits_refused(r1, commit, message, [SERVICES, TOP])


def test_mgmtd_accepts_while_bgpd_is_away(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" not in adapters(r1)
    edits_ok(r1, ACCEPTED)


def test_bgpd_takes_the_configuration_at_its_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before = len(mgmtd_log(r1))
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    assert wait_backend(r1) is None
    assert wait_instances(r1, HELD) is None
    failed = [
        line for line in mgmtd_log(r1)[before:].splitlines() if INIT_FAILED in line
    ]
    assert failed == [], failed


@pytest.mark.parametrize("commit,message", REFUSED, ids=IDS)
def test_the_same_refusals_with_bgpd(tgen, commit, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    edits_refused(
        r1, commit, message, [SERVICES, TOP], unchanged=instances_are(r1, HELD)
    )
