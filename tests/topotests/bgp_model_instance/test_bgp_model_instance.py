#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The base BGP instance through the model.

r1 runs bgpd in model mode (bgpd --model): the instance is made and ended
by a commit of /frr-bgp:bgp, the classic `router bgp` is no command there
and bgpd writes no BGP text. r2 runs bgpd as before: the classic command
makes the instance and the running configuration shows it.
"""

import json

import pytest
from lib.mgmt_edit import config, edit_ok, edit_refused, vtysh_lines
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

BGP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"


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


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def test_bgpd_is_a_backend_in_model_mode(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_backend(tgen.gears["r1"]) is None
    assert "bgpd" not in tgen.gears["r2"].vtysh_cmd("show mgmt backend-adapter all")


def test_the_classic_command_is_none_in_model_mode(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    _, out = vtysh_lines(r1, ["configure terminal", "router bgp 65001"])
    assert "Unknown command" in out, out
    assert local_as(r1) is None


def test_the_model_makes_the_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65001}})
    assert wait_local_as(r1, 65001) is None
    assert "router bgp" not in r1.vtysh_cmd("show running-config")


def test_another_as_is_refused_while_the_instance_runs(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: {"autonomous-system": 65002}},
        "The base instance runs with AS 65001",
        BGP,
        unchanged=lambda: wait_local_as(r1, 65001) is None,
    )
    assert local_as(r1) == 65001


def test_the_model_ends_the_instance_and_makes_another(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "delete", BGP + "/autonomous-system")
    assert wait_local_as(r1, None) is None
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65002}})
    assert wait_local_as(r1, 65002) is None


# The on/off settings of the instance: the leaf below /frr-bgp:bgp, the value
# that differs from its default, and the classic line that bgpd shows for it
# in "show bgp state-text" (the state bgpd runs with, as classic text).
ONOFF = [
    ("best-path/med/always-compare", True, "bgp always-compare-med"),
    ("best-path/compare-router-id", True, "bgp bestpath compare-routerid"),
    ("best-path/compare-aigp", True, "bgp bestpath aigp"),
    (
        "best-path/include-confederation-in-as-path-length",
        True,
        "bgp bestpath as-path confed",
    ),
    (
        "best-path/use-imported-attributes",
        True,
        "bgp bestpath use-imported-attributes",
    ),
    ("best-path/compare-as-path-length", False, "bgp bestpath as-path ignore"),
    (
        "best-path/multipath/allow-ebgp-and-ibgp",
        True,
        "bgp bestpath peer-type multipath-relax",
    ),
    ("fast-external-failover", False, "no bgp fast-external-failover"),
    ("graceful-restart/send-end-of-rib", False, "bgp graceful-restart disable-eor"),
    (
        "graceful-restart/preserve-forwarding-state",
        True,
        "bgp graceful-restart preserve-fw-state",
    ),
    ("use-underlay-next-hop-weight", True, "use-underlays-nexthop-weight"),
    ("fast-convergence", True, "bgp fast-convergence"),
    ("accept-martian-next-hop", True, "bgp allow-martian-nexthop"),
    # the default of these depends on the profile: the routers run "traditional"
    ("ebgp-requires-policy", False, "no bgp ebgp-requires-policy"),
    ("log-neighbor-state-changes", True, "bgp log-neighbor-changes"),
    ("display/peer-hostname", True, "bgp default show-hostname"),
    ("display/next-hop-hostname", True, "bgp default show-nexthop-hostname"),
    ("network-requires-rib-route", False, "no bgp network import-check"),
    ("suppress-duplicate-updates", False, "no bgp suppress-duplicates"),
    (
        "send-hard-reset-on-administrative-reset",
        False,
        "no bgp hard-administrative-reset",
    ),
    ("graceful-restart/notification", False, "no bgp graceful-restart notification"),
    ("reject-as-sets", False, "no bgp reject-as-sets"),
    # these also refresh the sessions of the instance
    (
        "route-reflection/client-to-client",
        False,
        "no bgp client-to-client reflection",
    ),
    (
        "route-reflection/apply-outbound-set-actions",
        True,
        "bgp route-reflector allow-outbound-policy",
    ),
    (
        "ebgp-next-hop-connected-check",
        False,
        "bgp disable-ebgp-connected-route-check",
    ),
]


def nested(path, value):
    "The JSON of a leaf path below the instance."
    out = value
    for part in reversed(path.split("/")):
        out = {part: out}
    return out


def state_lines(router):
    out = router.vtysh_cmd("show bgp state-text")
    return [line.strip() for line in out.splitlines()]


@pytest.mark.parametrize("path,value,line", ONOFF)
def test_an_on_off_setting_reaches_the_instance(tgen, path, value, line):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert line not in state_lines(r1), "%s is on before the commit" % line
    edit_ok(r1, "merge", BGP, {MODULE: nested(path, value)})
    assert line in state_lines(r1), state_lines(r1)
    # written with the other value
    edit_ok(r1, "merge", BGP, {MODULE: nested(path, not value)})
    assert line not in state_lines(r1), state_lines(r1)
    # not written: the default
    edit_ok(r1, "merge", BGP, {MODULE: nested(path, value)})
    assert line in state_lines(r1), state_lines(r1)
    edit_ok(r1, "delete", "%s/%s" % (BGP, path))
    assert line not in state_lines(r1), state_lines(r1)


# The number settings of the instance: the leaf, a value that is not its
# default, and the classic line bgpd shows for that value.
NUMBERS = [
    (
        "conditional-advertisement-interval",
        77,
        "bgp conditional-advertisement timer 77",
    ),
    ("packets-per-write", 33, "write-quanta 33"),
    ("default-local-preference", 250, "bgp default local-preference 250"),
    ("minimum-holdtime", 9, "bgp minimum-holdtime 9"),
    ("packets-per-read", 7, "read-quanta 7"),
    ("default-originate/evaluation-interval", 21, "bgp default-originate timer 21"),
    ("graceful-restart/restart-time", 77, "bgp graceful-restart restart-time 77"),
    (
        "graceful-restart/stale-path-time",
        78,
        "bgp graceful-restart stalepath-time 78",
    ),
    (
        "graceful-restart/select-defer-time",
        79,
        "bgp graceful-restart select-defer-time 79",
    ),
    ("graceful-restart/rib-stale-time", 80, "bgp graceful-restart rib-stale-time 80"),
    (
        "graceful-restart/long-lived-stale-time",
        81,
        "bgp long-lived-graceful-restart stale-time 81",
    ),
]


@pytest.mark.parametrize("path,value,line", NUMBERS)
def test_a_number_setting_reaches_the_instance(tgen, path, value, line):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    start = line.rsplit(" ", 1)[0]

    def shown():
        return [text for text in state_lines(r1) if text.startswith(start)]

    assert shown() == [], "%s is shown before the commit" % start
    edit_ok(r1, "merge", BGP, {MODULE: nested(path, value)})
    assert shown() == [line], state_lines(r1)
    # not written: the default, which bgpd does not show
    edit_ok(r1, "delete", "%s/%s" % (BGP, path))
    assert shown() == [], state_lines(r1)


def test_the_classic_mode_is_as_before(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    config(r2, "configure terminal\nrouter bgp 65010\n")
    assert wait_local_as(r2, 65010) is None
    assert "router bgp 65010" in r2.vtysh_cmd("show running-config")
