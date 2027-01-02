#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
isisd asks the policies of /policy that its instance names.

r1 redistributes static routes by STATIC and originates a default route by
DEFAULT, which is asked about that route itself. r2 observes.

    r1 --- r2
"""

import os

import pytest
from lib.mgmt_edit import (
    config,
    config_loads_ok,
    native_edit_ok,
    native_edit_refused,
)
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.isisd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
POLICY = "/frr-policy:policy"


def statement(name):
    return "%s/policy-statement[name='%s']" % (POLICY, name)


def entry(name, held):
    return "%s/entry[name='%s']" % (statement(name), held)


def prefix_list(name):
    return "%s/prefix-list[name='%s']" % (POLICY, name)


def policy(router, **kinds):
    "Merge the objects of each kind, policy_statement or prefix_list, in one commit."
    held = {kind.replace("_", "-"): objects for kind, objects in kinds.items()}
    native_edit_ok(router, "merge", POLICY, {"frr-policy:policy": held})


def prefixes(name, *entries):
    "A prefix list with entries, (prefix, type) each."
    held = [{"ip-prefix": prefix, "type": kind} for prefix, kind in entries]
    return {"name": name, "prefix": held} if held else {"name": name}


def replaced(router, name, *entries):
    "The prefix list name has entries and nothing else."
    data = {"frr-policy:prefix-list": [prefixes(name, *entries)]}
    native_edit_ok(router, "replace", prefix_list(name), data)


ONE = "10.1.1.0/24"
TWO = "10.1.2.0/24"
THREE = "10.1.3.0/24"
DEFAULT_ROUTE = "0.0.0.0/0"
LINK = 10
# the metric of a route in r2, behind the link
STATICS = {ONE: LINK + 77, TWO: LINK + 20}
DEFAULTS = {DEFAULT_ROUTE: LINK + 4}
ROUTES = {**STATICS, **DEFAULTS}

STATIC = {
    "name": "STATIC",
    "entry": [
        {
            "name": "one",
            "from": {"prefix-list": "ONE"},
            "action": {"type": "accept", "metric": {"set": 77}},
        },
        {"name": "two", "from": {"prefix-list": "TWO"}, "action": {"type": "accept"}},
    ],
}
DEFAULT = {
    "name": "DEFAULT",
    "entry": [{"name": "all", "action": {"type": "accept", "metric": {"set": 4}}}],
}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_routes(router, expected):
    "The IS-IS routes of router that are not of the link are expected and no other."
    out = router.vtysh_cmd("show ip route isis json", isjson=True)
    if not isinstance(out, dict):
        return "%s: no routes in %s" % (router.name, out)
    got = {p: held[0]["metric"] for p, held in out.items() if p != "10.0.12.0/24"}
    return None if got == expected else "%s has %s" % (router.name, got)


def test_converged(tgen):
    assert wait_routes(tgen.gears["r2"], ROUTES) is None


def test_policy_changes(tgen):
    "Another metric, none, a list of the policy with one more, an empty one."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for action, metric in (
        ({"type": "accept", "metric": {"set": 5}}, 5),
        ({"type": "accept"}, 20),
    ):
        data = {"frr-policy:entry": [dict(STATIC["entry"][0], action=action)]}
        native_edit_ok(r1, "replace", entry("STATIC", "one"), data)
        assert wait_routes(r2, {**ROUTES, ONE: LINK + metric}) is None

    policy(r1, prefix_list=[prefixes("TWO", ("10.1.0.0/16", "longer"))])
    assert wait_routes(r2, {**ROUTES, ONE: LINK + 20, THREE: LINK + 20}) is None
    replaced(r1, "TWO")
    without = {ONE: LINK + 20, **DEFAULTS}
    assert wait_routes(r2, without) is None, "an empty prefix list takes nothing"

    replaced(r1, "TWO", (TWO, "exact"))
    policy(r1, policy_statement=[STATIC])
    assert wait_routes(r2, ROUTES) is None


def test_policy_goes_and_comes(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "remove", statement("STATIC"))
    assert wait_routes(r2, DEFAULTS) is None
    policy(r1, policy_statement=[STATIC])
    assert wait_routes(r2, ROUTES) is None


def test_default_route(tgen):
    """The default route follows DEFAULT: another metric, one that rejects it,
    one that nothing defines."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for action, held in (
        ({"type": "accept", "metric": {"set": 9}}, {DEFAULT_ROUTE: LINK + 9}),
        ({"type": "reject"}, {}),
        (DEFAULT["entry"][0]["action"], DEFAULTS),
    ):
        data = {"frr-policy:entry": [{"name": "all", "action": action}]}
        native_edit_ok(r1, "replace", entry("DEFAULT", "all"), data)
        assert wait_routes(r2, {**STATICS, **held}) is None
    native_edit_ok(r1, "remove", statement("DEFAULT"))
    assert wait_routes(r2, STATICS) is None
    policy(r1, policy_statement=[DEFAULT])
    assert wait_routes(r2, ROUTES) is None


def test_refused(tgen):
    "mgmtd refuses a policy that a redistribution of isisd can not apply."
    r1 = tgen.gears["r1"]
    igp = {"type": "accept", "metric": {"set": "igp"}}
    for name, held in (
        ("STATIC", STATIC["entry"][0]),
        ("DEFAULT", DEFAULT["entry"][0]),
    ):
        data = {"frr-policy:entry": [dict(held, action=igp)]}
        native_edit_refused(
            r1,
            "replace",
            entry(name, held["name"]),
            data,
            '"%s", entry "%s"' % (name, held["name"]),
            [POLICY],
        )
    assert wait_routes(tgen.gears["r2"], ROUTES) is None


def test_line_names_another_policy(tgen):
    "A line without a policy, and one with a policy that comes later."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    line = (
        "configure terminal\nrouter isis 1\n"
        " redistribute ipv4 static level-2 metric 20"
    )
    config(r1, line + "\n")
    every = {held: LINK + 20 for held in (ONE, TWO, THREE)}
    assert wait_routes(r2, {**every, **DEFAULTS}) is None
    config(r1, line + " route-map LATER\n")
    assert wait_routes(r2, DEFAULTS) is None
    policy(r1, policy_statement=[dict(STATIC, name="LATER")])
    assert wait_routes(r2, ROUTES) is None
    config(r1, line + " route-map STATIC\n")
    native_edit_ok(r1, "remove", statement("LATER"))
    assert wait_routes(r2, ROUTES) is None


def test_isisd_restarted_alone(tgen):
    "isisd gets its instance and the policies again."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.net.killRouterDaemons(["isisd"])
    error = r1.net.startRouterDaemons(["isisd"])
    assert error == "", "starting isisd: %s" % error
    config_loads_ok(r1)
    assert wait_routes(r2, ROUTES) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
