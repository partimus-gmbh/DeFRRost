#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bgp_set_aspath_exclude.py
#
# Copyright 2023 by 6WIND S.A.
#

"""
Test if `set as-path exclude` is working correctly for route-maps.
"""

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.policy_statements import (
    ROOT,
    as_path_list,
    at,
    entry,
    policy,
    statement,
    written,
)
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok, edit_refused, edits_ok


pytestmark = [
    pytest.mark.bgpd,
]


def build_topo(tgen):
    for routern in range(1, 5):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            ["zebra", ("bgpd", "--model")],
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


expected_1 = {
    "routes": {
        "172.16.255.30/32": [{"path": ""}],
        "172.16.255.31/32": [{"path": "65002"}],
        "172.16.255.32/32": [{"path": "65003"}],
    }
}

expected_2 = {
    "routes": {
        "172.16.255.30/32": [{"path": ""}],
        "172.16.255.31/32": [{"path": "65002"}],
        "172.16.255.32/32": [{"path": ""}],
    }
}

expected_3 = {
    "routes": {
        "172.16.255.30/32": [{"path": ""}],
        "172.16.255.31/32": [{"path": "65002"}],
        "172.16.255.32/32": [{"path": "65002 65003"}],
    }
}

expected_4 = {
    "routes": {
        "172.16.255.30/32": [{"path": ""}],
        "172.16.255.31/32": [{"path": "65002"}],
        "172.16.255.32/32": [{"path": "65002"}],
    }
}


def bgp_converge(router, expected):
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))

    return topotest.json_cmp(output, expected)


def _excludes(what):
    "The edit that lets entry 6 of the policy r2 take what out of the AS path."
    changed = entry(6, {}, {"as-path": {"exclude": what}})
    return "merge", ROOT, policy(statement("r2", changed))


def _exclude(router, what):
    edit_ok(router, *_excludes(what))


def test_bgp_set_aspath_exclude():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_1)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed overriding incoming AS-PATH with route-map"


def test_bgp_set_aspath_exclude_access_list():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rname = "r1"
    r1 = tgen.gears[rname]

    _exclude(r1, {"list": "FIRST"})
    r1.vtysh_cmd(
        """
clear bgp *
    """
    )

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_2)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed change of exclude rule in route map"
    _exclude(r1, {"list": "SECOND"})

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_1)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed reverting exclude rule in route map"


def test_no_bgp_set_aspath_exclude_access_list():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rname = "r1"
    r1 = tgen.gears[rname]

    # A list has one entry at least
    op, xpath, data = written(as_path_list("SECOND"))
    edit_refused(r1, op, xpath, data, 'Too few "entry" instances', ROOT)

    # The entry takes no AS path that is there
    edit_ok(r1, *written(as_path_list("SECOND", ("5", "permit", "4$"))))

    r1.vtysh_cmd(
        """
clear bgp *
    """
    )

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_3)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed to exclude nothing by a list that takes nothing"

    edit_ok(r1, *written(as_path_list("SECOND", ("5", "permit", "3$"))))
    r1.vtysh_cmd(
        """
clear bgp *
    """
    )

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_4)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed to renegotiate with peers 2"

    _exclude(r1, {"as-number": [65555]})

    r1.vtysh_cmd(
        """
clear bgp *
    """
    )

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_3)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed to renegotiate with peers 2"

    op, xpath, data = _excludes({"list": "NON-EXISTING"})
    edit_refused(r1, op, xpath, data, "NON-EXISTING", ROOT)

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_3)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "A refused list changed the routes"


def test_as_path_list_of_a_policy_stays():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rname = "r1"
    r1 = tgen.gears[rname]

    # A list that the policy names stays: its delete is refused, and the
    # policy goes on taking its AS numbers out.
    edits_ok(
        r1,
        [
            ("merge", ROOT, policy(as_path_list("FULL", ("5", "permit", "3$")))),
            _excludes({"list": "FULL"}),
        ],
    )
    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_4)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to exclude by the list FULL"

    edit_refused(r1, "delete", at("as-path-list", "FULL"), None, "FULL", ROOT)
    r1.vtysh_cmd("clear bgp *")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "The refused delete of a list changed the routes"

    # It goes together with what names it.
    edits_ok(
        r1,
        [
            _excludes({"as-number": [65555]}),
            ("delete", at("as-path-list", "FULL"), None),
        ],
    )
    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_3)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "The list FULL is still asked after its end"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
