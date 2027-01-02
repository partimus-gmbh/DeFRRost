#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The instance settings of a tenant reach its
instance through the code of the base instance and the views (the instance
is a parameter of bgp_model_settings_apply()).

r1 runs bgpd --model with a base instance (AS 65001) and the tenant RED
(AS 65010) on the VRF red. The tables of the base instance's tests
(bgp_model_instance/test_bgp_model_instance.py: ONOFF, NUMBERS, CHOICES,
SHARED) run here against RED: each setting is committed in RED, with the
other value and removed, and the classic line is read in RED's block of
`show bgp state-text` alone. A shared setting comes from all-instances
where RED writes none, and RED's own value wins.

advertise-after-fib-install, its delay and
graceful-restart/rib-stale-time are settings of a tenant (it has a VRF to
install in), refused in a view only. The effective rules of an instance
run with what a tenant takes from all-instances: a wait of RED above the
delay of all instances is refused, below it is taken.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_model_instance"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import (
    VRF,
    config_loads_ok,
    edit_ok,
    edit_refused,
    vrf_xpath,
    edits_ok,
    typed_merge,
)
from lib.topogen import Topogen
from tenant_lib import (
    BASE,
    BGP,
    TOP,
    backend,
    blocks,
    instance_is,
    vrf_entry,
    linked,
    make_vrf,
    nested,
    tenant_path,
    wait_for,
)

# the tables of the base instance's tests, not their tests
from test_bgp_model_instance import CHOICES, NUMBERS, ONOFF, SHARED

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

RED = "vrf red"
WAIT_ABOVE = "vrf RED: %Failed: update-delay less than the establish-wait!"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model and the VRF red."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    make_vrf(tgen.gears["r1"], "red", 10, "10.0.1.1")
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def red_lines(router):
    "The lines of RED's block of bgpd's state text."
    return blocks(router).get(RED, [])


def base_lines(router):
    """The lines of the base instance's block of bgpd's state text: a
    setting of RED that reaches RED's block must not reach this one (the
    instance is a parameter of the code of the base, not the base)."""
    return blocks(router).get(BASE, [])


def commit_red(router, data):
    "A merge of data into RED's BGP."
    edit_ok(router, "merge", vrf_xpath("RED"), vrf_entry("RED", bgp=data))


def remove_red(router, path):
    edit_ok(router, "delete", "%s/%s" % (tenant_path("RED"), path))


def test_the_tenant_runs(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    edits_ok(
        r1, [typed_merge(r1, "default", {"frr-bgp:bgp": {"autonomous-system": 65001}})]
    )
    edit_ok(
        r1,
        "merge",
        vrf_xpath("RED"),
        vrf_entry("RED", "red", {"autonomous-system": 65010}),
    )
    wait_for(
        instance_is(r1, "red", linked(r1, "red", **{"as": 65010})),
        "RED does not run in red",
    )


@pytest.mark.parametrize("path,value,line", ONOFF)
def test_an_on_off_setting_reaches_the_tenant(tgen, path, value, line):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    base = base_lines(r1)
    assert line not in red_lines(r1), "%s is on before the commit" % line
    commit_red(r1, nested(path, value))
    assert line in red_lines(r1), red_lines(r1)
    assert base_lines(r1) == base, "RED's commit changed the base instance"
    # written with the other value
    commit_red(r1, nested(path, not value))
    assert line not in red_lines(r1), red_lines(r1)
    # not written: the default
    commit_red(r1, nested(path, value))
    assert line in red_lines(r1), red_lines(r1)
    remove_red(r1, path)
    assert line not in red_lines(r1), red_lines(r1)


def test_a_reflecting_tenant_that_keeps_the_attributes(tgen):
    """The actions of an export policy change reflected routes unless
    apply-outbound-set-actions is false: written with each value, and not
    written. The base instance stays."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    path = "route-reflection/apply-outbound-set-actions"
    line = "bgp route-reflector allow-outbound-policy"
    base = base_lines(r1)
    assert line in red_lines(r1), red_lines(r1)
    for value in (False, True, False):
        commit_red(r1, nested(path, value))
        assert (line in red_lines(r1)) == value, red_lines(r1)
        assert base_lines(r1) == base, "RED's commit changed the base instance"
    remove_red(r1, path)
    assert line in red_lines(r1), red_lines(r1)


@pytest.mark.parametrize("path,value,line", NUMBERS)
def test_a_number_setting_reaches_the_tenant(tgen, path, value, line):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    start = line.rsplit(" ", 1)[0]

    def shown():
        return [text for text in red_lines(r1) if text.startswith(start)]

    base = base_lines(r1)
    assert shown() == [], "%s is shown before the commit" % start
    commit_red(r1, nested(path, value))
    assert shown() == [line], red_lines(r1)
    assert base_lines(r1) == base, "RED's commit changed the base instance"
    # not written: the default, which bgpd does not show
    remove_red(r1, path)
    assert shown() == [], red_lines(r1)


@pytest.mark.parametrize("path,steps", CHOICES)
def test_a_named_value_reaches_the_tenant(tgen, path, steps):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    lines = [line for _, line in steps]

    def shown():
        return [text for text in red_lines(r1) if text in lines]

    base = base_lines(r1)
    assert shown() == [], red_lines(r1)
    for value, line in steps:
        commit_red(r1, nested(path, value))
        assert shown() == [line], red_lines(r1)
        assert base_lines(r1) == base, "RED's commit changed the base instance"
    remove_red(r1, path)
    assert shown() == [], red_lines(r1)


@pytest.mark.parametrize("path,everyone,own", SHARED)
def test_the_tenant_wins_over_the_setting_of_all_instances(tgen, path, everyone, own):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    lines = [line for _, line in (everyone, own) if line]

    def shown():
        return [text for text in red_lines(r1) if text in lines]

    assert shown() == [], red_lines(r1)
    # for all instances: the tenant, which writes nothing, has it
    edit_ok(
        r1, "merge", TOP, {"frr-bgp:bgp": {"all-instances": nested(path, everyone[0])}}
    )
    assert shown() == [everyone[1]], red_lines(r1)
    # the tenant's own value wins
    commit_red(r1, nested(path, own[0]))
    assert shown() == [line for line in (own[1],) if line], red_lines(r1)
    # the tenant writes none any more: the one of all instances again
    remove_red(r1, path)
    assert shown() == [everyone[1]], red_lines(r1)
    edit_ok(r1, "delete", "%s/all-instances/%s" % (TOP, path))
    assert shown() == [], red_lines(r1)


def test_the_fib_install_of_a_tenant(tgen):
    """advertise-after-fib-install on, off and unset in RED, its delay
    written and unset, the delay of all instances where RED writes none."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def shown():
        return [
            text
            for text in red_lines(r1)
            if text.startswith("bgp suppress-fib-pending")
        ]

    commit_red(r1, {"advertise-after-fib-install": True})
    assert shown() == ["bgp suppress-fib-pending"], red_lines(r1)
    commit_red(r1, {"advertise-after-fib-install-delay": 500})
    assert shown() == ["bgp suppress-fib-pending 500"], red_lines(r1)
    remove_red(r1, "advertise-after-fib-install-delay")
    assert shown() == ["bgp suppress-fib-pending"], red_lines(r1)
    edit_ok(
        r1,
        "merge",
        TOP,
        {"frr-bgp:bgp": {"all-instances": {"advertise-after-fib-install-delay": 700}}},
    )
    assert shown() == ["bgp suppress-fib-pending 700"], red_lines(r1)
    commit_red(r1, {"advertise-after-fib-install": False})
    assert shown() == [], red_lines(r1)
    remove_red(r1, "advertise-after-fib-install")
    assert shown() == [], red_lines(r1)
    edit_ok(r1, "delete", TOP + "/all-instances/advertise-after-fib-install-delay")


def test_a_wait_of_the_tenant_against_the_delay_of_all_instances(tgen):
    """The rule of the update delay with the delay RED takes from all
    instances: a wait above it refused, below it taken."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        TOP,
        {"frr-bgp:bgp": {"all-instances": {"update-delay": {"maximum-delay": 10}}}},
    )
    before = red_lines(r1)
    edit_refused(
        r1,
        "merge",
        vrf_xpath("RED"),
        vrf_entry("RED", bgp={"update-delay": {"establish-wait": 20}}),
        WAIT_ABOVE,
        VRF,
        unchanged=lambda: red_lines(r1) == before,
    )
    edit_ok(
        r1,
        "merge",
        TOP,
        {"frr-bgp:bgp": {"all-instances": {"update-delay": {"maximum-delay": 30}}}},
    )
    commit_red(r1, {"update-delay": {"establish-wait": 20}})
    assert "update-delay 30 20" in red_lines(r1), red_lines(r1)
    remove_red(r1, "update-delay")
    edit_ok(r1, "delete", TOP + "/all-instances/update-delay")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
