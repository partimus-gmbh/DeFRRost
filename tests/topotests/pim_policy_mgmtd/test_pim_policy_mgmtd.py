#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
pimd and pim6d get their route-maps, access-lists and prefix-lists from
mgmtd.

r1 joins 225.0.0.1, 225.0.0.2, ff05::1 and ff05::2 on r1-eth1 and sends
the joins to r2, the RP. r2's join filters JF and JF6 permit the groups
of the prefix-lists PL and PL6, the first group of each family. The
boundary of r2-eth0 is the prefix-list BND, which permits every group.

    r1 --- s1 --- r2 (RP)
    |
    s2
"""

import os

import pytest
from lib import topotest
from lib.mgmt_edit import config_loads_ok, native_edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.pimd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

V4 = ("pimd", "show ip pim join json", "225.0.0.1", "225.0.0.2")
V6 = ("pim6d", "show ipv6 pim join json", "ff05::1", "ff05::2")


def join_filter(name, family, prefix_list):
    "The route-map name that permits the groups of prefix_list, as model data."
    return {
        "name": name,
        "entry": [
            {
                "sequence": 10,
                "action": "permit",
                "match-condition": [
                    {
                        "condition": "frr-pim-route-map:%s-multicast-group-prefix-list"
                        % family,
                        "rmap-match-condition": {
                            "frr-pim-route-map:list-name": prefix_list
                        },
                    }
                ],
            }
        ],
    }


def prefix_list(family, name, *entries):
    "A prefix-list with entries, (sequence, prefix) each, as model data."
    return {
        "type": family,
        "name": name,
        "entry": [
            {"sequence": seq, "action": "permit", "%s-prefix" % family: prefix}
            for seq, prefix in entries
        ],
    }


def map_xpath(name):
    return "/frr-route-map:lib/route-map[name='%s']" % name


def list_xpath(family, name):
    return "/frr-filter:lib/prefix-list[type='%s'][name='%s']" % (family, name)


@pytest.fixture(scope="module")
def tgen(request):
    if not topotest.platform_has_pimv6():
        pytest.skip("platform does not support PIMv6")
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def joins(router, command):
    """The groups of the (*,G) joins router holds on r2-eth0. Fails on a
    show that is not a JSON object."""
    out = router.vtysh_cmd(command, isjson=True)
    assert isinstance(out, dict), "%s: %s answered %s" % (router.name, command, out)
    return {
        g
        for g, sources in out.get("r2-eth0", {}).items()
        if isinstance(sources, dict) and "*" in sources
    }


@retry(retry_timeout=90, retry_sleep=1)
def wait_joins(router, family, present, absent):
    "router holds the joins of present and none of absent."
    got = joins(router, family[1])
    missing = [g for g in present if g not in got]
    unwanted = [g for g in absent if g in got]
    if missing or unwanted:
        return "%s holds %s: missing %s, unwanted %s" % (
            router.name,
            sorted(got),
            missing,
            unwanted,
        )
    return None


def daemon_maps(router, daemon):
    "The route-maps daemon shows. None when it did not answer."
    out = router.vtysh_cmd("show route-map json", isjson=True, daemon=daemon)
    if not isinstance(out, dict) or daemon not in out:
        return None
    return out[daemon]


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_daemon_map(router, daemon, name, present):
    maps = daemon_maps(router, daemon)
    if maps is None:
        return "%s did not answer" % daemon
    return None if (name in maps) == present else "%s shows %s" % (daemon, maps)


def test_converged(tgen):
    "r2 holds the joins its join filters permit, the first group of each family."
    r2 = tgen.gears["r2"]
    for family in (V4, V6):
        assert wait_joins(r2, family, [family[2]], [family[3]]) is None
    assert wait_daemon_map(r2, "pimd", "JF", True) is None
    assert wait_daemon_map(r2, "pim6d", "JF6", True) is None


def test_list_edit_changes_joins(tgen):
    "An entry added to PL and PL6 through mgmtd: r2 holds the second groups too."
    r2 = tgen.gears["r2"]
    native_edit_ok(
        r2,
        "merge",
        "/",
        {
            "frr-filter:lib": {
                "prefix-list": [
                    prefix_list("ipv4", "PL", (10, "225.0.0.2/32")),
                    prefix_list("ipv6", "PL6", (10, "ff05::2/128")),
                ]
            }
        },
    )
    for family in (V4, V6):
        assert wait_joins(r2, family, family[2:], []) is None
    native_edit_ok(r2, "remove", list_xpath("ipv4", "PL") + "/entry[sequence='10']")
    native_edit_ok(r2, "remove", list_xpath("ipv6", "PL6") + "/entry[sequence='10']")
    for family in (V4, V6):
        assert wait_joins(r2, family, [family[2]], [family[3]]) is None


def test_bound_map_removed_denies(tgen):
    """JF and JF6 removed while bound: r2 holds no join. Both back: r2
    holds the first groups again."""
    r2 = tgen.gears["r2"]
    native_edit_ok(r2, "remove", map_xpath("JF"))
    native_edit_ok(r2, "remove", map_xpath("JF6"))
    assert wait_daemon_map(r2, "pimd", "JF", False) is None
    assert wait_daemon_map(r2, "pim6d", "JF6", False) is None
    for family in (V4, V6):
        assert wait_joins(r2, family, [], family[2:]) is None
    native_edit_ok(
        r2,
        "merge",
        "/",
        {
            "frr-route-map:lib": {
                "route-map": [
                    join_filter("JF", "ipv4", "PL"),
                    join_filter("JF6", "ipv6", "PL6"),
                ]
            }
        },
    )
    for family in (V4, V6):
        assert wait_joins(r2, family, [family[2]], [family[3]]) is None


def test_bound_boundary_list_removed_denies(tgen):
    """BND, the boundary of r2-eth0, removed while bound: r2 takes no join
    of any group on r2-eth0. Back: r2 holds 225.0.0.1 again."""
    r2 = tgen.gears["r2"]
    native_edit_ok(r2, "remove", list_xpath("ipv4", "BND"))
    assert wait_joins(r2, V4, [], V4[2:]) is None
    bnd = prefix_list("ipv4", "BND", (5, "224.0.0.0/4"))
    bnd["entry"][0]["ipv4-prefix-length-lesser-or-equal"] = 32
    native_edit_ok(r2, "merge", "/", {"frr-filter:lib": {"prefix-list": [bnd]}})
    assert wait_joins(r2, V4, [V4[2]], [V4[3]]) is None


def test_pimd_restarted_alone(tgen):
    """pimd and pim6d restarted alone on r2: each gets the same objects
    from mgmtd, and r2 holds the same joins."""
    r2 = tgen.gears["r2"]
    for daemon, name in (("pimd", "JF"), ("pim6d", "JF6")):
        r2.net.killRouterDaemons([daemon])
        error = r2.net.startRouterDaemons([daemon])
        assert error == "", "r2: starting %s: %s" % (daemon, error)
        config_loads_ok(r2)
        assert wait_daemon_map(r2, daemon, name, True) is None
    for family in (V4, V6):
        assert wait_joins(r2, family, [family[2]], [family[3]]) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
