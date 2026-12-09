#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A classic bgpd gets its route-maps and prefix-lists from mgmtd. Its own
text binds them by name.

r2 originates 10.0.1.0/24 to 10.0.4.0/24 to r1 and r3. It tags 10.0.3.0/24
with the community 65002:3 and 10.0.4.0/24 with 65002:4 through the
route-maps T3 and T4, which reach its classic bgpd from mgmtd.

r1 (integrated frr.conf) binds `neighbor r2 route-map M in` and holds no
policy text. M and its prefix-list P are native edits of r1's mgmtd. M
entry 10 permits P with local preference 200, entry 20 permits the
community-list C, which is bgpd text, with local preference 300.

r3 (bgpd.conf and zebra.conf) binds the same in bgpd.conf. M (P with
metric 77) and P are text in zebra.conf, which mgmtd reads.

    r1 --- s1 --- r2 --- s2 --- r3
"""

import os

import pytest
from lib.mgmt_edit import backend_init_held, config_loads_ok, native_edit_ok
from lib.topogen import Topogen, TopoRouter
from munet.testing.util import retry

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: a classic bgpd taking its policy from mgmtd"
    ),
]

CWD = os.path.dirname(os.path.realpath(__file__))

A, B, C3, D4 = "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24", "10.0.4.0/24"
R1_PEER, R3_PEER = "192.168.1.2", "192.168.2.2"
PEER = {"r1": R1_PEER, "r3": R3_PEER}

RMAP = "/frr-route-map:lib"
FILTER = "/frr-filter:lib"
P_XPATH = FILTER + "/prefix-list[type='ipv4'][name='P']"
M_XPATH = RMAP + "/route-map[name='M']"


def prefix_list(name, prefixes):
    entries = [
        {"sequence": 5 * (i + 1), "action": "permit", "ipv4-prefix": prefix}
        for i, prefix in enumerate(prefixes)
    ]
    return {"type": "ipv4", "name": name, "entry": entries}


def local_pref(value):
    return {
        "action": "frr-bgp-route-map:set-local-preference",
        "rmap-set-action": {"frr-bgp-route-map:local-pref": str(value)},
    }


def community(value):
    return {
        "action": "frr-bgp-route-map:set-community",
        "rmap-set-action": {"frr-bgp-route-map:community-string": value},
    }


def tags():
    "r2's T3 and T4: the communities of 10.0.3.0/24 and 10.0.4.0/24."
    return {
        "frr-route-map:lib": {
            "route-map": [
                {
                    "name": name,
                    "entry": [
                        {"sequence": 10, "action": "permit", "set-action": [value]}
                    ],
                }
                for name, value in (
                    ("T3", community("65002:3")),
                    ("T4", community("65002:4")),
                )
            ]
        }
    }


def r1_policy():
    "r1's M and P."
    return {
        "frr-route-map:lib": {
            "route-map": [
                {
                    "name": "M",
                    "entry": [
                        {
                            "sequence": 10,
                            "action": "permit",
                            "match-condition": [
                                {
                                    "condition": "frr-route-map:ipv4-prefix-list",
                                    "rmap-match-condition": {"list-name": "P"},
                                }
                            ],
                            "set-action": [local_pref(200)],
                        },
                        {
                            "sequence": 20,
                            "action": "permit",
                            "match-condition": [
                                {
                                    "condition": "frr-bgp-route-map:match-community",
                                    "rmap-match-condition": {
                                        "frr-bgp-route-map:comm-list": {
                                            "comm-list-name": "C"
                                        }
                                    },
                                }
                            ],
                            "set-action": [local_pref(300)],
                        },
                    ],
                }
            ]
        },
        "frr-filter:lib": {"prefix-list": [prefix_list("P", [A])]},
    }


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r2", "r3")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "r2/frr.conf"))
    r3 = tgen.gears["r3"]
    r3.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "r3/zebra.conf"))
    r3.load_config(TopoRouter.RD_MGMTD, None)
    r3.load_config(TopoRouter.RD_STATIC, None)
    r3.load_config(TopoRouter.RD_BGP, os.path.join(CWD, "r3/bgpd.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def table(router):
    """router's IPv4 unicast BGP table: prefix to (local preference,
    metric) of its best path. Fails on a show without a table."""
    out = router.vtysh_cmd("show bgp ipv4 unicast json", isjson=True)
    assert isinstance(out, dict) and "routes" in out, "%s: no BGP table: %s" % (
        router.name,
        out,
    )
    got = {}
    for prefix, paths in out["routes"].items():
        for path in paths:
            if path.get("bestpath"):
                got[prefix] = (path.get("locPrf"), path.get("metric"))
    return got


def established(router):
    out = router.vtysh_cmd(
        "show bgp neighbors %s json" % PEER[router.name], isjson=True
    )
    return out.get(PEER[router.name], {}).get("bgpState") == "Established"


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_table(router, expected):
    """router's session to r2 is up and its table is expected: prefix to
    (local preference, metric). The route-map timer of a classic bgpd
    delays the effect of an edit by about 5 seconds."""
    if not established(router):
        return "%s: the session to r2 is not established" % router.name
    got = table(router)
    return (
        None if got == expected else "%s has %s, not %s" % (router.name, got, expected)
    )


def bgpd_maps(router):
    "The route-maps bgpd shows: name to its show. Fails if bgpd did not answer."
    out = router.vtysh_cmd("show route-map json", isjson=True, daemon="bgpd")
    assert isinstance(out, dict) and "bgpd" in out, "%s: bgpd did not answer: %s" % (
        router.name,
        out,
    )
    return out["bgpd"]


def bgpd_prefix_lists(router):
    "The names of the IPv4 prefix-lists bgpd shows."
    out = router.vtysh_cmd("show ip prefix-list json", isjson=True, daemon="bgpd")
    assert isinstance(out, dict) and "bgpd" in out, "%s: bgpd did not answer: %s" % (
        router.name,
        out,
    )
    return set(out["bgpd"].keys()) - {"addressFamily"}


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_bgpd_map(router, name, present):
    there = name in bgpd_maps(router)
    return None if there == present else "%s: bgpd has M: %s" % (router.name, there)


def text_to_bgpd(router, lines):
    "Lines of configuration text sent to router's bgpd alone: status and output."
    args = " ".join("-c '%s'" % line for line in ["configure terminal"] + lines)
    status, out, err = router.net.cmd_status("vtysh -d bgpd " + args, warn=False)
    return status, out + err


def daemon(router, name):
    for found, proc in router.net.listDaemons():
        if found == name:
            return proc
    return None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_daemon(router, name):
    return None if daemon(router, name) else "%s does not run" % name


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_no_instance(router):
    "bgpd answers and has no BGP instance: it read none of its file yet."
    out = router.vtysh_cmd("show bgp vrf all json", isjson=True, daemon="bgpd")
    return None if out == {} else "bgpd shows %s" % out


def start(router, names, replay_config=True):
    error = router.net.startRouterDaemons(names, replay_config=replay_config)
    assert error == "", "%s: starting %s: %s" % (router.name, names, error)
    if replay_config:
        config_loads_ok(router)


R1_FIRST = {A: (200, 0), C3: (300, 0)}
R3_FIRST = {A: (None, 77)}


def test_policy_from_mgmtd(tgen):
    """r1 and r3 hold only what M permits, with M's sets. r3's bgpd read
    its file after mgmtd's first configuration."""
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    config_loads_ok(r1)
    config_loads_ok(r2)
    native_edit_ok(r2, "merge", "/", tags())
    native_edit_ok(r1, "merge", "/", r1_policy())
    assert wait_table(r1, R1_FIRST) is None
    assert wait_table(r3, R3_FIRST) is None


def test_community_list_of_bgpd(tgen):
    """M's `match community C` reads the community-list C of bgpd's text:
    an entry added to C moves 10.0.4.0/24 in, its removal moves it out.
    The entry is not in frr.conf, which a restart replays."""
    r1 = tgen.gears["r1"]
    entry = "bgp community-list standard C seq 10 permit 65002:4"
    status, out = text_to_bgpd(r1, [entry])
    assert status == 0, out
    assert wait_table(r1, {A: (200, 0), C3: (300, 0), D4: (300, 0)}) is None
    status, out = text_to_bgpd(r1, ["no " + entry])
    assert status == 0, out
    assert wait_table(r1, R1_FIRST) is None


def test_list_edit_alone_moves_a_route(tgen):
    "An edit of P alone, in mgmtd, brings 10.0.2.0/24 to r1 and r3."
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    for router in (r1, r3):
        native_edit_ok(
            router,
            "merge",
            P_XPATH,
            {"frr-filter:prefix-list": [prefix_list("P", [A, B])]},
        )
    assert wait_table(r1, {A: (200, 0), B: (200, 0), C3: (300, 0)}) is None
    assert wait_table(r3, {A: (None, 77), B: (None, 77)}) is None


def test_policy_text_refused_by_bgpd(tgen):
    """Route-map and list text sent to bgpd alone is an unknown command,
    and bgpd creates nothing."""
    for router in (tgen.gears["r1"], tgen.gears["r3"]):
        for line in (
            "route-map T permit 10",
            "ip prefix-list T seq 5 permit 10.0.0.0/8",
            "access-list T permit any",
        ):
            status, out = text_to_bgpd(router, [line])
            assert status != 0 and "Unknown command" in out, "%s: %s: %s" % (
                router.name,
                line,
                out,
            )
        assert sorted(bgpd_maps(router)) == ["M"], bgpd_maps(router)
        assert bgpd_prefix_lists(router) == {"P"}, bgpd_prefix_lists(router)


def test_bgpd_restart(tgen):
    """bgpd restarted alone: r1 and r3 come back to the same state, and
    bgpd shows M. r3's bgpd reads its file only once mgmtd's first
    configuration is applied: while it is held back, bgpd has no instance."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    r1_live, r3_live = table(r1), table(r3)
    r1.net.killRouterDaemons(["bgpd"])
    start(r1, ["bgpd"])
    r3.net.killRouterDaemons(["bgpd"])
    with backend_init_held(r3):
        start(r3, ["bgpd"], replay_config=False)
        assert wait_daemon(r3, "bgpd") is None
        assert wait_no_instance(r3) is None
    assert wait_table(r1, r1_live) is None
    assert wait_table(r3, r3_live) is None
    for router in (r1, r3):
        assert wait_bgpd_map(router, "M", True) is None


def test_map_removed(tgen):
    """M removed from mgmtd while bound: bgpd no longer has it, and the
    binding to a route-map that does not exist denies every route. The
    sessions stay up."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    for router in (r1, r3):
        native_edit_ok(router, "remove", M_XPATH)
    for router in (r1, r3):
        assert wait_bgpd_map(router, "M", False) is None
        assert wait_table(router, {}) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
