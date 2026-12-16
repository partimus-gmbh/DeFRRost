#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_suppress_fib.py
#
# Copyright (c) 2019 by
#

"""
"""

import os
import sys
import time
import json
import pytest
from functools import partial
from lib import static_model
from lib.topolog import logger

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import datastore, edit_ok, edits_ok

pytestmark = [pytest.mark.bgpd]

BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
FIB_DELAY = "advertise-after-fib-install-delay"


def build_topo(tgen):
    for routern in range(1, 4):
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


def bgp_merge(router, bgp):
    "Merge bgp into the default instance of router."
    edit_ok(
        router,
        "merge",
        "/frr-services:services",
        {"frr-services:services": {"l3vpn": [{"name": "default", "frr-bgp:bgp": bgp}]}},
    )


def running_bgp(router):
    "The default instance of router in mgmtd's running data."
    out = datastore(router, "running", BGP)
    assert "frr-bgp:bgp" in out, "{}: no default instance in running data: {}".format(
        router.name, out
    )
    return out["frr-bgp:bgp"]


def running_all_instances(router):
    "The all-instances settings of router in mgmtd's running data."
    out = datastore(router, "running", "/frr-bgp:bgp")
    # The answer holds the queried node at its top, or nothing when no
    # setting below it is left
    assert out == {} or "frr-bgp:bgp" in out, "{}: no BGP in running data: {}".format(
        router.name, out
    )
    return out.get("frr-bgp:bgp", {}).get("all-instances", {})


def check_fib_delay(router, delay, what):
    "The wait for the FIB is on, with delay explicit (None: not set)."
    bgp = running_bgp(router)
    assert bgp.get("advertise-after-fib-install") is True, "{}: {}".format(what, bgp)
    assert bgp.get(FIB_DELAY) == delay, "{}: {}".format(what, bgp)


def test_bgp_route():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]

    json_file = "{}/r3/v4_route.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp,
        r3,
        "show ip route 40.0.0.0 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=0.5)
    assertmsg = '"r3" JSON output mismatches'
    assert result is None, assertmsg

    json_file = "{}/r3/v4_route2.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp,
        r3,
        "show ip route 50.0.0.0 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, assertmsg

    json_file = "{}/r3/v4_route3.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp,
        r3,
        "show ip route 60.0.0.0 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, assertmsg


def test_bgp_better_admin_won():
    "A better Admin distance protocol may come along and knock us out"

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    static_model.vtysh_cmd(r2, "conf\nip route 40.0.0.0/8 10.0.0.10")

    json_file = "{}/r2/v4_override.json".format(CWD)
    expected = json.loads(open(json_file).read())

    logger.info(expected)
    test_func = partial(
        topotest.router_json_cmp, r2, "show ip route 40.0.0.0 json", expected
    )

    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assertmsg = '"r2" static route did not take over'
    assert result is None, assertmsg

    r3 = tgen.gears["r3"]

    json_file = "{}/r3/v4_override.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp, r3, "show ip route 40.0.0.0 json", expected
    )

    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = '"r3" route to 40.0.0.0 should have been lost'
    assert result is None, assertmsg

    static_model.vtysh_cmd(r2, "conf\nno ip route 40.0.0.0/8 10.0.0.10")

    json_file = "{}/r3/v4_route.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp,
        r3,
        "show ip route 40.0.0.0 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = '"r3" route to 40.0.0.0 did not come back'
    assert result is None, assertmsg


def test_bgp_allow_as_in():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    edit_ok(
        r2,
        "merge",
        "/frr-filter:lib",
        {
            "frr-filter:lib": {
                "access-list": [
                    {
                        "type": "ipv4",
                        "name": "access",
                        "entry": [
                            {
                                "sequence": 10,
                                "action": "permit",
                                "ipv4-prefix": "192.168.1.1/32",
                            }
                        ],
                    }
                ]
            }
        },
    )
    config_file = "{}/r2/bgpd.allowas_in.conf".format(CWD)
    r2.run("vtysh -f {}".format(config_file))
    bgp_merge(
        r2,
        {
            "neighbor": [
                {
                    "address": "10.0.0.10",
                    "address-family": {"ipv4-unicast": {"allow-own-as": 1}},
                },
                {
                    "address": "10.0.0.1",
                    "address-family": {"ipv4-unicast": {"allow-own-as": 1}},
                },
            ],
            "address-family": {
                "ipv4-unicast": {"redistribute": [{"protocol": "static"}]}
            },
        },
    )

    json_file = "{}/r2/bgp_ipv4_allowas.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp,
        r2,
        "show bgp ipv4 uni 192.168.1.1/32 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assertmsg = '"r2" static redistribution failed into bgp'
    assert result is None, assertmsg

    r1 = tgen.gears["r1"]

    json_file = "{}/r1/bgp_ipv4_allowas.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp,
        r1,
        "show bgp ipv4 uni 192.168.1.1/32 json",
        expected,
    )

    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = '"r1" 192.168.1.1/32 route should have arrived'
    assert result is None, assertmsg

    static_model.vtysh_cmd(r2, "conf\nno ip route 192.168.1.1/32 10.0.0.10")

    json_file = "{}/r2/no_bgp_ipv4_allowas.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp,
        r2,
        "show bgp ipv4 uni 192.168.1.1/32 json",
        expected,
    )

    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = '"r2" 192.168.1.1/32 route should be gone'
    assert result is None, assertmsg


def test_local_vs_non_local():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    def check_no_fib_pending():
        output = json.loads(r2.vtysh_cmd("show bgp ipv4 uni 60.0.0.0/24 json"))
        paths = output.get("paths", [])
        return all("fibPending" not in path for path in paths)

    _, result = topotest.run_and_expect(check_no_fib_pending, True, count=20, wait=1)
    assert result is True, "Route 60.0.0.0/24 should not have fibPending"


def test_ip_protocol_any_fib_filter():
    #    "Filtered route of source protocol any should not get installed in fib"

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    install = (
        "/frr-services:services/l3vpn[name='default']/frr-router:router/install-filter"
    )
    edits_ok(
        r2,
        [
            ("delete", install + "/ipv4/protocol[name='bgp']", None),
            (
                "merge",
                "/frr-services:services",
                {
                    "frr-services:services": {
                        "l3vpn": [
                            {
                                "name": "default",
                                "frr-router:router": {
                                    "install-filter": {
                                        "ipv4": {"all-protocols": "LIMIT"}
                                    }
                                },
                            }
                        ]
                    }
                },
            ),
        ],
    )
    test_bgp_route()


def test_bgp_suppress_fib_adv_delay():
    """Test configurable advertisement delay for suppress-fib-pending"""

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    # Verify default: suppress-fib-pending is already configured without
    # explicit delay, so the running data has no delay
    check_fib_delay(r2, None, "Default delay should not be in the running data")

    # Wait for peers to be established before testing delay changes
    def _check_peers_established():
        output = json.loads(r2.vtysh_cmd("show bgp summary json"))
        peers = output.get("ipv4Unicast", {}).get("peers", {})
        for peer_info in peers.values():
            if peer_info.get("state") != "Established":
                return False
        return True

    _, result = topotest.run_and_expect(
        _check_peers_established, True, count=30, wait=1
    )
    assert result is True, "Peers should be established before delay test"

    # Wait for BGP to be fully converged before sampling pfxRcd, by
    # ensuring that the table version hasn't changed for 10 seconds
    tv_state = {"version": None, "first_seen": None}

    def _table_version_stable_10s():
        output = json.loads(r2.vtysh_cmd("show bgp summary json"))
        tv = output.get("ipv4Unicast", {}).get("tableVersion")
        now = time.monotonic()
        if tv != tv_state["version"]:
            tv_state["version"] = tv
            tv_state["first_seen"] = now
            return False
        return (now - tv_state["first_seen"]) >= 10

    _, result = topotest.run_and_expect(
        _table_version_stable_10s, True, count=60, wait=1
    )
    assert result is True, "BGP tableVersion should be stable for 10s before delay test"

    # Record peer uptime before delay change
    output = json.loads(r2.vtysh_cmd("show bgp summary json"))
    peers_before = output.get("ipv4Unicast", {}).get("peers", {})
    pfx_rcvd_before = {
        peer: info.get("pfxRcd", 0) for peer, info in peers_before.items()
    }

    # Change delay while suppress-fib is already enabled (delay-only change)
    bgp_merge(r2, {FIB_DELAY: 50})
    check_fib_delay(r2, 50, "Custom delay should be in the running data")

    # Verify peers were NOT reset — they should still be Established
    # with the same prefix count (no session flap)
    output = json.loads(r2.vtysh_cmd("show bgp summary json"))
    peers_after = output.get("ipv4Unicast", {}).get("peers", {})
    for peer, info in peers_after.items():
        assert (
            info.get("state") == "Established"
        ), "Peer {} should remain Established after delay-only change".format(peer)
        assert info.get("pfxRcd", 0) == pfx_rcvd_before.get(
            peer, 0
        ), "Peer {} prefix count should not change on delay-only update".format(peer)

    # Change delay to 0 (no batching) — still delay-only, no reset
    bgp_merge(r2, {FIB_DELAY: 0})
    check_fib_delay(r2, 0, "Zero delay should be in the running data")

    output = json.loads(r2.vtysh_cmd("show bgp summary json"))
    peers_after = output.get("ipv4Unicast", {}).get("peers", {})
    for peer, info in peers_after.items():
        assert (
            info.get("state") == "Established"
        ), "Peer {} should remain Established after delay change to 0".format(peer)

    # Change delay to >1000ms — validates extended range up to 10000
    bgp_merge(r2, {FIB_DELAY: 5000})
    check_fib_delay(r2, 5000, "Extended delay (5000ms) should be in the running data")

    output = json.loads(r2.vtysh_cmd("show bgp summary json"))
    peers_after = output.get("ipv4Unicast", {}).get("peers", {})
    for peer, info in peers_after.items():
        assert (
            info.get("state") == "Established"
        ), "Peer {} should remain Established after delay change to 5000".format(peer)

    # Restore default delay (no explicit value)
    edit_ok(r2, "remove", "{}/{}".format(BGP, FIB_DELAY))
    check_fib_delay(r2, None, "Default delay should not be set after restore")

    # Verify routes still work after delay changes
    r3 = tgen.gears["r3"]
    json_file = "{}/r3/v4_route.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp,
        r3,
        "show ip route 40.0.0.0 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Routes should still be present after delay changes"


def test_bgp_suppress_fib_adv_delay_global():
    """Test configurable advertisement delay at global (CONFIG_NODE) level"""

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Enable global suppress-fib-pending with custom delay
    edit_ok(
        r1,
        "merge",
        "/frr-bgp:bgp",
        {
            "frr-bgp:bgp": {
                "all-instances": {
                    "advertise-after-fib-install": True,
                    FIB_DELAY: 100,
                }
            }
        },
    )
    output = running_all_instances(r1)
    assert (
        output.get("advertise-after-fib-install") is True
        and output.get(FIB_DELAY) == 100
    ), "Global custom delay should be in the running data: {}".format(output)

    # Disable global suppress-fib-pending
    edit_ok(r1, "remove", "/frr-bgp:bgp/all-instances/advertise-after-fib-install")
    edit_ok(r1, "remove", "/frr-bgp:bgp/all-instances/" + FIB_DELAY)
    output = running_all_instances(r1)
    assert (
        "advertise-after-fib-install" not in output and FIB_DELAY not in output
    ), "Global suppress-fib-pending should be removed: {}".format(output)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
