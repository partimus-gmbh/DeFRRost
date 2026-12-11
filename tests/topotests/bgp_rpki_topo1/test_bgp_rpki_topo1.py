#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright 2023 6WIND S.A.

import os
import sys
import json
import time
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import step, shutdown_bringup_interface_in_kernel
from lib.topolog import logger
from lib.mgmt_edit import config_loads_ok, edit_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd, pytest.mark.mgmtd]

# r2 runs bgpd --model with the rpki module: its BGP and RPKI are model data
SERVICES = "/frr-services:services"
BASE = SERVICES + "/l3vpn[name='default']/frr-bgp:bgp"
RPKI = BASE + "/frr-bgp-rpki:rpki"
VRF10 = SERVICES + "/l3vpn[name='vrf10']/frr-bgp:bgp"
RPKI_MODULE = "frr-bgp-rpki:rpki"


def rpki_cache(host):
    "The cache of preference 1 at host, port 15432."
    return {"preference": 1, "host": host, "tcp": {"port": 15432}}


def neighbor_merge(router, neighbor, data, base=BASE):
    "Merge data into the model node of neighbor of the instance at base."
    edit_ok(
        router,
        "merge",
        base + "/neighbor[address='%s']" % neighbor,
        {"frr-bgp:neighbor": [dict({"address": neighbor}, **data)]},
    )


def import_route_map(router, neighbor, name, base=BASE):
    "The import route-map of neighbor in IPv4 unicast: name, None deletes it."
    xpath = (
        base
        + "/neighbor[address='%s']/address-family/ipv4-unicast/import-route-map"
        % neighbor
    )
    if name is None:
        edit_ok(router, "delete", xpath)
        return
    neighbor_merge(
        router,
        neighbor,
        {"address-family": {"ipv4-unicast": {"import-route-map": name}}},
        base,
    )


def build_topo(tgen):
    for routern in range(1, 5):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r4"])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        if rname == "r2":
            router.load_frr_config(
                daemons=["zebra", "staticd", ("bgpd", "--model -M bgpd_rpki")]
            )
            continue
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_STATIC, os.path.join(CWD, "{}/staticd.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP,
            os.path.join(CWD, "{}/bgpd.conf".format(rname)),
            "--model",
        )

    tgen.gears["r2"].run("ip link add vrf10 type vrf table 10")
    shutdown_bringup_interface_in_kernel(
        tgen.gears["r2"].tgen,
        tgen.gears["r2"].name,
        "vrf10",
        True,
    )

    tgen.gears["r2"].run("ip link set r2-eth1 master vrf10")

    tgen.start_router()
    config_loads_ok(tgen.gears["r2"])

    global rtrd_process
    rtrd_process = {}

    for rname in ["r1", "r3"]:
        rtr_path = os.path.join(CWD, rname)
        log_dir = os.path.join(tgen.logdir, rname)
        log_file = os.path.join(log_dir, "rtrd.log")

        tgen.gears[rname].cmd("chmod u+x {}/rtrd.py".format(rtr_path))
        rtrd_process[rname] = tgen.gears[rname].popen(
            "{}/rtrd.py {}".format(rtr_path, log_file)
        )


def teardown_module(mod):
    tgen = get_topogen()

    for rname in ["r1", "r3"]:
        logger.info("{}: sending SIGTERM to rtrd RPKI server".format(rname))
        rtrd_process[rname].kill()
        rtrd_process[rname].wait()

    tgen.stop_topology()


def show_rpki_prefixes(rname, expected, vrf=None):
    tgen = get_topogen()

    if vrf:
        cmd = "show rpki prefix-table vrf {} json".format(vrf)
    else:
        cmd = "show rpki prefix-table json"

    output = json.loads(tgen.gears[rname].vtysh_cmd(cmd))

    return topotest.json_cmp(output, expected)


def show_rpki_valid(rname, expected, vrf=None):
    tgen = get_topogen()

    cmd = "show bgp ipv4 detail json"

    output = json.loads(tgen.gears[rname].vtysh_cmd(cmd))

    return topotest.json_cmp(output, expected)


def show_bgp_ipv4_table_rpki(rname, rpki_state, expected, vrf=None):
    tgen = get_topogen()

    cmd = "show bgp"
    if vrf:
        cmd += " vrf {}".format(vrf)
    cmd += " ipv4 unicast"
    if rpki_state:
        cmd += " rpki {}".format(rpki_state)
    cmd += " json"

    output = json.loads(tgen.gears[rname].vtysh_cmd(cmd))

    expected_nb = len(expected.get("routes"))
    output_nb = len(output.get("routes", {}))

    if expected_nb != output_nb:
        return {"error": "expected {} prefixes. Got {}".format(expected_nb, output_nb)}

    return topotest.json_cmp(output, expected)


def test_show_bgp_rpki_prefixes_valid():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    rname = "r2"
    expected = open(os.path.join(CWD, "{}/bgp_rpki_valid.json".format(rname))).read()
    expected_json = json.loads(expected)
    test_func = functools.partial(show_rpki_valid, rname, expected_json)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see RPKI on {}".format(rname)


def test_show_bgp_rpki_prefixes():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    rname = "r2"

    step("Check RPKI prefix table")

    expected = open(os.path.join(CWD, "{}/rpki_prefix_table.json".format(rname))).read()
    expected_json = json.loads(expected)
    test_func = functools.partial(show_rpki_prefixes, rname, expected_json)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see RPKI prefixes on {}".format(rname)

    for rpki_state in ["valid", "invalid", "notfound", None]:
        if rpki_state:
            step("Check RPKI state of prefixes in BGP table: {}".format(rpki_state))
        else:
            step("Check prefixes in BGP table")
        expected = open(
            os.path.join(
                CWD,
                "{}/bgp_table_rpki_{}.json".format(
                    rname, rpki_state if rpki_state else "any"
                ),
            )
        ).read()
        expected_json = json.loads(expected)
        test_func = functools.partial(
            show_bgp_ipv4_table_rpki, rname, rpki_state, expected_json
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
        assert result is None, "Unexpected prefixes RPKI state on {}".format(rname)


def test_show_bgp_rpki_prefixes_no_rpki_cache():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    def _show_rpki_no_connection(rname):
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show rpki cache-connection json")
        )

        return output == {"error": "No connection to RPKI cache server."}

    step("Remove RPKI server from configuration")
    rname = "r2"
    edit_ok(tgen.gears[rname], "delete", RPKI + "/cache[preference='1']")

    step("Check RPKI connection state")

    test_func = functools.partial(_show_rpki_no_connection, rname)
    _, result = topotest.run_and_expect(test_func, True, count=60, wait=0.5)
    assert result, "RPKI is still connected on {}".format(rname)


def test_show_bgp_rpki_prefixes_reconnect():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    step("Restore RPKI server configuration")

    rname = "r2"
    edit_ok(
        tgen.gears[rname],
        "merge",
        RPKI,
        {RPKI_MODULE: {"cache": [rpki_cache("192.0.2.1")]}},
    )

    step("Check RPKI prefix table")

    expected = open(os.path.join(CWD, "{}/rpki_prefix_table.json".format(rname))).read()
    expected_json = json.loads(expected)
    test_func = functools.partial(show_rpki_prefixes, rname, expected_json)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see RPKI prefixes on {}".format(rname)

    for rpki_state in ["valid", "invalid", "notfound", None]:
        if rpki_state:
            step("Check RPKI state of prefixes in BGP table: {}".format(rpki_state))
        else:
            step("Check prefixes in BGP table")
        expected = open(
            os.path.join(
                CWD,
                "{}/bgp_table_rpki_{}.json".format(
                    rname, rpki_state if rpki_state else "any"
                ),
            )
        ).read()
        expected_json = json.loads(expected)
        test_func = functools.partial(
            show_bgp_ipv4_table_rpki, rname, rpki_state, expected_json
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
        assert result is None, "Unexpected prefixes RPKI state on {}".format(rname)


def test_no_rpki_command():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    rname = "r2"

    def _show_rpki_none():
        # the VRF has no RPKI left: nothing to show, connection or configuration
        router = tgen.gears[rname]
        return all(
            json.loads(router.vtysh_cmd(cmd)) == {}
            for cmd in (
                "show rpki cache-connection json",
                "show rpki configuration json",
            )
        )

    def _show_rpki_connected():
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show rpki cache-connection json")
        )
        return "connectedGroup" in output and "connections" in output

    step("Remove the full RPKI configuration")
    edit_ok(tgen.gears[rname], "delete", RPKI)

    step("Verify the RPKI of the VRF is gone with its configuration")
    _, result = topotest.run_and_expect(_show_rpki_none, True, count=60, wait=0.5)
    assert result, "RPKI is still there on {} after its removal".format(rname)

    step("Restore RPKI configuration")
    edit_ok(
        tgen.gears[rname],
        "merge",
        RPKI,
        {RPKI_MODULE: {"retry-interval": 5, "cache": [rpki_cache("192.0.2.1")]}},
    )

    step("Verify RPKI reconnects after restoring configuration")
    _, result = topotest.run_and_expect(_show_rpki_connected, True, count=60, wait=0.5)
    assert result, "RPKI cache connection did not establish after restoring no rpki"

    step("Verify RPKI prefix table is repopulated")
    expected = open(os.path.join(CWD, "{}/rpki_prefix_table.json".format(rname))).read()
    expected_json = json.loads(expected)
    test_func = functools.partial(show_rpki_prefixes, rname, expected_json)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert (
        result is None
    ), "Failed to see RPKI prefixes on {} after no rpki restore".format(rname)


def test_show_bgp_rpki_route_map():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    step("Apply RPKI valid route-map on neighbor")

    rname = "r2"
    edit_ok(
        tgen.gears[rname],
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "RPKI",
                        "entry": [
                            {
                                "sequence": 10,
                                "action": "permit",
                                "match-condition": [
                                    {
                                        "condition": "frr-bgp-route-map:rpki",
                                        "rmap-match-condition": {
                                            "frr-bgp-route-map:rpki": "valid"
                                        },
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        },
    )
    import_route_map(tgen.gears[rname], "192.0.2.1", "RPKI")

    for rpki_state in ["valid", "invalid", "notfound", None]:
        if rpki_state:
            step("Check RPKI state of prefixes in BGP table: {}".format(rpki_state))
        else:
            step("Check prefixes in BGP table")
        expected = open(
            os.path.join(
                CWD,
                "{}/bgp_table_rmap_rpki_{}.json".format(
                    rname, rpki_state if rpki_state else "any"
                ),
            )
        ).read()
        expected_json = json.loads(expected)
        test_func = functools.partial(
            show_bgp_ipv4_table_rpki,
            rname,
            rpki_state,
            expected_json,
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
        assert result is None, "Unexpected prefixes RPKI state on {}".format(rname)


def test_show_bgp_rpki_prefixes_vrf():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    step("Configure RPKI cache server on vrf10")

    rname = "r2"
    edit_ok(
        tgen.gears[rname],
        "merge",
        VRF10 + "/frr-bgp-rpki:rpki",
        {RPKI_MODULE: {"cache": [rpki_cache("192.0.2.3")]}},
    )

    step("Check vrf10 RPKI prefix table")

    expected = open(os.path.join(CWD, "{}/rpki_prefix_table.json".format(rname))).read()
    expected_json = json.loads(expected)
    test_func = functools.partial(show_rpki_prefixes, rname, expected_json, vrf="vrf10")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see RPKI prefixes on {}".format(rname)

    for rpki_state in ["valid", "invalid", "notfound", None]:
        if rpki_state:
            step(
                "Check RPKI state of prefixes in vrf10 BGP table: {}".format(rpki_state)
            )
        else:
            step("Check prefixes in vrf10 BGP table")
        expected = open(
            os.path.join(
                CWD,
                "{}/bgp_table_rpki_{}.json".format(
                    rname, rpki_state if rpki_state else "any"
                ),
            )
        ).read()
        expected_json = json.loads(expected)
        test_func = functools.partial(
            show_bgp_ipv4_table_rpki, rname, rpki_state, expected_json, vrf="vrf10"
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
        assert result is None, "Unexpected prefixes RPKI state on {}".format(rname)


def test_show_bgp_rpki_route_map_vrf():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    step("Apply RPKI valid route-map on vrf10 neighbor")

    rname = "r2"
    import_route_map(tgen.gears[rname], "192.0.2.3", "RPKI", VRF10)

    for rpki_state in ["valid", "invalid", "notfound", None]:
        if rpki_state:
            step(
                "Check RPKI state of prefixes in vrf10 BGP table: {}".format(rpki_state)
            )
        else:
            step("Check prefixes in vrf10 BGP table")
        expected = open(
            os.path.join(
                CWD,
                "{}/bgp_table_rmap_rpki_{}.json".format(
                    rname, rpki_state if rpki_state else "any"
                ),
            )
        ).read()
        expected_json = json.loads(expected)
        test_func = functools.partial(
            show_bgp_ipv4_table_rpki,
            rname,
            rpki_state,
            expected_json,
            vrf="vrf10",
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
        assert result is None, "Unexpected prefixes RPKI state on {}".format(rname)


def test_bgp_ecommunity_rpki():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r4 = tgen.gears["r4"]

    # Flush all the states what was before and try sending out the prefixes
    # with RPKI extended community.
    r2.vtysh_cmd("clear ip bgp 192.168.4.4 soft out")

    def _bgp_check_ecommunity_rpki(community=None):
        output = json.loads(r4.vtysh_cmd("show bgp ipv4 unicast 198.51.100.0/24 json"))
        expected = {
            "paths": [
                {
                    "extendedCommunity": community,
                }
            ]
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_check_ecommunity_rpki, {"string": "OVS:valid"})
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Didn't receive RPKI extended community"

    edit_ok(
        r2,
        "delete",
        BASE
        + "/neighbor[address='192.168.4.4']/address-family/ipv4-unicast"
        + "/send-community/extended-rpki",
    )

    test_func = functools.partial(_bgp_check_ecommunity_rpki)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Received RPKI extended community"


def test_show_bgp_rpki_as_number():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    step("Check RPKI prefixes for ASN 65531")

    rname = "r2"
    output = json.loads(tgen.gears[rname].vtysh_cmd("show rpki as-number 65531 json"))

    # Expected output should show no prefixes for this ASN
    expected = {"ipv4PrefixCount": 0, "ipv6PrefixCount": 0, "prefixes": []}

    assert output == expected, "Found unexpected RPKI prefixes for ASN 65531"


def test_show_bgp_rpki_as_number_65530():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    step("Check RPKI prefixes for ASN 65530")

    rname = "r2"
    output = json.loads(tgen.gears[rname].vtysh_cmd("show rpki as-number 65530 json"))

    expected = {
        "prefixes": [
            {
                "prefix": "198.51.100.0",
                "prefixLenMin": 24,
                "prefixLenMax": 24,
                "asn": 65530,
            },
            {
                "prefix": "203.0.113.0",
                "prefixLenMin": 24,
                "prefixLenMax": 24,
                "asn": 65530,
            },
            {
                "prefix": "2001:db8:1::",
                "prefixLenMin": 48,
                "prefixLenMax": 48,
                "asn": 65530,
            },
        ],
        "ipv4PrefixCount": 2,
        "ipv6PrefixCount": 1,
    }

    result = topotest.json_cmp(output, expected)
    assert result is None, "RPKI prefixes for ASN 65530 do not match expected output"


def test_rpki_stop_and_check_connection():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    step("Stop RPKI on r2")
    rname = "r2"
    tgen.gears[rname].vtysh_cmd("rpki stop")

    step("Check RPKI cache connection status")
    output = json.loads(tgen.gears[rname].vtysh_cmd("show rpki cache-connection json"))

    expected = {"error": "No connection to RPKI cache server."}
    assert (
        output == expected
    ), "RPKI cache connection status does not show as disconnected"


def test_rpki_start_and_check_connection():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    step("Start RPKI on r2")
    rname = "r2"
    tgen.gears[rname].vtysh_cmd("rpki start")

    def _check_rpki_connection():
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show rpki cache-connection json")
        )
        # We expect to see a connected group and at least one connection
        return "connectedGroup" in output and "connections" in output

    step("Check RPKI cache connection status")
    _, result = topotest.run_and_expect(
        _check_rpki_connection, True, count=60, wait=0.5
    )
    assert result, "RPKI cache connection did not establish after start"


def test_rpki_invalid_state():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    step("Remove any existing route-map from r1 neighbor to see all routes")
    rname = "r2"
    import_route_map(tgen.gears[rname], "192.0.2.1", None)

    step("Verify RPKI invalid route is present")

    def _check_invalid_routes():
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show bgp ipv4 unicast rpki invalid json")
        )
        routes = output.get("routes", {})
        if "10.0.0.0/24" not in routes:
            return {"error": "10.0.0.0/24 not found in invalid routes"}
        return None

    _, result = topotest.run_and_expect(_check_invalid_routes, None, count=60, wait=0.5)
    assert result is None, "Failed to see RPKI invalid route on {}".format(rname)

    step("Verify valid routes are still present")

    def _check_valid_routes():
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show bgp ipv4 unicast rpki valid json")
        )
        routes = output.get("routes", {})
        if len(routes) != 2:
            return {"error": "expected 2 valid routes, got {}".format(len(routes))}
        return None

    _, result = topotest.run_and_expect(_check_valid_routes, None, count=60, wait=0.5)
    assert result is None, "Unexpected valid route count on {}".format(rname)

    step("Verify no notfound routes remain")

    def _check_no_notfound():
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show bgp ipv4 unicast rpki notfound json")
        )
        routes = output.get("routes", {})
        if len(routes) != 0:
            return {"error": "expected 0 notfound routes, got {}".format(len(routes))}
        return None

    _, result = topotest.run_and_expect(_check_no_notfound, None, count=60, wait=0.5)
    assert result is None, "Unexpected notfound routes on {}".format(rname)


def test_rpki_route_map_deny_invalid():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    step("Apply route-map denying RPKI invalid routes on neighbor")
    rname = "r2"
    edit_ok(
        tgen.gears[rname],
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "DENY-INVALID",
                        "entry": [
                            {
                                "sequence": 10,
                                "action": "deny",
                                "match-condition": [
                                    {
                                        "condition": "frr-bgp-route-map:rpki",
                                        "rmap-match-condition": {
                                            "frr-bgp-route-map:rpki": "invalid"
                                        },
                                    }
                                ],
                            },
                            {"sequence": 20, "action": "permit"},
                        ],
                    }
                ]
            }
        },
    )
    import_route_map(tgen.gears[rname], "192.0.2.1", "DENY-INVALID")

    step("Verify invalid route 10.0.0.0/24 is rejected")

    def _check_no_invalid():
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show bgp ipv4 unicast rpki invalid json")
        )
        routes = output.get("routes", {})
        return len(routes) == 0

    _, result = topotest.run_and_expect(_check_no_invalid, True, count=60, wait=0.5)
    assert result, "Invalid routes still present after deny route-map on {}".format(
        rname
    )

    step("Verify valid routes are still accepted")

    def _check_valid_present():
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show bgp ipv4 unicast rpki valid json")
        )
        routes = output.get("routes", {})
        return len(routes) == 2

    _, result = topotest.run_and_expect(_check_valid_present, True, count=60, wait=0.5)
    assert result, "Valid routes missing after deny-invalid route-map on {}".format(
        rname
    )

    step("Remove deny-invalid route-map from neighbor")
    import_route_map(tgen.gears[rname], "192.0.2.1", None)


def test_rpki_strict_mode():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    rname = "r2"

    step("Verify r4 peer is Established")

    def _check_r4_established():
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show bgp neighbor 192.168.4.4 json")
        )
        peer = output.get("192.168.4.4", {})
        return peer.get("bgpState") == "Established"

    _, result = topotest.run_and_expect(_check_r4_established, True, count=60, wait=0.5)
    assert result, "r4 peer not Established before strict test"

    step("Configure rpki strict on r4 neighbor and stop RPKI")
    neighbor_merge(tgen.gears[rname], "192.168.4.4", {"wait-for-rpki-cache": True})
    tgen.gears[rname].vtysh_cmd("rpki stop")

    step("Clear r4 peer to trigger FSM re-evaluation")
    tgen.gears[rname].vtysh_cmd("clear ip bgp 192.168.4.4")

    step("Verify r4 peer cannot reach Established (RPKI not connected)")
    established_seen = False
    for _ in range(15):
        time.sleep(1)
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show bgp neighbor 192.168.4.4 json")
        )
        peer = output.get("192.168.4.4", {})
        if peer.get("bgpState") == "Established":
            established_seen = True
            break

    assert (
        not established_seen
    ), "r4 reached Established despite rpki strict and no RPKI connection"

    step("Start RPKI and wait for cache connection")
    tgen.gears[rname].vtysh_cmd("rpki start")

    step("Verify r4 peer reaches Established after RPKI connects")
    _, result = topotest.run_and_expect(_check_r4_established, True, count=60, wait=0.5)
    assert (
        result
    ), "r4 peer did not reach Established after RPKI started with strict mode"

    step("Remove rpki strict from r4 neighbor")
    edit_ok(
        tgen.gears[rname],
        "delete",
        BASE + "/neighbor[address='192.168.4.4']/wait-for-rpki-cache",
    )


def test_rpki_extcommunity_match():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r4 = tgen.gears["r4"]

    step("Re-enable send-community extended rpki on r2 toward r4")
    neighbor_merge(
        r2,
        "192.168.4.4",
        {
            "address-family": {
                "ipv4-unicast": {"send-community": {"extended-rpki": True}}
            }
        },
    )
    r2.vtysh_cmd("clear ip bgp 192.168.4.4 soft out")

    step("Verify r4 receives OVS:valid extended community")

    def _check_ovs_valid():
        output = json.loads(r4.vtysh_cmd("show bgp ipv4 unicast 198.51.100.0/24 json"))
        expected = {"paths": [{"extendedCommunity": {"string": "OVS:valid"}}]}
        return topotest.json_cmp(output, expected)

    _, result = topotest.run_and_expect(_check_ovs_valid, None, count=30, wait=1)
    assert result is None, "r4 did not receive OVS:valid extended community"

    step("Verify r4 receives OVS:invalid for 10.0.0.0/24")

    def _check_ovs_invalid():
        output = json.loads(r4.vtysh_cmd("show bgp ipv4 unicast 10.0.0.0/24 json"))
        expected = {"paths": [{"extendedCommunity": {"string": "OVS:invalid"}}]}
        return topotest.json_cmp(output, expected)

    _, result = topotest.run_and_expect(_check_ovs_invalid, None, count=30, wait=1)
    assert result is None, "r4 did not receive OVS:invalid extended community"

    step("Apply route-map on r4 matching rpki-extcommunity valid")
    edit_ok(
        r4,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "MATCH-OVS",
                        "entry": [
                            {
                                "sequence": 10,
                                "action": "permit",
                                "match-condition": [
                                    {
                                        "condition": "frr-bgp-route-map:rpki-extcommunity",
                                        "rmap-match-condition": {
                                            "frr-bgp-route-map:rpki-extcommunity": "valid"
                                        },
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        },
    )
    import_route_map(r4, "192.168.4.2", "MATCH-OVS")

    step("Verify r4 only accepts routes with OVS:valid")

    def _check_r4_filtered():
        output = json.loads(r4.vtysh_cmd("show bgp ipv4 unicast json"))
        routes = output.get("routes", {})
        if "198.51.100.0/24" not in routes:
            return {"error": "198.51.100.0/24 missing (should have OVS:valid)"}
        if "203.0.113.0/24" not in routes:
            return {"error": "203.0.113.0/24 missing (should have OVS:valid)"}
        if "10.0.0.0/24" in routes:
            return {"error": "10.0.0.0/24 should be filtered (OVS:invalid)"}
        return None

    _, result = topotest.run_and_expect(_check_r4_filtered, None, count=60, wait=0.5)
    assert result is None, "rpki-extcommunity route-map filtering failed on r4"

    step("Clean up route-map on r4")
    import_route_map(r4, "192.168.4.2", None)


def test_rpki_ipv6_validation():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r3"]:
        logger.info("{}: checking if rtrd is running".format(rname))
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("Add IPv6 addresses and BGP peering between r1 and r2")
    r1.vtysh_cmd(
        """
configure
interface r1-eth0
 ipv6 address 2001:db8:100::1/64
"""
    )
    neighbor_merge(
        r1,
        "2001:db8:100::2",
        {
            "remote-as": 65002,
            "timers": {"keepalive": 1, "holdtime": 3, "connect-retry": 1},
            "address-family": {"ipv6-unicast": {"admin-state": "enable"}},
        },
    )
    edit_ok(
        r1,
        "merge",
        BASE,
        {
            "frr-bgp:bgp": {
                "address-family": {
                    "ipv6-unicast": {
                        "network": [
                            {"prefix": "2001:db8:1::/48"},
                            {"prefix": "2001:db8:2::/48"},
                        ]
                    }
                }
            }
        },
    )

    r2.vtysh_cmd(
        """
configure
interface r2-eth0
 ipv6 address 2001:db8:100::2/64
"""
    )
    neighbor_merge(
        r2,
        "2001:db8:100::1",
        {
            "remote-as": 65530,
            "timers": {"keepalive": 1, "holdtime": 3, "connect-retry": 1},
            "address-family": {"ipv6-unicast": {"admin-state": "enable"}},
        },
    )

    rname = "r2"

    step("Verify IPv6 RPKI valid route (2001:db8:1::/48)")

    def _check_ipv6_valid():
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show bgp ipv6 unicast 2001:db8:1::/48 json")
        )
        paths = output.get("paths", [])
        if not paths:
            return {"error": "no paths for 2001:db8:1::/48"}
        state = paths[0].get("rpkiValidationState")
        if state != "valid":
            return {"error": "expected valid, got {}".format(state)}
        return None

    _, result = topotest.run_and_expect(_check_ipv6_valid, None, count=60, wait=0.5)
    assert result is None, "IPv6 prefix 2001:db8:1::/48 not RPKI valid on {}".format(
        rname
    )

    step("Verify IPv6 RPKI notfound route (2001:db8:2::/48)")

    def _check_ipv6_notfound():
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show bgp ipv6 unicast 2001:db8:2::/48 json")
        )
        paths = output.get("paths", [])
        if not paths:
            return {"error": "no paths for 2001:db8:2::/48"}
        state = paths[0].get("rpkiValidationState")
        if state != "not found":
            return {"error": "expected not found, got {}".format(state)}
        return None

    _, result = topotest.run_and_expect(_check_ipv6_notfound, None, count=60, wait=0.5)
    assert result is None, "IPv6 prefix 2001:db8:2::/48 not RPKI notfound on {}".format(
        rname
    )


# the route-map that keeps every route but the RPKI invalid ones
DENY_INVALID = {
    "frr-route-map:lib": {
        "route-map": [
            {
                "name": "DENY-INVALID",
                "entry": [
                    {
                        "sequence": 10,
                        "action": "deny",
                        "match-condition": [
                            {
                                "condition": "frr-bgp-route-map:rpki",
                                "rmap-match-condition": {
                                    "frr-bgp-route-map:rpki": "invalid"
                                },
                            }
                        ],
                    },
                    {"sequence": 20, "action": "permit"},
                ],
            }
        ]
    }
}


def _route_present(router, neighbor, prefix, vrf=None):
    """True when the BGP table of vrf holds a path of neighbor for prefix;
    an empty show fails."""
    cmd = "show bgp{} ipv4 unicast json".format(" vrf " + vrf if vrf else "")
    output = json.loads(router.vtysh_cmd(cmd))
    if "routes" not in output:
        return "no BGP table"
    paths = output["routes"].get(prefix, [])
    return any(path.get("peerId") == neighbor for path in paths)


def _route_kept(router, neighbor, prefix, vrf=None):
    "True when the routes kept of neighbor before the policy hold prefix."
    cmd = "show bgp{} ipv4 unicast neighbors {} received-routes json".format(
        " vrf " + vrf if vrf else "", neighbor
    )
    output = json.loads(router.vtysh_cmd(cmd))
    if "receivedRoutes" not in output:
        return "no received routes: {}".format(output)
    return prefix in output["receivedRoutes"]


def _keep_pre_policy_routes(router, neighbor, base, keep):
    "keep-pre-policy-routes of neighbor in IPv4 unicast: set, or deleted."
    if keep:
        neighbor_merge(
            router,
            neighbor,
            {"address-family": {"ipv4-unicast": {"keep-pre-policy-routes": True}}},
            base,
        )
        return
    edit_ok(
        router,
        "delete",
        base
        + "/neighbor[address='%s']/address-family/ipv4-unicast/keep-pre-policy-routes"
        % neighbor,
    )


def _verdict_goes_with_the_rpki(base, neighbor, host, vrf=None):
    """The invalid route 10.0.0.0/24 of neighbor, denied by its import
    route-map: the RPKI container of base deleted, no cache is left and the
    stored route is evaluated again without a verdict, so it is accepted.
    The container created again, the route is denied once the cache is
    synced."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for rname in ["r1", "r3"]:
        if rtrd_process[rname].poll() is not None:
            pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    rpki = base + "/frr-bgp-rpki:rpki"

    step("Deny the RPKI invalid routes of {}, keeping its routes".format(neighbor))
    edit_ok(r2, "merge", "/frr-route-map:lib", DENY_INVALID)
    _keep_pre_policy_routes(r2, neighbor, base, True)
    import_route_map(r2, neighbor, "DENY-INVALID", base)
    test_func = functools.partial(_route_present, r2, neighbor, "10.0.0.0/24", vrf)
    _, result = topotest.run_and_expect(test_func, False, count=60, wait=0.5)
    assert result is False, "10.0.0.0/24 is not denied as invalid: {}".format(result)
    kept = functools.partial(_route_kept, r2, neighbor, "10.0.0.0/24", vrf)
    _, result = topotest.run_and_expect(kept, True, count=60, wait=0.5)
    assert result is True, "10.0.0.0/24 is not kept before the policy: {}".format(
        result
    )

    step("Delete the RPKI container: the route has no verdict and is accepted")
    edit_ok(r2, "delete", rpki)
    _, result = topotest.run_and_expect(test_func, True, count=60, wait=0.5)
    assert (
        result is True
    ), "10.0.0.0/24 keeps its invalid verdict with no RPKI left: {}".format(result)

    step("Create the RPKI container again: the route is denied once synced")
    edit_ok(
        r2,
        "merge",
        rpki,
        {RPKI_MODULE: {"retry-interval": 5, "cache": [rpki_cache(host)]}},
    )
    _, result = topotest.run_and_expect(test_func, False, count=60, wait=0.5)
    assert result is False, "10.0.0.0/24 is not denied again: {}".format(result)

    import_route_map(r2, neighbor, None, base)
    _keep_pre_policy_routes(r2, neighbor, base, False)


def test_rpki_deleted_takes_the_verdicts():
    _verdict_goes_with_the_rpki(BASE, "192.0.2.1", "192.0.2.1")


def test_rpki_of_a_vrf_deleted_takes_the_verdicts():
    _verdict_goes_with_the_rpki(VRF10, "192.0.2.3", "192.0.2.3", "vrf10")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
