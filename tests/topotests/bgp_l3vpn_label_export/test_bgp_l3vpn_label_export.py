#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2023 by Louis Scalbert <louis.scalbert@6wind.com>
# Copyright 2023 6WIND S.A.
#

"""

"""

import os
import re
import sys
import json
import pytest
import functools

from copy import deepcopy

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import (
    kill_router_daemons,
    start_router_daemons,
    step,
    shutdown_bringup_interface_in_kernel,
)
from lib.mgmt_edit import (
    config_loads_ok,
    edit_ok,
    edits_ok,
    vrf_edits,
    vrf_xpath,
)
from lib import bgp_copies

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.ldpd,
    pytest.mark.staticd,
    pytest.mark.mgmtd,
]

# r1 and r2 run bgpd --model: BGP is the tree of rN/bgp.json, and a change
# of a test is a commit of the tree
VRF1_VPN = (
    "/frr-vrf:vrf[name='vrf1']/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking"
)


def vrf1_vpn_commit(router, vpn):
    "A merge of vpn into the vpn-leaking of IPv4 unicast of router's vrf vrf1."
    edit_ok(
        router,
        "merge",
        vrf_xpath("vrf1"),
        {
            "frr-vrf:vrf": [
                {
                    "name": "vrf1",
                    "frr-bgp:bgp": {
                        "address-family": {"ipv4-unicast": {"vpn-leaking": vpn}}
                    },
                }
            ]
        },
    )


def label_commit(router, label):
    "classic: label vpn export LABEL (a number or auto) in vrf1."
    vrf1_vpn_commit(router, {"export-label": label})


def label_unset_commit(router):
    """classic: no label vpn export auto in vrf1, while export vpn stays
    on: classic then exports with the implicit null label (3). The model
    refuses an export without a label (implicit-null export is classic only), so
    export-to-vpn goes with the label in one commit."""
    edits_ok(
        router,
        [
            ("delete", VRF1_VPN + "/export-label", None),
            ("delete", VRF1_VPN + "/export-to-vpn", None),
        ],
    )


def label_auto_again_commit(router):
    """classic: label vpn export auto after label_unset_commit(); the model
    writes export-to-vpn again with the label."""
    vrf1_vpn_commit(router, {"export-label": "auto", "export-to-vpn": True})


def build_topo(tgen):
    for rtr in [1, 2]:
        tgen.add_router("r{}".format(rtr))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for rtr in [1, 2]:
        tgen.gears["r{}".format(rtr)].cmd("ip link add vrf1 type vrf table 10")
        shutdown_bringup_interface_in_kernel(
            tgen.gears["r{}".format(rtr)].tgen,
            tgen.gears["r{}".format(rtr)].name,
            "vrf1",
            True,
        )
        tgen.gears["r{}".format(rtr)].cmd(
            "ip address add dev vrf1 192.0.3.{}/32".format(rtr)
        )
        tgen.gears["r{}".format(rtr)].run(
            "sysctl -w net.mpls.conf.r{}-eth0.input=1".format(rtr)
        )
        tgen.gears["r{}".format(rtr)].run("sysctl -w net.mpls.conf.vrf1.input=1")

    # one frr.conf: the text of zebra, staticd and ldpd. BGP is rN/bgp.json,
    # committed by the first test: not a YANG section of frr.conf, because
    # the start of a single daemon (ldpd below) loads frr.conf again, which
    # would merge the start tree over the labels the tests committed
    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            daemons=["zebra", "staticd", "ldpd", ("bgpd", "--model")],
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_the_configuration_loads():
    """frr.conf loaded without a refusal, then each router's BGP tree
    (rN/bgp.json) in one commit."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname, router in tgen.routers().items():
        config_loads_ok(router)
        with open(os.path.join(CWD, rname, "bgp.json")) as conf:
            tree = json.load(conf)
        edits_ok(router, vrf_edits("merge", tree))
    bgp_copies.check("test_the_configuration_loads")


def check_bgp_vpn_prefix(label, rname="r1", rd=None):
    tgen = get_topogen()

    if rd:
        output = json.loads(
            tgen.gears[rname].vtysh_cmd(
                "show bgp ipv4 vpn rd {} 192.0.3.2/32 json".format(rd)
            )
        )
    else:
        output = json.loads(
            tgen.gears[rname].vtysh_cmd(
                "show bgp vrf vrf1 ipv4 unicast 192.0.3.2/32 json"
            )
        )

    if label == "auto":
        expected = {
            "paths": [
                {
                    "valid": True,
                    "aspath": {"string": "65002"},
                    "nexthops": [{"ip": "192.0.2.2"}],
                },
            ]
        }
    elif label and not rd:
        expected = {
            "paths": [
                {
                    "valid": True,
                    "remoteLabels": [label],
                    "aspath": {"string": "65002"},
                    "nexthops": [{"ip": "192.0.2.2"}],
                },
            ]
        }
    elif label and rd:
        expected = {
            "102:1": {
                "prefix": "192.0.3.2/32",
                "paths": [
                    {
                        "valid": True,
                        "remoteLabels": [label],
                        "nexthops": [{"ip": "0.0.0.0"}],
                    }
                ],
            }
        }
    else:
        expected = {}

    return topotest.json_cmp(output, expected, exact=(label is None))


def check_mpls_table(label, protocol):
    tgen = get_topogen()

    if label == "auto":
        cmd = "show mpls table json"
    else:
        cmd = "show mpls table {} json".format(label)

    output = json.loads(tgen.gears["r2"].vtysh_cmd(cmd))

    if label == "auto" and protocol:
        output_copy = deepcopy(output)
        for _, data in output_copy.items():
            for nexthop in data.get("nexthops", []):
                if nexthop.get("type", None) != protocol:
                    continue
                output = data
                break

    if protocol:
        expected = {
            "nexthops": [
                {
                    "type": protocol,
                },
            ]
        }
    else:
        expected = {}

    return topotest.json_cmp(output, expected, exact=(protocol is None))


def check_mpls_ldp_binding():
    tgen = get_topogen()

    output = json.loads(
        tgen.gears["r1"].vtysh_cmd("show mpls ldp binding 192.0.2.2/32 json")
    )
    expected = {
        "bindings": [
            {
                "prefix": "192.0.2.2/32",
                "localLabel": "16",  # first available label
                "inUse": 1,
            },
        ]
    }

    return topotest.json_cmp(output, expected)


def check_label_table_state(ldp_regex=None, bgp_present=None, required_lines=None):
    tgen = get_topogen()
    output = tgen.gears["r2"].vtysh_cmd("show debugging label-table")

    if ldp_regex and not re.search(ldp_regex, output):
        return "LDP label chunk state mismatch"

    if bgp_present is True and "Proto bgp: " not in output:
        return "Failed to see BGP label chunk"
    if bgp_present is False and "Proto bgp: " in output:
        return "Unexpected BGP label chunk"

    if required_lines:
        for line in required_lines:
            if line not in output:
                return "Missing expected label chunk: {}".format(line)

    return None


def test_convergence():
    "Test protocol convergence"

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Check BGP and LDP convergence")
    test_func = functools.partial(check_bgp_vpn_prefix, 2222)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see BGP prefix on R1"

    test_func = functools.partial(check_mpls_ldp_binding)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP binding on R2"

    test_func = functools.partial(check_mpls_table, 16, "LDP")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP label on R2"

    test_func = functools.partial(check_mpls_table, 2222, "BGP")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see BGP label on R2"

    test_func = functools.partial(
        check_label_table_state,
        ldp_regex=r"Proto ldp: \[16/(1[7-9]|[2-9]\d+|\d{3,})\]",
        required_lines=["Proto bgp: [2222/2222]"],
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to verify debug label-table state"
    bgp_copies.check("test_convergence")


def test_vpn_label_export_16():
    "Test that assigning the label value of 16 is not possible because it used by LDP"

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    label_commit(tgen.gears["r2"], 16)

    step("Check that label vpn export 16 fails")
    test_func = functools.partial(check_bgp_vpn_prefix, None)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Unexpected BGP prefix on R1"

    test_func = functools.partial(check_mpls_ldp_binding)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP binding on R2"

    test_func = functools.partial(check_mpls_table, 16, "LDP")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP label on R2"

    test_func = functools.partial(check_mpls_table, 2222, None)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Unexpected BGP label on R2"

    test_func = functools.partial(
        check_label_table_state,
        ldp_regex=r"Proto ldp: \[16/(1[7-9]|[2-9]\d+|\d{3,})\]",
        bgp_present=False,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to verify debug label-table state"
    bgp_copies.check("test_vpn_label_export_16")


def test_vpn_label_export_2222():
    "Test that setting back the label value of 2222 works"

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    label_commit(tgen.gears["r2"], 2222)

    step("Check that label vpn export 2222 is OK")
    test_func = functools.partial(check_bgp_vpn_prefix, 2222)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see BGP prefix on R1"

    test_func = functools.partial(check_mpls_ldp_binding)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP binding on R2"

    test_func = functools.partial(check_mpls_table, 16, "LDP")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP label on R2"

    test_func = functools.partial(check_mpls_table, "auto", "BGP")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Unexpected BGP label on R2"

    test_func = functools.partial(
        check_label_table_state,
        ldp_regex=r"Proto ldp: \[16/(1[7-9]|[2-9]\d+|\d{3,})\]",
        required_lines=["Proto bgp: [2222/2222]"],
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to verify debug label-table state"
    bgp_copies.check("test_vpn_label_export_2222")


def test_vpn_label_export_auto():
    "Test that setting label vpn export auto works"

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    label_commit(tgen.gears["r2"], "auto")

    step("Check that label vpn export auto is OK")
    test_func = functools.partial(check_bgp_vpn_prefix, "auto")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see BGP prefix on R1"

    test_func = functools.partial(check_mpls_ldp_binding)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP binding on R2"

    test_func = functools.partial(check_mpls_table, 16, "LDP")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP label on R2"

    test_func = functools.partial(check_mpls_table, "auto", "BGP")
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, "Failed to see BGP label on R2"

    test_func = functools.partial(
        check_label_table_state,
        ldp_regex=r"Proto ldp: \[16/(1[7-9]|[2-9]\d+|\d{3,})\]",
        bgp_present=True,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to verify debug label-table state"
    bgp_copies.check("test_vpn_label_export_auto")


def test_vpn_label_export_no_auto():
    "Test that UNsetting label vpn export auto removes the prefix from R1 table and R2 LDP table"

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    output = json.loads(
        tgen.gears["r1"].vtysh_cmd("show bgp vrf vrf1 ipv4 unicast 192.0.3.2/32 json")
    )

    auto_label = None
    auto_list = output.get("paths")[0].get("remoteLabels", None)
    if auto_list is not None:
        auto_label = auto_list[0]

    assert auto_label is not None, "Failed to fetch prefix label on R1"

    label_unset_commit(tgen.gears["r2"])

    step("Check that no label vpn export auto is OK")
    # The model differs from classic on purpose: classic keeps exporting
    # with the implicit null label (3), the model requires a label for an
    # export (implicit-null
    # export is classic only), so the export went with the label
    # (label_unset_commit()) and r2 has no route of its own under 102:1.
    test_func = functools.partial(check_bgp_vpn_prefix, None, rname="r2", rd="102:1")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Unexpected BGP prefix on R2"

    test_func = functools.partial(check_mpls_ldp_binding)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP binding on R2"

    test_func = functools.partial(check_mpls_table, 16, "LDP")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP label on R2"

    test_func = functools.partial(check_mpls_table, auto_label, None)
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, "Unexpected BGP label on R2"

    test_func = functools.partial(
        check_label_table_state,
        ldp_regex=r"Proto ldp: \[16/(1[7-9]|[2-9]\d+|\d{3,})\]",
        bgp_present=False,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to verify debug label-table state"
    bgp_copies.check("test_vpn_label_export_no_auto")


def test_vpn_label_export_auto_back():
    "Test that setting back label vpn export auto works"

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    output = json.loads(
        tgen.gears["r2"].vtysh_cmd("show bgp vrf vrf1 ipv4 unicast 192.0.3.2/32 json")
    )

    label_auto_again_commit(tgen.gears["r2"])

    step("Check that label vpn export auto is OK")
    test_func = functools.partial(check_bgp_vpn_prefix, "auto")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see BGP prefix on R1"

    test_func = functools.partial(check_mpls_ldp_binding)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP binding on R2"

    test_func = functools.partial(check_mpls_table, 16, "LDP")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP label on R2"

    test_func = functools.partial(check_mpls_table, "auto", "BGP")
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, "Failed to see BGP label on R2"

    test_func = functools.partial(
        check_label_table_state,
        ldp_regex=r"Proto ldp: \[16/(1[7-9]|[2-9]\d+|\d{3,})\]",
        bgp_present=True,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to verify debug label-table state"
    bgp_copies.check("test_vpn_label_export_auto_back")


def test_vpn_label_export_manual_from_auto():
    "Test that setting a manual label value from the BGP chunk range works"

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    output = json.loads(
        tgen.gears["r1"].vtysh_cmd("show bgp vrf vrf1 ipv4 unicast 192.0.3.2/32 json")
    )

    auto_label = None
    auto_list = output.get("paths")[0].get("remoteLabels", None)
    if auto_list is not None:
        auto_label = auto_list[0]

    assert auto_label is not None, "Failed to fetch prefix label on R1"

    auto_label = auto_label + 1

    label_commit(tgen.gears["r2"], auto_label)

    step("Check that label vpn export {} is OK".format(auto_label))
    test_func = functools.partial(
        check_bgp_vpn_prefix, auto_label, rname="r2", rd="102:1"
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see BGP prefix on R2"

    test_func = functools.partial(check_mpls_ldp_binding)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP binding on R2"

    test_func = functools.partial(check_mpls_table, 16, "LDP")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP label on R2"

    test_func = functools.partial(check_mpls_table, auto_label, "BGP")
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, "Failed to see BGP label on R2"

    test_func = functools.partial(
        check_label_table_state,
        ldp_regex=r"Proto ldp: \[16/(1[7-9]|[2-9]\d+|\d{3,})\]",
        bgp_present=True,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to verify debug label-table state"
    bgp_copies.check("test_vpn_label_export_manual_from_auto")


def test_vpn_label_configure_dynamic_range():
    "Test that if a dynamic range is configured, then the next dynamic allocations will be done in that block"

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    edit_ok(
        tgen.gears["r2"],
        "merge",
        "/frr-router:router",
        {
            "frr-router:router": {
                "mpls": {"dynamic-label-block": {"start": 500, "end": 1000}}
            }
        },
    )
    label_commit(tgen.gears["r2"], "auto")
    step("Check that label vpn export auto starting at 500 is OK")
    test_func = functools.partial(check_bgp_vpn_prefix, 500, rname="r2", rd="102:1")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Unexpected BGP prefix on R2"

    test_func = functools.partial(check_mpls_table, 500, "BGP")
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, "Unexpected BGP label on R2"

    test_func = functools.partial(check_label_table_state, bgp_present=True)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to verify debug label-table state"
    bgp_copies.check("test_vpn_label_configure_dynamic_range")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))


def test_vpn_label_restart_ldp():
    "Test that if a dynamic range is configured, then when LDP restarts, it follows the new dynamic range"

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router_list = tgen.routers()

    step("Kill LDP on R2")
    kill_router_daemons(tgen, "r2", ["ldpd"])

    _, result = topotest.run_and_expect(
        lambda: "Proto ldp: "
        not in tgen.gears["r2"].vtysh_cmd("show debugging label-table"),
        True,
        count=60,
        wait=0.5,
    )
    assert result is True, "Unexpected LDP label chunk"

    step("Bring up LDP on R2")

    start_router_daemons(tgen, "r2", ["ldpd"])

    test_func = functools.partial(check_mpls_table, 628, "LDP")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see LDP label on R2"

    test_func = functools.partial(
        check_label_table_state,
        required_lines=["Proto ldp: [628/691]", "Proto ldp: [692/755]"],
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to verify LDP label chunk ranges"
    bgp_copies.check("test_vpn_label_restart_ldp")


def test_vpn_label_unconfigure_dynamic_range():
    "Test that if the dynamic range is unconfigured, then the next dynamic allocations will be done at the first free place."

    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    edit_ok(tgen.gears["r2"], "remove", "/frr-router:router/mpls/dynamic-label-block")
    step("Check that unconfiguring label vpn export auto will remove BGP label chunk")
    label_unset_commit(tgen.gears["r2"])

    test_func = functools.partial(check_label_table_state, bgp_present=False)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Unexpected BGP label chunk"

    label_auto_again_commit(tgen.gears["r2"])
    step("Check that label vpn export auto starting at 16 is OK")
    test_func = functools.partial(check_bgp_vpn_prefix, 16, rname="r2", rd="102:1")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Unexpected BGP prefix on R2"

    test_func = functools.partial(check_mpls_table, 16, "BGP")
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, "Unexpected BGP label on R2"

    test_func = functools.partial(check_label_table_state, bgp_present=True)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Failed to see BGP label chunk"
    bgp_copies.check("test_vpn_label_unconfigure_dynamic_range")
