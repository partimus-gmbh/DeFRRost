#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The table-map of a tenant
VRF decides on an EVPN MH host route also when bgpd installs it
through the L3 nexthop group of its ES (the domain's
es-host-routes-use-nexthop-group, use-es-l3nhg below).

The topology and the fixture are the ones of test_evpn_mh_v4_v6_num.py, on
the IPv4 underlay only: with the IPv6 underlay torm11 has no router MACs on
L3VNI 4000 (see check_zebra_l3_state() there), so no route of vrf1 goes
through a nexthop group.

Only the hosts on VLAN 1000 (hostd11, hostd21) have host routes in vrf1:
VLAN 1001 of hostd12 and hostd22 has no gateway address (config_svi()). So
hostd21 gets a second address, 45.0.0.121, on the same ES: its host route
is the permitted control, through the same ES nexthop group.

On torm11 the table-map TMAP of vrf1 denies the host route of hostd21's
first address (entry 10) and permits every other route with the metric 777
(entry 20). For use-es-l3nhg unset (the default, on), on and off, in this
order:

- the map is (re)applied live: the denied route is absent from zebra's vrf1
  table while bgpd holds it; the control route is installed with the metric
  777, through the ES nexthop group when the knob is on;
- `clear bgp *`: the routes arrive again under the map, same state;
- the map is edited to permit hostd21 with the metric 555: hostd21's route
  is installed with 555, through the ES nexthop group when the knob is on.

The nexthop-group branch applies the map too: hostd21's route is not
installed unfiltered, and the routes have the metric of the map, not of the
path.
"""

import os
import sys
import json
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import (
    edits_ok,
    vrf_xpath,
)

import test_evpn_mh_v4_v6_num as base
from test_evpn_mh_v4_v6_num import tgen_and_ip_version  # noqa: F401 (fixture)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.evpn,
    pytest.mark.mgmtd,
    pytest.mark.parametrize(
        "tgen_and_ip_version", ["ipv4"], indirect=True, scope="module"
    ),
]

DUT = "torm11"
SERVICES = "/frr-services:services"
VRF1_RIB_MAP = (
    "/frr-vrf:vrf"
    + "[name='vrf1']/frr-bgp:bgp/address-family/ipv4-unicast/rib-route-map"
)
HOST = "hostd21"
CONTROL_IP = "45.0.0.121"
CONTROL_METRIC = 777
PERMITTED_METRIC = 555


def setup_module(module):
    base.setup_module(module)


def host_ip():
    return base.compute_host_ip_mac(HOST)[0].split("/")[0]


def denied_prefix():
    return host_ip() + "/32"


def control_prefix():
    return CONTROL_IP + "/32"


def ping_gw(tgen):
    """
    The suite's pings, and one from the control address: torm21 and torm22
    learn its neighbor entry and advertise its MAC/IP route on hostd21's ES.
    """
    base.ping_anycast_gw(tgen)
    tgen.net.hosts[HOST].cmd_status(
        "ping -I {} -c 1 45.0.0.1".format(CONTROL_IP), warn=False
    )


def es_nhg(dut, esi):
    """
    bgpd's IPv4 nexthop group of the ES in vrf1, 0 when it has none. The
    "vrf" key holds the VRF's name_pretty, "VRF vrf1".
    """
    es_vrfs = json.loads(dut.vtysh_cmd("show bgp l2vpn evpn es-vrf json") or "[]")
    for es_vrf in es_vrfs:
        if es_vrf.get("esi") == esi and es_vrf.get("vrf") == "VRF vrf1":
            return es_vrf.get("ipv4NHG", 0)
    return 0


def zebra_selected(dut, prefix):
    output = json.loads(
        dut.vtysh_cmd("show ip route vrf vrf1 {} json".format(prefix)) or "{}"
    )
    return [
        route
        for route in output.get(prefix, [])
        if route.get("protocol") == "bgp" and route.get("selected")
    ]


def bgp_holds(dut, prefix):
    output = json.loads(
        dut.vtysh_cmd("show bgp vrf vrf1 ipv4 unicast {} json".format(prefix)) or "{}"
    )
    return bool(output.get("paths"))


def check_routes(tgen, use_nhg, expected):
    """
    expected: prefix -> metric of its route in zebra's vrf1 table, None for
    a route bgpd holds and zebra must not have. Both prefixes are hosts of
    hostd21's ES.
    """
    ping_gw(tgen)
    dut = tgen.gears[DUT]
    for prefix, metric in expected.items():
        if not bgp_holds(dut, prefix):
            return "{}: bgpd holds no vrf1 path for {}".format(DUT, prefix)
        routes = zebra_selected(dut, prefix)
        if metric is None:
            if routes:
                return "{}: {} denied by the table-map, in zebra: {}".format(
                    DUT, prefix, routes
                )
            continue
        if not routes:
            return "{}: {} not selected in zebra".format(DUT, prefix)
        route = routes[0]
        if route.get("metric") != metric:
            return "{}: {} metric {} expected: {}".format(DUT, prefix, metric, route)
        nhg = es_nhg(dut, base.host_es_map[HOST])
        uses_nhg = nhg != 0 and route.get("nexthopGroupId") == nhg
        if uses_nhg != use_nhg:
            return "{}: {} through the ES nexthop group {} expected {}: {}".format(
                DUT, prefix, nhg, use_nhg, route
            )
    return None


def expect(tgen, use_nhg, expected, message):
    test_func = partial(check_routes, tgen, use_nhg, expected)
    _, result = topotest.run_and_expect(test_func, None, count=40, wait=3)
    assert result is None, "{}: {}".format(message, result)


TMAP = "/frr-route-map:lib/route-map[name='TMAP']"


def tmap_entry(seq, action, match=False, metric=None):
    "An entry of route-map TMAP: match the prefix-list TMAP_DENY, set metric."
    entry = {"sequence": seq, "action": action}
    if match:
        entry["match-condition"] = [
            {
                "condition": "frr-route-map:ipv4-prefix-list",
                "rmap-match-condition": {"list-name": "TMAP_DENY"},
            }
        ]
    if metric is not None:
        entry["set-action"] = [
            {"action": "frr-route-map:set-metric", "rmap-set-action": {"value": metric}}
        ]
    return entry


def tmap_merge(*entries):
    return (
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [{"name": "TMAP", "entry": list(entries)}]
            }
        },
    )


def apply_deny(dut, restore):
    """
    The table-map in its denying form. The table-map is bound again every
    time: bgpd hands every route of vrf1 to zebra again on it, so the knob
    set before applies to the installed routes too.
    """
    if restore:
        edits = [("remove", TMAP + "/entry[sequence='5']", None)]
        entries = [tmap_entry(10, "deny", match=True)]
    else:
        edits = [
            (
                "merge",
                "/frr-filter:lib",
                {
                    "frr-filter:lib": {
                        "prefix-list": [
                            {
                                "type": "ipv4",
                                "name": "TMAP_DENY",
                                "entry": [
                                    {
                                        "sequence": 5,
                                        "action": "permit",
                                        "ipv4-prefix": denied_prefix(),
                                    }
                                ],
                            }
                        ]
                    }
                },
            )
        ]
        entries = [
            tmap_entry(10, "deny", match=True),
            tmap_entry(20, "permit", metric=CONTROL_METRIC),
        ]
    edits_ok(dut, edits + [tmap_merge(*entries)])
    edits_ok(dut, [("remove", VRF1_RIB_MAP, None)])
    rib_map = {"address-family": {"ipv4-unicast": {"rib-route-map": "TMAP"}}}
    entry = {"name": "vrf1", "frr-bgp:bgp": rib_map}
    edits_ok(dut, [("merge", vrf_xpath("vrf1"), {"frr-vrf:vrf": [entry]})])


def apply_permit(dut):
    edits_ok(
        dut,
        [
            ("delete", TMAP + "/entry[sequence='10']", None),
            tmap_merge(tmap_entry(5, "permit", match=True, metric=PERMITTED_METRIC)),
        ],
    )


def set_knob(dut, knob):
    "The domain's es-host-routes-use-nexthop-group, enable or disable."
    leaves = {"es-host-routes-use-nexthop-group": "enable" if knob else "disable"}
    domain = {"name": "dc", "evpn": {"multihoming": leaves}}
    edits_ok(dut, [("merge", SERVICES, {SERVICES[1:]: {"domain": [domain]}})])


def run_phase(tgen, knob, restore):
    """knob: None leaves use-es-l3nhg unset (its default, on)."""
    dut = tgen.gears[DUT]
    use_nhg = knob is not False
    label = {None: "unset", True: "on", False: "off"}[knob]

    if knob is not None:
        set_knob(dut, knob)

    denied = {denied_prefix(): None, control_prefix(): CONTROL_METRIC}
    apply_deny(dut, restore)
    expect(tgen, use_nhg, denied, "use-es-l3nhg {}, map applied".format(label))

    dut.vtysh_cmd("clear bgp *")
    expect(tgen, use_nhg, denied, "use-es-l3nhg {}, routes again".format(label))

    apply_permit(dut)
    expect(
        tgen,
        use_nhg,
        {denied_prefix(): PERMITTED_METRIC, control_prefix(): CONTROL_METRIC},
        "use-es-l3nhg {}, map edited to permit".format(label),
    )


def check_baseline(tgen, address):
    ping_gw(tgen)
    peers = [base.tor_ips["torm21"], base.tor_ips["torm22"]]
    return base.check_zebra_l3_state(tgen.gears[DUT], address, peers, tgen)


def test_table_map_baseline(tgen_and_ip_version):
    """Both host routes of hostd21's ES are in vrf1 through a nexthop group."""
    tgen, _ = tgen_and_ip_version
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tgen.net.hosts[HOST].cmd_status(
        "ip -4 addr add {}/24 dev torbond".format(CONTROL_IP), warn=False
    )
    for address in (host_ip(), CONTROL_IP):
        test_func = partial(check_baseline, tgen, address)
        _, result = topotest.run_and_expect(test_func, None, count=40, wait=3)
        assert result is None, "baseline: {}".format(result)


def test_table_map_knob_unset(tgen_and_ip_version):
    tgen, _ = tgen_and_ip_version
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    run_phase(tgen, None, restore=False)


def test_table_map_knob_on(tgen_and_ip_version):
    tgen, _ = tgen_and_ip_version
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    run_phase(tgen, True, restore=True)


def test_table_map_knob_off(tgen_and_ip_version):
    """
    Last: bgpd does not make the ES nexthop groups of ES-VRFs created while
    the knob is off when it is turned on again (bgp_evpn_l3nhg_zebra_ok()),
    a limit of the knob that this test pins.
    """
    tgen, _ = tgen_and_ip_version
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    run_phase(tgen, False, restore=True)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
