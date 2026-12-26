#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the detail of a received route says about the tenants that import by its
route targets: for each of them the answer of the import, and whether the
tenant has a copy. A route that is not valid was not asked about.

Routes and checks: irb_import_common.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import get_topogen

from irb_edge_common import set_setting
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_l3vni as setup_module,
    teardown_module,
    ESI,
    INJ_RD,
    ensure_es,
    link_mac,
)
from irb_import_common import (
    GRE,
    L2VNI,
    L3VNI,
    MULTICAST,
    PEER_RMAC,
    ZERO,
    host_route,
    leaf2,
    mac_of,
    new_hosts,
    new_prefixes,
    offer,
    prefix_route,
    soon,
)

UNREACHABLE = "192.0.2.77"


def values_of(data, key):
    "Every value of key in data, however deep."
    if isinstance(data, dict):
        for name, value in data.items():
            if name == key:
                yield value
            yield from values_of(value, key)
    elif isinstance(data, list):
        for value in data:
            yield from values_of(value, key)


def shown_host(host):
    number, ip = host
    show = "show bgp l2vpn evpn route rd %s mac %s ip %s json"
    return leaf2().vtysh_cmd(show % (INJ_RD % L2VNI, mac_of(number), ip), isjson=True)


def shown_prefix(prefix):
    show = "show bgp l2vpn evpn route rd %s prefix %s json"
    return leaf2().vtysh_cmd(show % (INJ_RD % L3VNI, prefix), isjson=True)


def check_answer(shown, item, answer, copy, rmac=None):
    "The one path of item has one answer for t10: this one."
    out = shown(item)
    if not list(values_of(out, "valid")):
        return "leaf2 has no path of %s: %s" % (item, out)
    found = [entry for entries in values_of(out, "vrfImport") for entry in entries]
    want = {"answer": answer, "copy": copy}
    if rmac:
        want["routerMac"] = rmac
    if len(found) == 1 and all(found[0].get(k) == v for k, v in want.items()):
        return None
    return "%s: the answer of the import is %s, expected %s" % (item, found, want)


@pytest.mark.parametrize(
    "form,answer",
    [
        pytest.param({}, "import", id="import"),
        pytest.param({"label2": None}, "noSecondLabel", id="one-label"),
        pytest.param({"label2": 0}, "noSecondLabel", id="second-label-zero"),
        pytest.param({"rmac": None}, "noRouterMac", id="no-router-mac"),
        pytest.param({"rmac": MULTICAST}, "groupRouterMac", id="group-router-mac"),
        pytest.param({"encaps": (GRE,)}, "notVxlan", id="gre-alone"),
        pytest.param({"rmac": "own"}, "ownRouterMac", id="own-router-mac"),
    ],
)
def test_host_route(form, answer):
    "The answer for a MAC/IP route in each form."
    form = dict(form)
    if form.get("rmac") == "own":
        form["rmac"] = link_mac(leaf2(), "vlan%d" % L3VNI)
    hosts = new_hosts()
    offer(host_route(*host, **form) for host in hosts)
    used = answer == "import"
    for host in hosts:
        rmac = PEER_RMAC if used else None
        soon(check_answer, shown_host, host, answer, used, rmac)


def test_host_route_of_a_stripping_tenant():
    "The answer while the tenant strips, and after it."
    hosts = new_hosts()
    offer(host_route(*host) for host in hosts)
    set_setting(leaf2(), "rt2-irb-model/receive", "strip-symmetric", "domain")
    try:
        for host in hosts:
            soon(check_answer, shown_host, host, "stripped", False)
    finally:
        set_setting(leaf2(), "rt2-irb-model/receive", None, "domain")
    for host in hosts:
        soon(check_answer, shown_host, host, "import", True)


def test_host_route_of_the_own_site():
    "The answer while leaf2's MAC-VRFs have the route's site of origin."
    hosts = new_hosts()
    offer(host_route(*host, site=77) for host in hosts)
    for host in hosts:
        soon(check_answer, shown_host, host, "import", True)
    site = {"as2": {"global-admin": 65000, "local-admin": 77}}
    set_setting(leaf2(), "mac-vrf-site-of-origin", site, "domain")
    try:
        for host in hosts:
            soon(check_answer, shown_host, host, "ownSiteOfOrigin", False)
    finally:
        set_setting(leaf2(), "mac-vrf-site-of-origin", None, "domain")
    for host in hosts:
        soon(check_answer, shown_host, host, "import", True)


def test_host_route_on_a_local_segment():
    "The answer while the host's segment is one of leaf2, and after it."
    ensure_es(get_topogen())
    hosts = new_hosts()
    offer(host_route(*host, esi=ESI[1]) for host in hosts)
    for host in hosts:
        soon(check_answer, shown_host, host, "localSegment", False)
    leaf2().cmd_raises("ip link del esbond")
    for host in hosts:
        soon(check_answer, shown_host, host, "import", True)


@pytest.mark.parametrize(
    "form,answer",
    [
        pytest.param({}, "import", id="import"),
        pytest.param({"rmac": None}, "noRouterMac", id="no-router-mac"),
        pytest.param({"rmac": ZERO}, "noRouterMac", id="router-mac-zero"),
        pytest.param({"label": 0}, "notDirect", id="label-zero"),
        pytest.param({"esi": ESI[2]}, "notDirect", id="esi"),
        pytest.param({"encaps": (GRE,)}, "notVxlan", id="gre-alone"),
        pytest.param({"encaps": ()}, "vpnRoute", id="no-encapsulation"),
    ],
)
def test_prefix_route(form, answer):
    "The answer for an IP prefix route in each form."
    prefixes = new_prefixes()
    offer(prefix_route(prefix, **form) for prefix in prefixes)
    used = answer == "import"
    for prefix in prefixes:
        rmac = PEER_RMAC if used else None
        soon(check_answer, shown_prefix, prefix, answer, used, rmac)


@pytest.mark.parametrize(
    "gateways",
    [
        pytest.param(("127.0.0.5", "::1"), id="loopback"),
        pytest.param(("169.254.0.5", "fe80::5"), id="link-local"),
        pytest.param(("224.0.0.5", "ff02::5"), id="multicast"),
        pytest.param((None, "::ffff:10.0.200.5"), id="mapped"),
    ],
)
def test_prefix_route_with_a_gateway_that_is_no_host(gateways):
    """The gateway IP names no host that another node could mean: no copy, and
    the answer says so."""
    routes = [pair for pair in zip(new_prefixes(), gateways) if pair[1]]
    offer(prefix_route(prefix, gateway=gateway) for prefix, gateway in routes)
    for prefix, _ in routes:
        soon(check_answer, shown_prefix, prefix, "unusableGateway", False)


def test_route_that_is_not_valid():
    "The next hop of the route is not reachable: nobody asked the import."

    def check_not_asked():
        out = shown_host(host)
        if not list(values_of(out, "extendedCommunity")):
            return "leaf2 has no path of %s: %s" % (host, out)
        reasons = list(values_of(out, "vrfImportNotAsked"))
        answers = list(values_of(out, "vrfImport"))
        if reasons == ["pathNotValid"] and not answers:
            return None
        return "%s: not asked for %s, answers %s" % (host, reasons, answers)

    host = new_hosts()[0]
    offer([dict(host_route(*host), nexthop=UNREACHABLE)])
    soon(check_not_asked)
