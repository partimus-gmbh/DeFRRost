#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
No EVPN setting of frr-services is taken and ignored.

- An EVPN setting that bgpd alone applies is taken while vrf default has no
  BGP, where it waits in bgpd. One of a tenant's IP-VRF without an AS is
  refused, and so is one of a tenant that has no IP-VRF.
- The subnet routes of a bridge domain without a vrf are refused.
- One domain only; a VNI once per domain, over the bridge domains and
  the L3VNIs.
- A domain has exactly one transport, written as one container.
- The built leaves are taken, with zebra applying them (the setting in use
  of the bridge domain, read from zebra).

mgmtd refuses from the same code with zebra and bgpd (--model) running and
with both stopped. Each refused commit leaves running and candidate as they
were. A commit of built leaves while both are stopped is taken, and zebra
started again applies mgmtd's running.
"""

import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib import policy_model
from lib.mgmt_edit import (
    VRF,
    config_loads_ok,
    edit_ok,
    edit_refused,
    edits_ok,
    edits_refused,
    vrf_edits,
)
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"

# The text of zebra/zebra_services_model.c.
ONE_DOMAIN = "Only one domain is supported: domain "

X_DOM = ROOT + "/domain[name='dc']"
X_IPVRF = "/frr-vrf:vrf[name='t1']/frr-services:l3vpn/domain[name='dc']"
X_BD = ROOT + "/vpls[name='bd100']/domain[name='dc']"
VPLS = ROOT + '/vpls[name="bd100"]'

COMMUNITIES = {
    "default-gateway-community": {"receive": "as-static"},
    "arp-nd-community": {
        "send": "gateway-only",
        "default-router-flag": "router",
        "receive-immutable-flag": "ignore",
        "anycast-override-flag": "disable",
    },
}

# Every built leaf, written with a value: the node, the domain dc and the
# bridge domain bd100 of the tenant t1 with VNI 100 in it.
BUILT = {
    "frr-vrf:vrf": [
        {"name": "default", "type": "underlay"},
        {"name": "t1", "type": "tenant"},
    ],
    MODULE: {
        "evpn": COMMUNITIES,
        "domain": [
            {
                "name": "dc",
                "transport": {"vxlan": {"admin-state": "enable"}},
                "underlay-vrf": "default",
                "evpn": COMMUNITIES,
            }
        ],
        "vpls": [
            {
                "name": "bd100",
                "vrf": "t1",
                "domain": [
                    {
                        "name": "dc",
                        "evpn": dict(
                            {"vni": 100, "mac-ip": {"advertise": "disable"}},
                            **COMMUNITIES
                        ),
                    }
                ],
            }
        ],
    },
}


def node_evpn(data):
    return {MODULE: {"evpn": data}}


def domain_evpn(data):
    return {MODULE: {"domain": [{"name": "dc", "evpn": data}]}}


def tenant(data):
    "The vrf entry t1 with data in it."
    return {"frr-vrf:vrf": [dict({"name": "t1"}, **data)]}


def ipvrf(evpn):
    return tenant({"frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": evpn}]}})


def bridge_domain(evpn):
    return {
        MODULE: {"vpls": [{"name": "bd100", "domain": [{"name": "dc", "evpn": evpn}]}]}
    }


def prefix_routes(family, data):
    return ipvrf({"ip-prefix-routes": {family: data}})


ASYMMETRIC = {"rt2-irb-model": {"send": "asymmetric-only"}}

RMAP = policy_model.ROUTE_MAPS
RM1 = policy_model.route_maps(
    policy_model.route_map("rm1", policy_model.entry(10, "permit"))
)

# Of each row that bgpd alone applies, and the subnet routes of a bridge
# domain: an id, the merge that writes it, the path of the leaf.
SETTING_CASES = [
    ("node-rt2", node_evpn(ASYMMETRIC), ROOT + "/evpn/rt2-irb-model/send"),
    (
        "node-rt2-default",
        node_evpn({"rt2-irb-model": {"send": "prefer-symmetric"}}),
        ROOT + "/evpn/rt2-irb-model/send",
    ),
    ("domain-rt2", domain_evpn(ASYMMETRIC), X_DOM + "/evpn/rt2-irb-model/send"),
    (
        "domain-auto-rt-format",
        domain_evpn({"auto-route-target-format": "rfc8365"}),
        X_DOM + "/evpn/auto-route-target-format",
    ),
    (
        "domain-mac-vrf-soo",
        domain_evpn(
            {
                "mac-vrf-site-of-origin": {
                    "as2": {"global-admin": 65000, "local-admin": 1}
                }
            }
        ),
        X_DOM + "/evpn/mac-vrf-site-of-origin/as2/global-admin",
    ),
    (
        "domain-gateway-ip-resolution",
        domain_evpn({"gateway-ip-resolution": {"mode": "strict"}}),
        X_DOM + "/evpn/gateway-ip-resolution/mode",
    ),
    (
        "domain-multihoming",
        domain_evpn({"multihoming": {"ead-evi-send": "disable"}}),
        X_DOM + "/evpn/multihoming/ead-evi-send",
    ),
    (
        "tenant-rt2",
        tenant({"frr-services:l3vpn": {"evpn": ASYMMETRIC}}),
        "/frr-vrf:vrf[name='t1']/frr-services:l3vpn/evpn/rt2-irb-model/send",
    ),
    (
        "ipvrf-rd",
        ipvrf({"rd": {"ipv4": {"administrator": "192.0.2.1", "assigned-number": 7}}}),
        X_IPVRF + "/evpn/rd/ipv4/administrator",
    ),
    (
        "ipvrf-route-target",
        ipvrf({"route-target": {"import": {"auto-route-target": "never"}}}),
        X_IPVRF + "/evpn/route-target/import/auto-route-target",
    ),
]
for _family in ("ipv4", "ipv6"):
    for _leaf, _value in (
        ("advertise", "enable"),
        ("export-route-map", "rm1"),
        ("gateway-ip", "enable"),
        ("readvertise-evpn-routes", "disable"),
        ("originate-default-route", "enable"),
    ):
        SETTING_CASES.append(
            (
                "ipvrf-%s-%s" % (_family, _leaf),
                prefix_routes(_family, {_leaf: _value}),
                X_IPVRF + "/evpn/ip-prefix-routes/%s/%s" % (_family, _leaf),
            )
        )
SETTING_CASES += [
    (
        "ipvrf-primary-ip",
        ipvrf({"advertise-primary-ip": {"address": "192.0.2.1"}}),
        X_IPVRF + "/evpn/advertise-primary-ip/address",
    ),
    ("ipvrf-rt2", ipvrf(ASYMMETRIC), X_IPVRF + "/evpn/rt2-irb-model/send"),
    (
        "bd-rd",
        bridge_domain(
            {"rd": {"as2": {"administrator": 65000, "assigned-number": 100}}}
        ),
        X_BD + "/evpn/rd/as2/administrator",
    ),
    (
        "bd-route-target",
        bridge_domain(
            {
                "route-target": {
                    "export": {"as2": [{"global-admin": 65000, "local-admin": 100}]}
                }
            }
        ),
        X_BD + "/evpn/route-target/export/as2[global-admin='65000'][local-admin='100']",
    ),
    (
        "bd-subnet-route",
        bridge_domain({"advertise-subnet-prefix-route": "enable"}),
        X_BD + "/evpn/advertise-subnet-prefix-route",
    ),
]

# frr-bgp's rules run before frr-services' in mgmtd (bgpd/bgp_model.h): a
# setting of a tenant needs its IP-VRF, one of an IP-VRF the tenant's AS, a
# bridge domain's subnet routes the tenant's entry.
RT2_NO_DOMAIN = (
    "the IRB model of a tenant needs its IP-VRF: "
    "write a domain entry in the l3vpn block of its vrf"
)
SUBNET_NO_DOMAIN = (
    "subnet routes are IP prefix routes of the tenant's IP-VRF: "
    "write an entry of this domain in the l3vpn block of the vpls's vrf"
)
SUBNET_NO_VRF = (
    "advertise-subnet-prefix-route needs vrf: "
    "the subnets are IP prefix routes of the tenant VRF."
)
TENANT_NO_AS = (
    "vrf t1: the BGP of a vrf needs an AS: "
    "write autonomous-system in it or in vrf default"
)


def refusal(case_id, xpath):
    "The text mgmtd refuses the case with, None where it takes it."
    if case_id == "bd-subnet-route":
        return xpath + ": " + SUBNET_NO_DOMAIN
    if case_id == "tenant-rt2":
        return xpath + ": " + RT2_NO_DOMAIN
    # such a setting gives the tenant BGP, with or without an l3vni
    if case_id.startswith("ipvrf-"):
        return TENANT_NO_AS
    return None


# id, merge, the container of the setting below its evpn
TAKEN_CASES = [
    (i, data, re.match(r".*?/evpn/[^/]+", xpath).group())
    for i, data, xpath in SETTING_CASES
    if refusal(i, xpath) is None
]
TAKEN_IDS = [case[0] for case in TAKEN_CASES]
TAKEN = [case[1:] for case in TAKEN_CASES]

# id, merge, text of the refusal
CASES = [
    (i, data, refusal(i, xpath))
    for i, data, xpath in SETTING_CASES
    if refusal(i, xpath) is not None
]
CASES += [
    (
        "r1-second-domain",
        {
            MODULE: {
                "domain": [
                    {
                        "name": "dc2",
                        "transport": {"vxlan": {}},
                        "underlay-vrf": "default",
                    }
                ]
            }
        },
        ONE_DOMAIN,
    ),
    (
        # the model refuses it, before any rule of a daemon
        "bd-subnet-route-without-vrf",
        {
            MODULE: {
                "vpls": [
                    {
                        "name": "bd2",
                        "domain": [
                            {
                                "name": "dc",
                                "evpn": {
                                    "vni": 200,
                                    "advertise-subnet-prefix-route": "enable",
                                },
                            }
                        ],
                    }
                ]
            }
        },
        SUBNET_NO_VRF,
    ),
    (
        # an l3vni gives the tenant BGP, which needs an AS
        "tenant-without-an-as",
        ipvrf({"l3vni": 4001}),
        TENANT_NO_AS,
    ),
    (
        "r2-l3vni-of-a-bridge-domain",
        # t1's BGP with an AS, so that frr-bgp passes it and zebra's rule
        # of one user per VNI refuses
        tenant(
            {
                "frr-bgp:bgp": {"autonomous-system": 65000},
                "frr-services:l3vpn": {
                    "domain": [{"name": "dc", "evpn": {"l3vni": 100}}]
                },
            }
        ),
        "VNI 100 is used twice in domain dc: the L3VNI of vrf t1 and vpls bd100",
    ),
    (
        "r2-two-bridge-domains",
        {
            MODULE: {
                "vpls": [
                    {
                        "name": "bd2",
                        "vrf": "t1",
                        "domain": [{"name": "dc", "evpn": {"vni": 100}}],
                    }
                ]
            }
        },
        "VNI 100 is used twice in domain dc: vpls bd100 and vpls bd2",
    ),
]
IDS = [case[0] for case in CASES]
REFUSED = [case[1:] for case in CASES]

DAEMONS = ["zebra", "bgpd"]


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with zebra and bgpd --model, mgmtd in front."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def wait_for(check, what, count=60, wait=1):
    """Run check until it answers None, at most count times wait seconds
    apart (topotest.run_and_expect()). Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def backends(router, present=True):
    "A check: zebra and bgpd are (present) or are not backends of mgmtd."

    def check():
        out = router.vtysh_cmd("show mgmt backend-adapter all")
        wrong = [d for d in DAEMONS if (d in out) != present]
        if not wrong:
            return None
        return "%s %s a backend of mgmtd: %s" % (
            wrong,
            "is not" if present else "is still",
            out,
        )

    return check


def send_in_use(router):
    "zebra's arp-nd-community send in use of bd100 and its origin, None if absent."
    out = router.vtysh_cmd("show mgmt get-data %s json" % VPLS)
    try:
        data = json.loads(out)
    except ValueError:
        return None
    for vpls in data.get(MODULE, {}).get("vpls", []):
        for dom in vpls.get("domain", []):
            if dom.get("name") == "dc":
                nd = dom.get("evpn", {}).get("arp-nd-community", {})
                return nd.get("oper-send"), nd.get("send-origin")
    return None


# The settings in use of bd100 that zebra reports, per built community leaf.
IN_USE = {
    "default-gateway-community": (("oper-receive", "receive-origin"),),
    "arp-nd-community": (
        ("oper-send", "send-origin"),
        ("oper-default-router-flag", "default-router-flag-origin"),
        ("oper-receive-immutable-flag", "receive-immutable-flag-origin"),
        ("oper-anycast-override-flag", "anycast-override-flag-origin"),
    ),
}


def in_use(router):
    """Every community setting zebra has in use for bd100, with its origin:
    {(container, oper leaf): (value, origin)}, {} if bd100 is absent."""
    out = router.vtysh_cmd("show mgmt get-data %s json" % VPLS)
    try:
        data = json.loads(out)
    except ValueError:
        return {}
    for vpls in data.get(MODULE, {}).get("vpls", []):
        for dom in vpls.get("domain", []):
            if dom.get("name") != "dc":
                continue
            got = {}
            for container, leaves in IN_USE.items():
                values = dom.get("evpn", {}).get(container, {})
                for oper, origin in leaves:
                    got[(container, oper)] = (values.get(oper), values.get(origin))
            return got
    return {}


def built_in_use(origin, send_origin=None):
    """What zebra has in use for bd100 when every community value of BUILT
    comes from origin (send's from send_origin, if given)."""
    values = {
        ("default-gateway-community", "oper-receive"): "as-static",
        ("arp-nd-community", "oper-send"): "gateway-only",
        ("arp-nd-community", "oper-default-router-flag"): "router",
        ("arp-nd-community", "oper-receive-immutable-flag"): "ignore",
        ("arp-nd-community", "oper-anycast-override-flag"): "disable",
    }
    want = {key: (value, origin) for key, value in values.items()}
    if send_origin:
        want[("arp-nd-community", "oper-send")] = ("gateway-only", send_origin)
    return want


def zebra_uses(router, want):
    "A check: zebra has every community setting of bd100 in use as want."

    def check():
        got = in_use(router)
        wrong = {key: got.get(key) for key in want if got.get(key) != want[key]}
        return None if not wrong else "in use %s, expected %s" % (wrong, want)

    return check


def vxlan_enabled(router):
    "A check: zebra applies the domain's vxlan admin-state enable."

    def check():
        out = router.vtysh_cmd("show evpn json", isjson=True)
        if out.get("declaredVxlanEnabled") is True:
            return None
        return "show evpn: %s" % out

    return check


def zebra_sends(router, want):
    "A check: zebra's send in use of bd100 is want (value, origin)."

    def check():
        got = send_in_use(router)
        return None if got == want else "send in use %s, expected %s" % (got, want)

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_for(backends(r1), "zebra or bgpd is no backend of mgmtd")
    # the map an export-route-map case names: the leaf is a reference
    edit_ok(r1, "merge", RMAP, RM1)


def test_the_built_leaves_are_taken(tgen):
    """A tree with every built leaf is taken, zebra applies the bridge
    domain's own value."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edits_ok(r1, vrf_edits("merge", BUILT))
    wait_for(
        zebra_sends(r1, ("gateway-only", "bridge-domain")),
        "zebra did not take the bridge domain",
    )
    # every built leaf read where zebra applies it
    wait_for(
        zebra_uses(r1, built_in_use("bridge-domain")), "the bridge domain's values"
    )
    wait_for(vxlan_enabled(r1), "the domain's vxlan admin-state")
    # each level in turn: the bridge domain's go, the domain's apply
    for container in IN_USE:
        edit_ok(r1, "remove", X_BD + "/evpn/" + container)
    wait_for(zebra_uses(r1, built_in_use("domain")), "the domain's values")
    # the domain's go, the node's apply
    for container in IN_USE:
        edit_ok(r1, "remove", X_DOM + "/evpn/" + container)
    wait_for(zebra_uses(r1, built_in_use("global")), "the node's values")
    edits_ok(r1, vrf_edits("merge", BUILT))
    wait_for(zebra_uses(r1, built_in_use("bridge-domain")), "BUILT again")


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_with_the_daemons(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edits_refused(r1, vrf_edits("merge", data), message, [ROOT, VRF])


def taken(r1, data, container):
    "The commit of data is taken without a BGP in vrf default, and undone."
    edits_ok(r1, vrf_edits("merge", data))
    edit_ok(r1, "delete", container)


@pytest.mark.parametrize("data,container", TAKEN, ids=TAKEN_IDS)
def test_taken_with_the_daemons(tgen, data, container):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    taken(tgen.gears["r1"], data, container)


def test_the_transport_is_one_container(tgen):
    """The domain keeps exactly one transport: removing it is refused by
    the schema, and so is the transport written as a list of names."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1, "remove", X_DOM + "/transport/vxlan", None, 'Mandatory choice "kind"', ROOT
    )
    edit_refused(
        r1,
        "merge",
        ROOT,
        {MODULE: {"domain": [{"name": "dc", "transport": ["vxlan"]}]}},
        'container "transport"',
        ROOT,
    )
    wait_for(vxlan_enabled(r1), "the domain's vxlan admin-state")


def test_the_daemons_stop(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(DAEMONS)
    wait_for(backends(r1, present=False), "zebra or bgpd did not stop")


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_while_the_daemons_are_away(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    assert "zebra" not in out and "bgpd" not in out, out
    edits_refused(r1, vrf_edits("merge", data), message, [ROOT, VRF])


@pytest.mark.parametrize("data,container", TAKEN, ids=TAKEN_IDS)
def test_taken_while_the_daemons_are_away(tgen, data, container):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    taken(tgen.gears["r1"], data, container)


def test_built_leaves_are_taken_while_the_daemons_are_away(tgen):
    """A built leaf is taken with nobody to apply it: the bridge domain's
    send goes, the domain's value is the one in use from now on."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "remove", X_BD + "/evpn/arp-nd-community/send")


def test_the_daemons_take_mgmtds_running(tgen):
    """zebra and bgpd started again take what mgmtd holds: zebra uses the
    domain's send for bd100."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    error = r1.net.startRouterDaemons(DAEMONS, replay_config=False)
    assert error == "", "starting %s: %s" % (DAEMONS, error)
    wait_for(backends(r1), "zebra or bgpd did not come back")
    wait_for(
        zebra_sends(r1, ("gateway-only", "domain")),
        "zebra did not take mgmtd's running",
    )
    # and every other built leaf, from the bridge domain
    wait_for(
        zebra_uses(r1, built_in_use("bridge-domain", send_origin="domain")),
        "zebra did not take every setting of mgmtd's running",
    )
    wait_for(vxlan_enabled(r1), "the domain's vxlan admin-state after the restart")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
