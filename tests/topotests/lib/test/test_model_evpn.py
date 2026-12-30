#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
"""
The model edits of a JSON topology's l2vpn evpn input: the domain and
its underlay vrf entry, a tenant's IP prefix routes, RD and route targets and the neighbors of the
l2vpn-evpn family; and of the VNI of a VRF, its L3VNI.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import bgp_model_config

DOMAIN = bgp_model_config.EVPN_DOMAIN
VRF_LIST = "frr-vrf:vrf"
# the domain the helper declares: its underlay is the vrf entry default
DECLARED = {"name": DOMAIN, "transport": {"vxlan": {}}, "underlay-vrf": "default"}

TOPO = {
    "r1": {
        "links": {"r2": {"ipv4": "10.0.0.1/24", "interface": "r1-r2-eth0"}},
        "bgp": {"local_as": "100"},
    },
    "r2": {
        "links": {"r1": {"ipv4": "10.0.0.2/24", "interface": "r2-r1-eth0"}},
        "bgp": {"local_as": "100"},
    },
}


def _edits(evpn, vrf=None, build=False, state=None):
    bgp = {"local_as": "100", "address_family": {"l2vpn": {"evpn": evpn}}}
    if vrf:
        bgp["vrf"] = vrf
    return bgp_model_config.edits(
        TOPO, {"bgp": bgp}, "r1", build=build, state=state or {}
    )


def _vrf(doc, name):
    (entry,) = [e for e in doc[VRF_LIST] if e["name"] == name]
    return entry


def _tenant(doc, name):
    (domain,) = _vrf(doc, name)["frr-services:l3vpn"]["domain"]
    assert domain["name"] == DOMAIN
    return domain["evpn"]


def test_advertise_all_vni_declares_the_domain():
    doc, removes = _edits({"advertise-all-vni": True})
    assert doc["frr-services:services"]["domain"] == [DECLARED]
    # the underlay of the domain
    assert _vrf(doc, "default")["type"] == "underlay"
    assert removes == []


def test_advertise_all_vni_off_is_not_built():
    """The model has no EVPN off that keeps the tenants' settings."""
    with pytest.raises(bgp_model_config.NotBuilt):
        _edits({"advertise-all-vni": False})


def test_advertise_writes_the_tenants_ip_prefix_routes():
    doc, _ = _edits({"advertise": {"ipv4": {"unicast": {}}, "ipv6": {"unicast": {}}}})
    assert _tenant(doc, "default") == {
        "ip-prefix-routes": {
            "ipv4": {"advertise": "enable"},
            "ipv6": {"advertise": "enable"},
        }
    }
    # a tenant names the domain, which must exist
    assert doc["frr-services:services"]["domain"] == [DECLARED]
    # the default VRF is the underlay of the domain and a tenant in it
    assert _vrf(doc, "default")["type"] == "shared"


def test_the_domain_of_the_running_state_is_kept():
    state = {
        VRF_LIST: [{"name": "default", "type": "underlay"}],
        "frr-services:services": {
            "domain": [
                {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
            ]
        },
    }
    doc, _ = _edits({"advertise": {"ipv4": {"unicast": {}}}}, state=state)
    assert "frr-services:services" not in doc
    (domain,) = _vrf(doc, "default")["frr-services:l3vpn"]["domain"]
    assert domain["name"] == "dc"
    assert _vrf(doc, "default")["type"] == "shared"


def test_advertise_with_a_policy_and_its_removal():
    doc, removes = _edits({"advertise": {"ipv4": {"unicast": {"route-map": "RM"}}}})
    assert _tenant(doc, "default")["ip-prefix-routes"]["ipv4"] == {
        "advertise": "enable",
        "export-policy": ["RM"],
    }
    # RM takes the place of what is bound
    assert [bgp_model_config.xpath(r) for r in removes] == [
        "/frr-vrf:vrf[name='default']/frr-services:l3vpn/domain[name='%s']"
        "/evpn/ip-prefix-routes/ipv4/export-policy" % DOMAIN
    ]
    doc, removes = _edits({"advertise": {"ipv6": {"unicast": {"delete": True}}}})
    assert [bgp_model_config.xpath(r) for r in removes] == [
        "/frr-vrf:vrf[name='default']/frr-services:l3vpn/domain[name='%s']"
        "/evpn/ip-prefix-routes/ipv6" % DOMAIN
    ]


def test_a_vrf_vni_is_the_tenants_l3vni():
    doc, removes = bgp_model_config.vni_edits(
        [{"name": "RED", "vni": 75100}, {"name": "BLUE", "no_vni": 75200}], {}
    )
    assert doc == {
        VRF_LIST: [
            {
                "name": "RED",
                "type": "tenant",
                "frr-services:l3vpn": {
                    "domain": [{"name": DOMAIN, "evpn": {"l3vni": 75100}}]
                },
            },
            {"name": "default", "type": "underlay"},
        ],
        "frr-services:services": {"domain": [DECLARED]},
    }
    assert [bgp_model_config.xpath(r) for r in removes] == [
        "/frr-vrf:vrf[name='BLUE']/frr-services:l3vpn/domain[name='%s']/evpn/l3vni"
        % DOMAIN
    ]


def test_a_vrf_vni_takes_the_domain_of_the_state():
    state = {
        VRF_LIST: [{"name": "default", "type": "underlay"}, {"name": "RED"}],
        "frr-services:services": {
            "domain": [{"name": "dc", "underlay-vrf": "default"}]
        },
    }
    doc, _ = bgp_model_config.vni_edits([{"name": "RED", "vni": 1}], state)
    assert doc == {
        VRF_LIST: [
            {
                "name": "RED",
                "type": "tenant",
                "frr-services:l3vpn": {
                    "domain": [{"name": "dc", "evpn": {"l3vni": 1}}]
                },
            }
        ]
    }


def test_rd_and_its_removal():
    doc, _ = _edits({"rd": "50.50.50.50:50"}, vrf="RED")
    assert _tenant(doc, "RED")["rd"] == {
        "ipv4": {"administrator": "50.50.50.50", "assigned-number": 50}
    }
    doc, removes = _edits({"no rd": "50.50.50.50:50"}, vrf="RED")
    assert "frr-services:l3vpn" not in _vrf(doc, "RED")
    assert [bgp_model_config.xpath(r) for r in removes] == [
        "/frr-vrf:vrf[name='RED']/frr-services:l3vpn/domain[name='%s']/evpn/rd" % DOMAIN
    ]


def test_a_malformed_rd_is_refused():
    with pytest.raises(bgp_model_config.NotBuilt):
        _edits({"rd": "100.100.100:100"}, vrf="RED")


def test_route_targets_and_their_removal():
    doc, removes = _edits(
        {
            "route-target": {
                "import": [{"value": "100:100"}, {"value": "1.1.1.1:3"}],
                "export": [{"value": "500:500", "delete": True}],
                "both": [{"value": "70000:7"}],
            }
        },
        vrf="RED",
    )
    assert _tenant(doc, "RED")["route-target"] == {
        "import": {
            "as2": [{"global-admin": 100, "local-admin": 100}],
            "ipv4": [{"global-admin": "1.1.1.1", "local-admin": 3}],
            "as4": [{"global-admin": 70000, "local-admin": 7}],
        },
        "export": {"as4": [{"global-admin": 70000, "local-admin": 7}]},
    }
    assert [bgp_model_config.xpath(r) for r in removes] == [
        "/frr-vrf:vrf[name='RED']/frr-services:l3vpn/domain[name='%s']/evpn"
        "/route-target/export/as2[global-admin='500'][local-admin='500']" % DOMAIN
    ]


def test_edit_list_edits_each_vrf_entry_at_its_path():
    doc = {
        VRF_LIST: [{"name": "default", "type": "underlay"}, {"name": "RED"}],
        "frr-services:services": {"domain": [DECLARED]},
    }
    removes = [(("frr-vrf:vrf", "BLUE"), ("frr-bgp:bgp", None))]
    assert bgp_model_config.edit_list(doc, removes) == [
        ("remove", "/frr-vrf:vrf[name='BLUE']/frr-bgp:bgp", None),
        (
            "merge",
            "/frr-vrf:vrf[name='default']",
            {VRF_LIST: [{"name": "default", "type": "underlay"}]},
        ),
        ("merge", "/frr-vrf:vrf[name='RED']", {VRF_LIST: [{"name": "RED"}]}),
        (
            "merge",
            "/frr-services:services",
            {"frr-services:services": {"domain": [DECLARED]}},
        ),
    ]


def test_route_targets_merge_by_both_keys():
    into = {"as2": [{"global-admin": 1, "local-admin": 1}]}
    bgp_model_config.merge(
        into,
        {
            "as2": [
                {"global-admin": 1, "local-admin": 1},
                {"global-admin": 1, "local-admin": 2},
            ]
        },
    )
    assert into == {
        "as2": [
            {"global-admin": 1, "local-admin": 1},
            {"global-admin": 1, "local-admin": 2},
        ]
    }


def test_neighbor_activation_in_l2vpn_evpn():
    doc, _ = _edits({"neighbor": {"r2": {"ipv4": {"r1": "activate"}}}})
    bgp = _vrf(doc, "default")["frr-bgp:bgp"]
    (peer,) = bgp["neighbor"]
    assert peer == {
        "address": "10.0.0.2",
        "address-family": {"l2vpn-evpn": {"admin-state": "enable"}},
    }
    # activation alone declares no domain
    assert "frr-services:services" not in doc
    doc, _ = _edits({"neighbor": {"r2": {"ipv4": {"r1": "deactivate"}}}})
    (peer,) = _vrf(doc, "default")["frr-bgp:bgp"]["neighbor"]
    assert peer["address-family"] == {"l2vpn-evpn": {"admin-state": "disable"}}


def test_neighbor_policy_and_next_hop_self_in_l2vpn_evpn():
    link = {"route_maps": [{"name": "RM", "direction": "out"}], "next_hop_self": True}
    doc, removes = _edits({"neighbor": {"r2": {"ipv4": {"r1": link}}}})
    (peer,) = _vrf(doc, "default")["frr-bgp:bgp"]["neighbor"]
    assert peer["address-family"] == {
        "l2vpn-evpn": {"export-policy": ["RM"], "next-hop-self": {"enabled": True}}
    }
    # RM takes the place of what is bound
    assert [bgp_model_config.xpath(r) for r in removes] == [
        "/frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor[address='10.0.0.2']"
        "/address-family/l2vpn-evpn/export-policy"
    ]


class _Router:
    def __init__(self, bgpd):
        self.daemons = {"bgpd": 1} if bgpd else {}


class _Tgen:
    """What create_vrf_cfg() uses of a topogen in build mode."""

    def __init__(self, logdir, bgpd):
        self.logdir = logdir
        self.gears = {"r1": None}
        self.net = {"r1": _Router(bgpd)}
        os.makedirs(os.path.join(logdir, "r1"))


def _vrf_build(tmp_path, bgpd):
    from lib import common_config

    tgen = _Tgen(str(tmp_path), bgpd)
    vrfs = [{"name": "RED", "vni": 75100}, {"name": "BLUE", "no_vni": 75200}]
    assert common_config.create_vrf_cfg(tgen, None, {"r1": {"vrfs": vrfs}}, True)
    path = os.path.join(str(tmp_path), "r1", common_config.FRRCFG_FILE)
    text = ""
    if os.path.exists(path):
        with open(path) as f:
            text = f.read()
    return text, bgp_model_config.router_state(tgen, "r1", True)


def test_a_vrf_vni_has_the_tenant_as_its_only_owner(tmp_path):
    text, built = _vrf_build(tmp_path, bgpd=True)
    assert "vni" not in text, text
    red = _vrf(built, "RED")
    assert red["frr-services:l3vpn"]["domain"] == [
        {"name": DOMAIN, "evpn": {"l3vni": 75100}}
    ]
    assert red["type"] == "tenant"


def test_a_vrf_vni_without_bgpd_is_the_tenants_l3vni_too(tmp_path):
    text, built = _vrf_build(tmp_path, bgpd=False)
    assert "vni" not in text, text
    red = _vrf(built, "RED")
    assert red["frr-services:l3vpn"]["domain"] == [
        {"name": DOMAIN, "evpn": {"l3vni": 75100}}
    ]
    assert red["type"] == "tenant"


def test_deleting_a_vrf_instance_takes_its_evpn_settings():
    """The tenant's IP prefix routes, RD and route targets were settings of
    the VRF's BGP instance: they go with it. The L3VNI is zebra's."""
    bgp = {"local_as": "100", "vrf": "RED", "delete": True}
    _, removes = bgp_model_config.edits(TOPO, {"bgp": bgp}, "r1", state={})
    tenant = "/frr-vrf:vrf[name='RED']"
    evpn = "%s/frr-services:l3vpn/domain[name='%s']/evpn" % (tenant, DOMAIN)
    assert sorted(bgp_model_config.xpath(r) for r in removes) == sorted(
        [
            tenant + "/frr-bgp:bgp",
            evpn + "/ip-prefix-routes",
            evpn + "/rd",
            evpn + "/route-target",
        ]
    )


def test_a_base_instance_with_another_as_goes_with_the_tenants_l3vnis():
    """An L3VNI takes its AS from vrf default: the removal of a base
    instance whose AS differs from the start's takes the L3VNIs and what
    needs them, and the start brings them back."""

    def data(asn):
        return {
            VRF_LIST: [
                {"name": "default", "frr-bgp:bgp": {"autonomous-system": asn}},
                {
                    "name": "RED",
                    "frr-services:l3vpn": {
                        "domain": [{"name": DOMAIN, "evpn": {"l3vni": 4001}}]
                    },
                },
            ]
        }

    removes = bgp_model_config.changed_as(data(100), data(200))
    evpn = "/frr-vrf:vrf[name='RED']/frr-services:l3vpn/domain[name='%s']/evpn" % DOMAIN
    assert sorted(bgp_model_config.xpath(r) for r in removes) == sorted(
        ["/frr-vrf:vrf[name='default']/frr-bgp:bgp", evpn + "/l3vni"]
        + [evpn + "/" + key for key in bgp_model_config.TENANT_EVPN_KEYS]
    )
    assert bgp_model_config.changed_as(data(100), data(100)) == []
