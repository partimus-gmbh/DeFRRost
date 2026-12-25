# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
tools/vrf-migrate/migrate.py: the YANG section of a stored configuration
from services/l3vpn to the root list frr-vrf:vrf, one case per rule, the
exceptions, and that a migrated file is left as it is.
"""

import importlib.machinery
import importlib.util
import json
import os

import pytest

SRCDIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    module = importlib.util.module_from_spec(
        importlib.util.spec_from_loader(name, loader)
    )
    loader.exec_module(module)
    return module


migrate = load(
    "vrf_migrate", os.path.join(SRCDIR, "tools", "vrf-migrate", "migrate.py")
)

SVC = "frr-services:services"
VRF = "frr-vrf:vrf"


def old(*entries, **svc):
    "An old document: the l3vpn entries, and other members of services."
    body = dict(svc)
    body["l3vpn"] = list(entries)
    return {SVC: body}


def run(doc):
    new, notes = migrate.migrate_doc(json.loads(json.dumps(doc)))
    return new, notes


def entry(doc, name):
    for e in doc[VRF]:
        if e["name"] == name:
            return e
    raise KeyError(name)


def bgp_with(**members):
    return {"frr-bgp:bgp": dict({"autonomous-system": 65000}, **members)}


#
# Step 1: an l3vpn entry is a vrf entry, vrf is linux-vrf
#


def test_entry_becomes_vrf_entry():
    bgp = {"autonomous-system": 65000, "router-id": "10.0.0.1"}
    static = {"route": [{"prefix": "10.1.0.0/16", "interface": [{"name": "lo"}]}]}
    doc = old(
        {
            "name": "default",
            "frr-bgp:bgp": bgp,
            "frr-static:static-routes": static,
            "frr-router:router": {"router-id": "1.1.1.1"},
            "frr-bfd:bfd": {"single-hop": []},
        }
    )
    new, notes = run(doc)
    assert list(new) == [VRF]
    assert new[VRF] == [
        {
            "name": "default",
            "frr-bgp:bgp": bgp,
            "frr-static:static-routes": static,
            "frr-router:router": {"router-id": "1.1.1.1"},
            "frr-bfd:bfd": {"single-hop": []},
        }
    ]
    assert notes == []


def test_vrf_leaf_becomes_linux_vrf():
    new, _ = run(old({"name": "customer-blue-long", "vrf": "blue"}))
    assert new[VRF] == [{"name": "customer-blue-long", "linux-vrf": "blue"}]


def test_other_top_level_members_keep_their_place():
    doc = {"frr-route-map:lib": {"route-map": []}}
    doc.update(old({"name": "default"}, evpn={"arp-nd-community": {}}))
    doc["frr-key-chain:key-chains"] = {}
    new, _ = run(doc)
    assert list(new) == [
        "frr-route-map:lib",
        VRF,
        SVC,
        "frr-key-chain:key-chains",
    ]
    assert new[SVC] == {"evpn": {"arp-nd-community": {}}}


#
# Step 2: the domain list and evpn of an entry go into its l3vpn block
#


def test_domain_and_evpn_into_l3vpn_block():
    tdom = {"name": "dc", "evpn": {"l3vni": 4002}}
    doc = old(
        {"name": "default"},
        {
            "name": "BLUE",
            "evpn": {"rt2-irb-model": {"send": "symmetric"}},
            "domain": [tdom],
            "frr-bgp:bgp": {"autonomous-system": 65000},
        },
        domain=[{"name": "dc", "transport": {"vxlan": {}}}],
    )
    new, _ = run(doc)
    blue = entry(new, "BLUE")
    assert list(blue) == ["name", "type", "frr-services:l3vpn", "frr-bgp:bgp"]
    assert blue["frr-services:l3vpn"] == {
        "evpn": {"rt2-irb-model": {"send": "symmetric"}},
        "domain": [tdom],
    }


#
# Step 3: vpls entries go to services/vpls with the tenant in vrf
#


def test_vpls_of_tenant_gets_vrf():
    doc = old(
        {"name": "default"},
        {"name": "BLUE", "vpls": [{"name": "web", "irb": {"interface": "br1"}}]},
    )
    new, _ = run(doc)
    assert new[SVC]["vpls"] == [
        {"name": "web", "vrf": "BLUE", "irb": {"interface": "br1"}}
    ]
    assert "vpls" not in entry(new, "BLUE")


def test_vpls_of_default_without_irb_gets_no_vrf():
    doc = old({"name": "default", "vpls": [{"name": "l2", "domain": []}]})
    new, _ = run(doc)
    assert new[SVC]["vpls"] == [{"name": "l2", "domain": []}]
    assert "type" not in entry(new, "default")


def test_vpls_of_default_with_irb_gets_vrf_default():
    doc = old({"name": "default", "vpls": [{"name": "r", "irb": {"x": 1}}]})
    new, _ = run(doc)
    assert new[SVC]["vpls"] == [{"name": "r", "vrf": "default", "irb": {"x": 1}}]
    assert entry(new, "default")["type"] == "tenant"


def subnet_routes(*values):
    """The domain list of a bridge domain, one entry per value of
    advertise-subnet-prefix-route, None for unset."""
    out = []
    for i, value in enumerate(values):
        evpn = {"vni": 100 + i}
        if value:
            evpn["advertise-subnet-prefix-route"] = value
        out.append({"name": "dc%d" % i, "evpn": evpn})
    return out


@pytest.mark.parametrize("values", [("enable",), (None, "enable")])
def test_vpls_of_default_with_subnet_routes_gets_vrf_default(values):
    "Its subnets are IP prefix routes of default: in one entry of its domains."
    domains = subnet_routes(*values)
    new, _ = run(old({"name": "default", "vpls": [{"name": "s", "domain": domains}]}))
    assert new[SVC]["vpls"] == [{"name": "s", "vrf": "default", "domain": domains}]
    assert entry(new, "default")["type"] == "tenant"


@pytest.mark.parametrize("value", ["disable", None])
def test_vpls_of_default_without_subnet_routes_gets_no_vrf(value):
    domains = subnet_routes(value)
    new, _ = run(old({"name": "default", "vpls": [{"name": "s", "domain": domains}]}))
    assert new[SVC]["vpls"] == [{"name": "s", "domain": domains}]
    assert "type" not in entry(new, "default")


def test_vpls_order_follows_entries():
    doc = old(
        {"name": "A", "vpls": [{"name": "a1"}, {"name": "a2"}]},
        {"name": "B", "vpls": [{"name": "b1"}]},
    )
    new, _ = run(doc)
    assert [v["name"] for v in new[SVC]["vpls"]] == ["a1", "a2", "b1"]


#
# Step 4: every domain names its underlay-vrf
#


def test_domain_underlay_l3vpn_renamed():
    doc = old(
        {"name": "underlay"},
        domain=[{"name": "dc", "underlay-l3vpn": "underlay", "transport": {}}],
    )
    new, _ = run(doc)
    assert new[SVC]["domain"] == [
        {"name": "dc", "underlay-vrf": "underlay", "transport": {}}
    ]


def test_domain_without_underlay_gets_default():
    doc = old(
        {"name": "default"},
        domain=[{"name": "dc", "transport": {"vxlan": {}}, "evpn": {}}],
    )
    new, _ = run(doc)
    assert new[SVC]["domain"] == [
        {
            "name": "dc",
            "transport": {"vxlan": {}},
            "underlay-vrf": "default",
            "evpn": {},
        }
    ]
    assert entry(new, "default")["type"] == "underlay"


def test_domain_underlay_default_without_entry_makes_one():
    doc = old({"name": "BLUE"}, domain=[{"name": "dc"}])
    new, notes = run(doc)
    assert new[VRF][0] == {"name": "default", "type": "underlay"}
    assert [e["name"] for e in new[VRF]] == ["default", "BLUE"]
    assert len(notes) == 1 and "default" in notes[0]


def test_domains_without_l3vpn_list():
    doc = {SVC: {"domain": [{"name": "dc"}]}}
    new, _ = run(doc)
    assert new == {
        VRF: [{"name": "default", "type": "underlay"}],
        SVC: {"domain": [{"name": "dc", "underlay-vrf": "default"}]},
    }


#
# Step 5: a static next hop's l3vpn is vrf
#


def test_static_next_hop_l3vpn_becomes_vrf():
    gw = {"address": "192.0.2.1", "l3vpn": "BLUE", "distance": 5}
    route = {
        "prefix": "10.0.0.0/8",
        "gateway": [gw],
        "path-list": [{"interface-gateway": [{"interface": "e", "l3vpn": "BLUE"}]}],
    }
    doc = old(
        {"name": "default", "frr-static:static-routes": {"route": [route]}},
        {"name": "BLUE"},
    )
    new, _ = run(doc)
    sr = entry(new, "default")["frr-static:static-routes"]
    assert sr["route"][0]["gateway"] == [
        {"address": "192.0.2.1", "vrf": "BLUE", "distance": 5}
    ]
    assert sr["route"][0]["path-list"][0]["interface-gateway"] == [
        {"interface": "e", "vrf": "BLUE"}
    ]


#
# Step 6: the type
#


@pytest.mark.parametrize("fam", ["l2vpn-evpn", "ipv4-vpn", "ipv6-vpn"])
@pytest.mark.parametrize(
    "where", ["instance", "neighbor", "group", "interface-neighbor", "defaults"]
)
def test_underlay_by_family(fam, where):
    af = {"address-family": {fam: {"admin-state": "enable"}}}
    if where == "instance":
        bgp = bgp_with(**af)
    elif where == "defaults":
        bgp = bgp_with(**{"neighbor-defaults": af})
    else:
        key = {"neighbor": "address", "group": "name"}.get(where, "interface")
        bgp = bgp_with(**{where: [dict({key: "x"}, **af)]})
    new, _ = run(old(dict({"name": "default"}, **bgp)))
    assert entry(new, "default")["type"] == "underlay"


@pytest.mark.parametrize("where", ["neighbor", "group", "interface-neighbor"])
def test_underlay_by_session_domain(where):
    bgp = bgp_with(**{where: [{"name": "x", "domain": ["dc"]}]})
    new, _ = run(old(dict({"name": "default"}, **bgp)))
    assert entry(new, "default")["type"] == "underlay"


def test_underlay_by_domain_naming_it():
    doc = old(
        {"name": "u"},
        {"name": "default"},
        domain=[{"name": "dc", "underlay-l3vpn": "u"}],
    )
    new, _ = run(doc)
    assert entry(new, "u")["type"] == "underlay"
    assert "type" not in entry(new, "default")


def test_empty_family_container_is_not_written():
    new, _ = run(
        old(
            dict(
                {"name": "default"},
                **bgp_with(**{"address-family": {"l2vpn-evpn": {}}})
            )
        )
    )
    assert "type" not in entry(new, "default")


@pytest.mark.parametrize(
    "fam",
    [
        "ipv4-unicast",
        "ipv6-unicast",
        "ipv4-multicast",
        "ipv6-multicast",
        "ipv4-labeled-unicast",
        "ipv6-labeled-unicast",
        "ipv4-flowspec",
        "ipv6-flowspec",
        "link-state",
        "ipv4-unreachability",
        "ipv6-unreachability",
    ],
)
def test_other_families_leave_plain(fam):
    bgp = bgp_with(
        **{
            "address-family": {fam: {"admin-state": "enable"}},
            "neighbor": [{"address": "x", "address-family": {fam: {"a": 1}}}],
        }
    )
    new, _ = run(old(dict({"name": "default"}, **bgp)))
    assert "type" not in entry(new, "default")


def test_tenant_by_l3vpn_block():
    new, _ = run(old({"name": "default"}, {"name": "T", "evpn": {"x": 1}}))
    assert entry(new, "T")["type"] == "tenant"


def test_tenant_by_vpls():
    new, _ = run(old({"name": "T", "vpls": [{"name": "v"}]}))
    assert entry(new, "T")["type"] == "tenant"


@pytest.mark.parametrize("leaf", ["export-to-vpn", "import-from-vpn"])
@pytest.mark.parametrize("fam", ["ipv4-unicast", "ipv6-unicast"])
def test_tenant_by_vpn_leaking(leaf, fam):
    bgp = bgp_with(**{"address-family": {fam: {"vpn-leaking": {leaf: True}}}})
    new, _ = run(old(dict({"name": "red"}, **bgp)))
    assert entry(new, "red")["type"] == "tenant"


# bgpd's nodes of a vpn-leaking container that leak with the VPN table
# (bgpd/bgp_model_rules.c, vpn_leaking_node() with the export side)
LEAKING_NODES = {
    "import-route-target": {"as2": [{"global-admin": 65000, "local-admin": 1}]},
    "export-route-target": {"as2": [{"global-admin": 65000, "local-admin": 1}]},
    "export-route-distinguisher": {
        "as2": {"administrator": 65000, "assigned-number": 1}
    },
    "export-label": 100,
    "export-label-allocation": "auto",
    "export-next-hop": "192.0.2.1",
}


@pytest.mark.parametrize("leaf", sorted(LEAKING_NODES))
@pytest.mark.parametrize("fam", ["ipv4-unicast", "ipv6-unicast"])
def test_tenant_by_each_node_that_leaks(leaf, fam):
    vl = {leaf: LEAKING_NODES[leaf]}
    bgp = bgp_with(**{"address-family": {fam: {"vpn-leaking": vl}}})
    new, _ = run(old({"name": "default"}, dict({"name": "red"}, **bgp)))
    assert entry(new, "red")["type"] == "tenant"


def test_empty_route_target_sets_leave_plain():
    vl = {"import-route-target": {}, "export-route-target": {}}
    bgp = bgp_with(**{"address-family": {"ipv4-unicast": {"vpn-leaking": vl}}})
    new, _ = run(old({"name": "default"}, dict({"name": "red"}, **bgp)))
    assert "type" not in entry(new, "red")


def test_leaking_set_false_or_from_instance_leaves_plain():
    vl = {
        "export-to-vpn": False,
        "import-from-vpn": False,
        "import-from-instance": [{"instance": "default"}],
    }
    bgp = bgp_with(**{"address-family": {"ipv4-unicast": {"vpn-leaking": vl}}})
    new, _ = run(old({"name": "default"}, dict({"name": "red"}, **bgp)))
    assert "type" not in entry(new, "red")


def test_shared_when_both():
    bgp = bgp_with(**{"address-family": {"l2vpn-evpn": {"advertise-all-vni": True}}})
    doc = old(
        dict({"name": "default", "domain": [{"name": "dc"}]}, **bgp),
        domain=[{"name": "dc"}],
    )
    new, _ = run(doc)
    assert list(entry(new, "default"))[:2] == ["name", "type"]
    assert entry(new, "default")["type"] == "shared"


def test_plain_writes_no_type():
    new, _ = run(old({"name": "default", "frr-bgp:bgp": {"autonomous-system": 1}}))
    assert entry(new, "default") == {
        "name": "default",
        "frr-bgp:bgp": {"autonomous-system": 1},
    }


#
# Step 7: a vpls name of two tenants
#


def test_vpls_name_clash_prefixed():
    doc = old(
        {"name": "A", "vpls": [{"name": "web"}, {"name": "db"}]},
        {"name": "B", "vpls": [{"name": "web"}]},
    )
    new, notes = run(doc)
    assert [(v["name"], v["vrf"]) for v in new[SVC]["vpls"]] == [
        ("A-web", "A"),
        ("db", "A"),
        ("B-web", "B"),
    ]
    assert len(notes) == 1 and "web" in notes[0]


#
# What is refused
#


def test_document_of_both_shapes_refused():
    doc = old({"name": "default"})
    doc[VRF] = [{"name": "red"}]
    with pytest.raises(migrate.MigrateError):
        run(doc)


#
# Files
#

CLASSIC = (
    "frr defaults datacenter\n!\ninterface eth0\n ip address 10.0.0.1/24  \nexit\n!\n"
)


def test_file_without_section_unchanged():
    assert migrate.migrate_text(CLASSIC) == (CLASSIC, [])


def test_file_with_new_shape_unchanged_byte_for_byte():
    text = CLASSIC + 'yang-config json\n{"frr-vrf:vrf": [{"name": "default"}]}\n'
    assert migrate.migrate_text(text) == (text, [])


def test_new_shape_gets_the_type_its_content_asks():
    rd = {"as2": {"administrator": 65000, "assigned-number": 1}}
    vl = {"export-route-distinguisher": rd}
    red = dict(
        {"name": "red"},
        **bgp_with(**{"address-family": {"ipv4-unicast": {"vpn-leaking": vl}}})
    )
    doc = {"frr-vrf:vrf": [{"name": "default"}, red]}
    text = CLASSIC + "yang-config json\n" + json.dumps(doc) + "\n"
    new, notes = migrate.migrate_text(text)
    assert notes == []
    section = json.loads(new.split("yang-config json\n")[1])
    assert entry(section, "red")["type"] == "tenant"
    assert list(entry(section, "red"))[:2] == ["name", "type"]
    assert "type" not in entry(section, "default")
    assert migrate.migrate_text(new) == (new, [])


def new_shape(default_type, **vpls):
    """A file of the new shape: vrf default with its type and its L3VNI in
    dc, RED, and the bridge domain that has vpls's members."""
    block = {"domain": [{"name": "dc", "evpn": {"l3vni": 4000}}]}
    doc = {
        VRF: [
            {"name": "default", "type": default_type, "frr-services:l3vpn": block},
            {"name": "RED", "type": "tenant"},
        ],
        SVC: {
            "domain": [{"name": "dc", "underlay-vrf": "default"}],
            "vpls": [{"name": "l2"}, dict({"name": "s"}, **vpls)],
        },
    }
    return CLASSIC + "yang-config json\n" + json.dumps(doc, indent=2) + "\n"


@pytest.mark.parametrize("default_type", ["shared", "underlay"])
def test_new_shape_with_subnet_routes_gets_vrf_default(default_type):
    """The bridge domain that advertises its subnets without a vrf names
    default, also where default has the type it needs already. Migrated
    again it stays as it is."""
    domains = subnet_routes("enable")
    new, notes = migrate.migrate_text(new_shape(default_type, domain=domains))
    assert notes == []
    assert new == new_shape("shared", vrf="default", domain=domains)
    assert migrate.migrate_text(new) == (new, [])


@pytest.mark.parametrize(
    "vpls",
    [
        {"domain": subnet_routes("disable")},
        {"domain": subnet_routes(None)},
        {"vrf": "RED", "domain": subnet_routes("enable")},
        {"vrf": "default", "domain": subnet_routes("enable")},
    ],
    ids=["disable", "unset", "tenant", "default"],
)
def test_new_shape_that_asks_for_no_vrf_stays(vpls):
    "Without subnet routes, or with a vrf, a bridge domain keeps what it has."
    text = new_shape("shared", **vpls)
    assert migrate.migrate_text(text) == (text, [])


def test_typed_joins_a_written_type():
    doc = {
        "frr-vrf:vrf": [
            {"name": "A", "type": "underlay"},
            {"name": "B", "type": "tenant"},
        ],
        SVC: {"vpls": [{"name": "v", "vrf": "A"}]},
    }
    new = migrate.typed(doc)
    assert [e["type"] for e in new["frr-vrf:vrf"]] == ["shared", "tenant"]
    assert doc["frr-vrf:vrf"][0]["type"] == "underlay"
    assert migrate.typed(new) is new


def test_file_section_without_services_unchanged():
    text = CLASSIC + 'yang-config json\n{"frr-route-map:lib": {}}\n'
    assert migrate.migrate_text(text) == (text, [])


def test_classic_lines_stay_byte_for_byte():
    doc = old({"name": "default", "vrf": None})
    del doc[SVC]["l3vpn"][0]["vrf"]
    text = CLASSIC + "! a note\nyang-config json\n" + json.dumps(doc) + "\n"
    new, _ = migrate.migrate_text(text)
    head = CLASSIC + "! a note\nyang-config json\n"
    assert new.startswith(head)
    assert json.loads(new[len(head) :]) == {VRF: [{"name": "default"}]}
    assert new == head + json.dumps(json.loads(new[len(head) :]), indent=2) + "\n"


def test_migrated_file_is_left_as_it_is():
    doc = old(
        {
            "name": "default",
            "vpls": [{"name": "l2"}],
            "frr-static:static-routes": {
                "route": [
                    {
                        "prefix": "1.0.0.0/8",
                        "gateway": [{"address": "2.2.2.2", "l3vpn": "red"}],
                    }
                ]
            },
        },
        {
            "name": "red",
            "vrf": "r",
            "domain": [{"name": "dc"}],
            "vpls": [{"name": "v"}],
        },
        domain=[{"name": "dc", "underlay-l3vpn": "default"}],
    )
    text = CLASSIC + "yang-config json\n" + json.dumps(doc, indent=2) + "\n"
    once, _ = migrate.migrate_text(text)
    assert once != text
    twice, notes = migrate.migrate_text(once)
    assert twice == once
    assert notes == []


def test_section_that_is_no_json_refused():
    with pytest.raises(migrate.MigrateError):
        migrate.migrate_text(CLASSIC + "yang-config json\n{nope\n")


#
# An edit document merges into a stored configuration
#


def test_edit_document_sets_no_underlay():
    doc = old({"name": "default", "domain": [{"name": "dc", "evpn": {"l3vni": 1}}]})
    doc[SVC]["domain"] = [{"name": "dc", "evpn": {"flooding": "head-end"}}]
    new, notes = migrate.migrate_doc(doc, complete=False)
    assert new[SVC]["domain"] == [{"name": "dc", "evpn": {"flooding": "head-end"}}]
    assert [e["name"] for e in new[VRF]] == ["default"]
    assert entry(new, "default")["type"] == "tenant"
    assert notes == []


def test_edit_document_of_domains_alone_unchanged():
    doc = {SVC: {"domain": [{"name": "dc", "evpn": {}}]}}
    new, notes = migrate.migrate_doc(doc, complete=False)
    assert new is doc and notes == []


def test_edit_document_renames_underlay():
    doc = {SVC: {"domain": [{"name": "dc", "underlay-l3vpn": "u"}]}}
    new, _ = migrate.migrate_doc(doc, complete=False)
    assert new == {SVC: {"domain": [{"name": "dc", "underlay-vrf": "u"}]}}
