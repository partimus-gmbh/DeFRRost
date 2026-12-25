#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
"""
The paths and documents that the helpers of frr-bfd, frr-router and the
EVPN route targets build: entries of the root list frr-vrf:vrf, bridge
domains in services/vpls.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import bfd_config, evpn_route_targets, mgmt_edit, router_model


class Recorder:
    "Stands in for the edit and read functions of lib.mgmt_edit."

    def __init__(self, running=None):
        self.edits = []
        self.reads = []
        self.running = running or {}

    def edit_ok(self, node, op, xpath, data=None):
        self.edits.append((op, xpath, data))

    def edits_ok(self, node, edits):
        self.edits.extend(edits)

    def datastore(self, node, name, xpath):
        self.reads.append((name, xpath))
        return self.running


def test_bfd_paths_name_the_vrf_entry():
    assert bfd_config.single_hop("10.0.1.2", "r1-eth0") == (
        '/configure vrf "default" bfd single-hop 10.0.1.2 "r1-eth0"'
    )
    assert bfd_config.multi_hop("10.0.1.2", "10.0.1.1", vrf="RED") == (
        '/configure vrf "RED" bfd multi-hop 10.0.1.2 10.0.1.1'
    )
    assert bfd_config.sbfd("s1") == '/configure vrf "default" bfd sbfd "s1"'


def test_bfd_xpath_of_a_vrf_entry():
    path = bfd_config.single_hop("10.0.1.2", "r1-eth0", vrf="RED")
    assert bfd_config.xpath(path + " detect-multiplier") == (
        "/frr-vrf:vrf[name='RED']/frr-bfd:bfd"
        "/single-hop[address='10.0.1.2'][interface='r1-eth0']/detect-multiplier"
    )
    assert bfd_config.remove(path, "profile") == (
        "edit remove /frr-vrf:vrf[name='RED']/frr-bfd:bfd"
        "/single-hop[address='10.0.1.2'][interface='r1-eth0']/profile"
    )
    assert bfd_config.xpath(bfd_config.profile("p")) == (
        "/frr-bfd:bfd/profile[name='p']"
    )


def test_router_paths_name_the_vrf_entry():
    assert router_model.vrf_router_xpath("RED") == (
        "/frr-vrf:vrf[name='RED']/frr-router:router"
    )
    assert router_model.vrf_router_xpath("default", "/next-hop-tracking") == (
        "/frr-vrf:vrf[name='default']/frr-router:router/next-hop-tracking"
    )


def test_router_merge_writes_a_vrf_entry(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(router_model, "edit_ok", rec.edit_ok)
    router_model.vrf_router_merge(None, "BLUE", {"router-id": "1.1.1.1"})
    assert rec.edits == [
        (
            "merge",
            "/frr-vrf:vrf[name='BLUE']",
            {
                "frr-vrf:vrf": [
                    {"name": "BLUE", "frr-router:router": {"router-id": "1.1.1.1"}}
                ]
            },
        )
    ]


def test_router_config_reads_the_vrf_list(monkeypatch):
    rec = Recorder(
        {
            "frr-vrf:vrf": [
                {"name": "default"},
                {"name": "RED", "frr-router:router": {"router-id": "2.2.2.2"}},
            ]
        }
    )
    monkeypatch.setattr(router_model, "datastore", rec.datastore)
    assert router_model.router_config(None, "RED") == {"router-id": "2.2.2.2"}
    assert router_model.router_config(None, "default") == {}
    assert router_model.router_config(None, "BLUE") == {}
    assert rec.reads == [("running", "/frr-vrf:vrf")] * 3


def test_route_targets_of_a_tenant():
    rts = evpn_route_targets.RouteTargets(None, "vrf-101")
    assert rts.path() == (
        "/frr-vrf:vrf[name='vrf-101']/frr-services:l3vpn/domain[name='dc']/evpn"
    )
    assert rts.data({"x": 1}) == {
        "frr-vrf:vrf": [
            {
                "name": "vrf-101",
                "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": {"x": 1}}]},
            }
        ]
    }


def test_route_targets_of_a_bridge_domain():
    rts = evpn_route_targets.RouteTargets(
        None, "vrf-101", vpls="bd100", evpn={"vni": 100}
    )
    assert rts.path() == (
        "/frr-services:services/vpls[name='bd100']/domain[name='dc']/evpn"
    )
    assert rts.data({"vni": 100}) == {
        "frr-services:services": {
            "vpls": [
                {"name": "bd100", "domain": [{"name": "dc", "evpn": {"vni": 100}}]}
            ]
        }
    }


def test_route_targets_commit_merges_at_the_entry_or_the_services(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(evpn_route_targets, "edits_ok", rec.edits_ok)
    tenant = evpn_route_targets.RouteTargets(None, "T")
    tenant.commit(import_rts=["65000:1"])
    bd = evpn_route_targets.RouteTargets(None, "T", vpls="bd", evpn={"vni": 1})
    bd.commit(export_rts=["65000:2"])
    assert [(op, xpath) for op, xpath, _ in rec.edits] == [
        ("remove", tenant.path() + "/route-target"),
        ("merge", "/frr-vrf:vrf[name='T']"),
        ("remove", bd.path() + "/route-target"),
        ("merge", "/frr-services:services"),
    ]


class Node:
    "Answers show mgmt datastore-contents with the text of a datastore."

    def __init__(self, text):
        self.text = text
        self.cmds = []

    def vtysh_cmd(self, cmd):
        self.cmds.append(cmd)
        return self.text


def test_vrf_entries_reads_the_root_list():
    node = Node('{"frr-vrf:vrf": [{"name": "default"}, {"name": "RED"}]}')
    assert mgmt_edit.vrf_entries(node) == [{"name": "default"}, {"name": "RED"}]
    assert node.cmds == ["show mgmt datastore-contents running xpath /frr-vrf:vrf json"]
    assert mgmt_edit.vrf_entry(node, "RED", "candidate") == {"name": "RED"}
    assert node.cmds[-1] == (
        "show mgmt datastore-contents candidate xpath /frr-vrf:vrf json"
    )
    assert mgmt_edit.vrf_entry(node, "BLUE") == {}
    assert mgmt_edit.vrf_entries(Node("(null)")) == []


def test_vrf_xpath():
    assert mgmt_edit.vrf_xpath("RED") == "/frr-vrf:vrf[name='RED']"
    assert mgmt_edit.vrf_xpath("default", "/frr-bgp:bgp") == (
        "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
    )


def test_vrf_edits_name_each_entry():
    doc = {
        "frr-vrf:vrf": [
            {"name": "default", "frr-bgp:bgp": {"global": {"local-as": 1}}},
            {"name": "RED", "type": "tenant"},
        ]
    }
    assert mgmt_edit.vrf_edits("merge", doc) == [
        (
            "merge",
            "/frr-vrf:vrf[name='default']",
            {
                "frr-vrf:vrf": [
                    {"name": "default", "frr-bgp:bgp": {"global": {"local-as": 1}}}
                ]
            },
        ),
        (
            "merge",
            "/frr-vrf:vrf[name='RED']",
            {"frr-vrf:vrf": [{"name": "RED", "type": "tenant"}]},
        ),
    ]
    assert mgmt_edit.vrf_edits("replace", {"frr-vrf:vrf": [{"name": "A"}]}) == [
        ("replace", "/frr-vrf:vrf[name='A']", {"frr-vrf:vrf": [{"name": "A"}]})
    ]


def test_vrf_edits_give_the_services_an_edit_of_their_own():
    services = {"vpls": [{"name": "bd1", "vrf": "RED"}]}
    doc = {"frr-services:services": services, "frr-vrf:vrf": [{"name": "RED"}]}
    assert mgmt_edit.vrf_edits("merge", doc) == [
        ("merge", "/frr-vrf:vrf[name='RED']", {"frr-vrf:vrf": [{"name": "RED"}]}),
        ("merge", "/frr-services:services", {"frr-services:services": services}),
    ]
    assert mgmt_edit.vrf_edits("merge", {"frr-services:services": services}) == [
        ("merge", "/frr-services:services", {"frr-services:services": services})
    ]


def test_vrf_edits_take_no_other_module_and_no_other_op():
    for op, doc in (
        ("merge", {"frr-vrf:vrf": [], "frr-bgp:bgp": {}}),
        ("merge", {}),
        ("remove", {"frr-vrf:vrf": [{"name": "A"}]}),
    ):
        try:
            mgmt_edit.vrf_edits(op, doc)
        except AssertionError:
            continue
        raise AssertionError("vrf_edits(%r, %r) was taken" % (op, doc))


def test_vrf_list_edits_replace_each_entry_and_remove_the_rest():
    old = [{"name": "default", "type": "underlay"}, {"name": "A"}]
    new = [{"name": "default"}, {"name": "B", "linux-vrf": "b"}]
    assert mgmt_edit.vrf_list_edits(old, new) == [
        ("remove", "/frr-vrf:vrf[name='A']", None),
        (
            "replace",
            "/frr-vrf:vrf[name='default']",
            {"frr-vrf:vrf": [{"name": "default"}]},
        ),
        (
            "replace",
            "/frr-vrf:vrf[name='B']",
            {"frr-vrf:vrf": [{"name": "B", "linux-vrf": "b"}]},
        ),
    ]
    assert mgmt_edit.vrf_list_edits(old, []) == [
        ("remove", "/frr-vrf:vrf[name='default']", None),
        ("remove", "/frr-vrf:vrf[name='A']", None),
    ]


def raises(func, *args):
    try:
        func(*args)
    except AssertionError:
        return True
    return False


def test_no_document_goes_to_the_keyless_list_path():
    entry = {"frr-vrf:vrf": [{"name": "A"}]}
    both = {"frr-services:services": {"vpls": [{"name": "b"}]}, "frr-vrf:vrf": []}
    for op, xpath, data in (
        ("merge", "/frr-vrf:vrf", entry),
        ("replace", "/frr-vrf:vrf", entry),
        ("merge", "/frr-services:services", both),
        ("replace", "/frr-services:services", both),
    ):
        assert raises(mgmt_edit._session, [(op, xpath, data)]), (op, xpath)
        assert raises(mgmt_edit._native_edit, None, op, xpath, data), (op, xpath)
    for edit in (
        ("create", "/frr-vrf:vrf", entry),
        ("merge", "/frr-vrf:vrf[name='A']", entry),
        ("merge", "/frr-services:services", {"frr-services:services": {}}),
        ("merge", "/", both),
        ("remove", "/frr-vrf:vrf[name='A']", None),
    ):
        assert mgmt_edit._session([edit])[2].startswith("edit %s " % edit[0])


VPN = {"frr-bgp:bgp": {"address-family": {"ipv4-vpn": {"x": 1}}}}


def test_typed_merge_joins_the_type_the_entry_has():
    node = Node('{"frr-vrf:vrf": [{"name": "default", "type": "tenant"}]}')
    op, xpath, data = mgmt_edit.typed_merge(node, "default", VPN)
    assert (op, xpath) == ("merge", "/frr-vrf:vrf[name='default']")
    assert data == {"frr-vrf:vrf": [dict({"name": "default", "type": "shared"}, **VPN)]}
    node = Node("(null)")
    _, _, data = mgmt_edit.typed_merge(node, "RED", {"linux-vrf": "red"})
    assert data == {"frr-vrf:vrf": [{"name": "RED", "linux-vrf": "red"}]}


def test_typed_on_joins_each_entry_with_its_type_on_the_node():
    node = Node('{"frr-vrf:vrf": [{"name": "default", "type": "underlay"}]}')
    doc = {"frr-vrf:vrf": [{"name": "default"}, dict({"name": "RED"}, **VPN)]}
    out = mgmt_edit.typed_on(node, doc)
    assert [e.get("type") for e in out["frr-vrf:vrf"]] == ["underlay", "underlay"]


def test_type_edits_write_only_the_type_the_content_asks():
    assert mgmt_edit.type_edits("default", VPN) == [
        (
            "merge",
            "/frr-vrf:vrf[name='default']",
            {"frr-vrf:vrf": [{"name": "default", "type": "underlay"}]},
        )
    ]
    assert mgmt_edit.type_edits("default", {"frr-bgp:bgp": {}}) == []
