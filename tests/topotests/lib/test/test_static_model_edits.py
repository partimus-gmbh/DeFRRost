#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
"""
The edits of the vrf list that static_model makes from classic route lines.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import static_model
from lib.mgmt_edit import vrf_xpath

VRF_LIST = static_model.VRF_LIST
TOP = static_model.tool.TOP


def routes(lines):
    "The route commands of vtysh input lines, as static_model reads them."
    out = []
    for kind, part in static_model.tool.split_config("\n".join(lines)):
        if kind == "routes":
            out.extend(part)
    return out


def made(lines, old=None):
    old = old or {}
    return static_model.edits(old, static_model.changed(old, routes(lines)))


def merged(todo):
    "The names of the vrf entries that todo merges, each at its own path."
    out = []
    for op, path, data in todo:
        if op != "merge":
            continue
        [entry] = data[VRF_LIST]
        assert path == vrf_xpath(entry["name"]), (path, entry)
        out.append(entry["name"])
    return out


RED_TO_DEFAULT = [
    "vrf RED",
    " ip route 10.3.0.0/24 192.168.212.254 nexthop-vrf default",
    "exit-vrf",
]


def test_gateway_names_a_vrf_entry_without_routes():
    "A vrf entry that only a gateway's nexthop-vrf names is made, first."
    todo = made(RED_TO_DEFAULT)
    assert merged(todo) == ["default", "RED"]
    [red] = [data for _, path, data in todo if path == vrf_xpath("RED")]
    [route] = red[VRF_LIST][0][TOP]["route"]
    assert route["gateway"] == [{"address": "192.168.212.254", "vrf": "default"}]


def test_gateway_names_a_vrf_entry_that_is_there():
    "A vrf entry that is there already is not merged again."
    old = static_model.changed({}, routes(["ip route 10.0.0.0/24 blackhole"]))
    assert merged(made(RED_TO_DEFAULT, old)) == ["RED"]


def test_routes_of_the_own_vrf_make_no_other_entry():
    "Routes without nexthop-vrf make only the vrf entry of their VRF."
    todo = made(["vrf RED", " ip route 10.2.0.0/24 192.168.210.254", "exit-vrf"])
    assert merged(todo) == ["RED"]


def test_changed_routes_replace_the_static_routes_of_the_entry():
    old = static_model.changed({}, routes(["ip route 4.5.1.0/24 192.168.216.3"]))
    todo = made(["ip route 4.5.2.0/24 192.168.216.3"], old)
    assert [(op, path) for op, path, _ in todo] == [
        ("replace", vrf_xpath("default", "/" + TOP))
    ]
    assert len(todo[0][2][TOP]["route"]) == 2


def test_named_entry_stays_after_its_last_route():
    "A vrf entry that a gateway names keeps its entry when its last route goes."
    old = static_model.changed(
        {}, routes(["ip route 4.5.1.0/24 192.168.216.3"] + RED_TO_DEFAULT)
    )
    todo = made(["no ip route 4.5.1.0/24 192.168.216.3"], old)
    assert [(op, path) for op, path, _ in todo] == [
        ("remove", vrf_xpath("default", "/" + TOP))
    ]


def test_unnamed_entry_goes_with_its_last_route():
    "A vrf entry that no gateway names and holds no more goes with its last route."
    old = static_model.changed({}, routes(["ip route 4.5.1.0/24 192.168.216.3"]))
    todo = made(["no ip route 4.5.1.0/24 192.168.216.3"], old)
    assert [(op, path) for op, path, _ in todo] == [("remove", vrf_xpath("default"))]


def test_entry_with_more_than_routes_keeps_it():
    "A vrf entry with a type or a BGP loses only its static routes."
    old = static_model.changed({}, routes(["ip route 4.5.1.0/24 192.168.216.3"]))
    old[VRF_LIST][0]["type"] = "underlay"
    todo = made(["no ip route 4.5.1.0/24 192.168.216.3"], old)
    assert [(op, path) for op, path, _ in todo] == [
        ("remove", vrf_xpath("default", "/" + TOP))
    ]


def test_route_entry_of_a_vrf_entry():
    doc = static_model.changed({}, routes(RED_TO_DEFAULT))
    assert static_model.route_entry(doc, "10.3.0.0/24", "RED")["prefix"] == (
        "10.3.0.0/24"
    )
    assert static_model.route_entry(doc, "10.3.0.0/24") is None


class Node:
    "Answers show mgmt datastore-contents with the text of a datastore."

    def __init__(self, text):
        self.text = text
        self.cmds = []

    def vtysh_cmd(self, cmd):
        self.cmds.append(cmd)
        return self.text


def test_running_reads_the_vrf_list():
    node = Node('{"frr-vrf:vrf": [{"name": "default", "type": "underlay"}]}')
    assert static_model.running(node) == {
        VRF_LIST: [{"name": "default", "type": "underlay"}]
    }
    assert node.cmds == ["show mgmt datastore-contents running xpath /frr-vrf:vrf json"]
    assert static_model.running(Node("(null)")) == {}


def test_with_routes_adds_the_running_routes_to_the_vrf_entries():
    running = static_model.changed(
        {}, routes(["ip route 4.5.1.0/24 192.168.216.3"] + RED_TO_DEFAULT)
    )
    node = Node(static_model.json.dumps(running))
    services = {"frr-services:services": {"vpls": [{"name": "bd"}]}}
    assert static_model.with_routes(node, services) == services
    tree = {VRF_LIST: [{"name": "default", "type": "underlay"}]}
    got = static_model.with_routes(node, tree)
    assert [e["name"] for e in got[VRF_LIST]] == ["default", "RED"]
    assert got[VRF_LIST][0]["type"] == "underlay"
    assert got[VRF_LIST][0][TOP] == running[VRF_LIST][0][TOP]
    assert set(got[VRF_LIST][1]) == {"name", TOP}
    assert tree == {VRF_LIST: [{"name": "default", "type": "underlay"}]}
