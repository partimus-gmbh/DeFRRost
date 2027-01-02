#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
"""
The frr-services edits that static_model makes from classic route lines.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import static_model

SERVICES = static_model.SERVICES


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
    "The names of the l3vpns that todo merges into the services."
    return [
        entry["name"]
        for op, _, data in todo
        if op == "merge"
        for entry in data[SERVICES]["l3vpn"]
    ]


def test_gateway_names_an_l3vpn_without_routes():
    "An l3vpn that only a gateway's nexthop-vrf names is made, first."
    todo = made(
        [
            "vrf RED",
            " ip route 10.3.0.0/24 192.168.212.254 nexthop-vrf default",
            "exit-vrf",
        ]
    )
    assert merged(todo) == ["default", "RED"]


def test_gateway_names_an_l3vpn_that_is_there():
    "An l3vpn that is there already is not merged again."
    old = static_model.changed({}, routes(["ip route 10.0.0.0/24 blackhole"]))
    todo = made(
        [
            "vrf RED",
            " ip route 10.3.0.0/24 192.168.212.254 nexthop-vrf default",
            "exit-vrf",
        ],
        old,
    )
    assert merged(todo) == ["RED"]


def test_routes_of_the_own_vrf_make_no_other_l3vpn():
    "Routes without nexthop-vrf make only the l3vpn of their VRF."
    todo = made(["vrf RED", " ip route 10.2.0.0/24 192.168.210.254", "exit-vrf"])
    assert merged(todo) == ["RED"]


def test_named_l3vpn_stays_after_its_last_route():
    "An l3vpn that a gateway names keeps its entry when its last route goes."
    old = static_model.changed(
        {},
        routes(
            [
                "ip route 4.5.1.0/24 192.168.216.3",
                "vrf RED",
                " ip route 10.3.0.0/24 192.168.212.254 nexthop-vrf default",
                "exit-vrf",
            ]
        ),
    )
    todo = made(["no ip route 4.5.1.0/24 192.168.216.3"], old)
    assert [(op, path) for op, path, _ in todo] == [
        ("remove", static_model.L3VPN % "default" + "/" + static_model.tool.TOP)
    ]


def test_unnamed_l3vpn_goes_with_its_last_route():
    "An l3vpn that no gateway names goes with its last route."
    old = static_model.changed({}, routes(["ip route 4.5.1.0/24 192.168.216.3"]))
    todo = made(["no ip route 4.5.1.0/24 192.168.216.3"], old)
    assert [(op, path) for op, path, _ in todo] == [
        ("remove", static_model.L3VPN % "default")
    ]
