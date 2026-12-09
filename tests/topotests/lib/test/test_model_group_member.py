#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
"""
The model edits of a peer-group member that a JSON topology names by its
address.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import bgp_model_config

TOPO = {
    "r1": {
        "links": {"r2": {"ipv6": "fd00::1/64", "interface": "r1-r2-eth0"}},
        "bgp": {"local_as": "100"},
    },
    "r2": {
        "links": {"r1": {"ipv6": "fd00::2/64", "interface": "r2-r1-eth0"}},
        "bgp": {"local_as": "200"},
    },
}


def _bgp(link, build=True, state=None):
    entry = {
        "bgp": {
            "local_as": "100",
            "peer-group": {
                "G": {"capability": "extended-nexthop", "remote-as": "200"}
            },
            "address_family": {
                "ipv6": {"unicast": {"neighbor": {"r2": {"dest_link": {"r1": link}}}}}
            },
        }
    }
    doc, _ = bgp_model_config.edits(TOPO, entry, "r1", build=build, state=state or {})
    return doc["frr-services:services"]["l3vpn"][0]["frr-bgp:bgp"]


def test_a_new_member_takes_the_group():
    bgp = _bgp({"peer-group": "G"})
    assert bgp["group"] == [
        {
            "name": "G",
            "remote-as": 200,
            "capability": {"extended-next-hop": True},
        }
    ]
    (peer,) = bgp["neighbor"]
    assert peer["address"] == "fd00::2"
    assert peer["group"] == "G"
    assert "remote-as" not in peer


def test_a_member_keeps_its_own_settings():
    bgp = _bgp(
        {"peer-group": "G", "activate": "ipv4", "capability": "extended-nexthop"},
        build=False,
    )
    (peer,) = bgp["neighbor"]
    assert peer["group"] == "G"
    assert peer["capability"] == {"extended-next-hop": True}
    assert peer["address-family"]["ipv4-unicast"] == {"admin-state": "enable"}
