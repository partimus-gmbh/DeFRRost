#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
"""
The model edits of a neighbor's activate and deactivate in a JSON topology.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import bgp_model_config

TOPO = {
    "r1": {
        "links": {"r2": {"ipv4": "10.0.0.1/24", "interface": "r1-r2-eth0"}},
        "bgp": {"local_as": "100"},
    },
    "r2": {
        "links": {"r1": {"ipv4": "10.0.0.2/24", "interface": "r2-r1-eth0"}},
        "bgp": {"local_as": "200"},
    },
}


def _families(link):
    entry = {
        "bgp": {
            "local_as": "100",
            "address_family": {
                "ipv4": {"unicast": {"neighbor": {"r2": {"dest_link": {"r1": link}}}}}
            },
        }
    }
    doc, _ = bgp_model_config.edits(TOPO, entry, "r1", state={})
    bgp = doc["frr-services:services"]["l3vpn"][0]["frr-bgp:bgp"]
    (peer,) = bgp["neighbor"]
    return peer.get("address-family", {})


def test_activate_is_written_also_for_a_default_family():
    """An activation turns on a family an earlier input turned off, also
    when the family is on by default."""
    assert _families({"activate": "ipv4"}) == {
        "ipv4-unicast": {"admin-state": "enable"}
    }


def test_deactivate_is_written():
    assert _families({"deactivate": "ipv4"}) == {
        "ipv4-unicast": {"admin-state": "disable"}
    }


def test_a_family_nobody_names_is_not_written():
    assert _families({}) == {}
