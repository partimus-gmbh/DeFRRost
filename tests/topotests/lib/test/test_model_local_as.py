#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
"""
The model edits of a neighbor's local_asn entry in a JSON topology.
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


def _local_as(local_asn):
    entry = {
        "bgp": {
            "local_as": "100",
            "address_family": {
                "ipv4": {
                    "unicast": {
                        "neighbor": {
                            "r2": {"dest_link": {"r1": {"local_asn": local_asn}}}
                        }
                    }
                }
            },
        }
    }
    doc, _ = bgp_model_config.edits(TOPO, entry, "r1", state={})
    bgp = doc["frr-services:services"]["l3vpn"][0]["frr-bgp:bgp"]
    (peer,) = bgp["neighbor"]
    return peer["local-as"]


def test_local_as_alone_turns_the_options_back():
    """A later entry without options takes back the options an earlier
    one set, as the classic command did."""
    assert _local_as({"local_as": "110"}) == {
        "as-number": 110,
        "prepend-on-receive": True,
        "prepend-instance-as-on-send": True,
        "dual-as": False,
    }


def test_local_as_options_are_set_as_given():
    assert _local_as({"local_as": "110", "no_prepend": True}) == {
        "as-number": 110,
        "prepend-on-receive": False,
        "prepend-instance-as-on-send": True,
        "dual-as": False,
    }
    assert _local_as({"local_as": "110", "no_prepend": True, "replace_as": True}) == {
        "as-number": 110,
        "prepend-on-receive": False,
        "prepend-instance-as-on-send": False,
        "dual-as": False,
    }
