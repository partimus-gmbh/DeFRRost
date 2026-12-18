#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
"""
The model data of the EVPN and extended community inputs of the policy
helpers: route-map matches of evpn route-type, evpn vni and an
extcommunity-list, and standard extcommunity-lists.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import policy_model

BGP = "frr-bgp-route-map:"


def _matches(match):
    changes = policy_model.route_map_changes(
        "r1", {"M": [{"action": "permit", "seq_id": 10, "match": match}]}
    )
    ((_, _, entry),) = changes
    return entry["match-condition"]


def test_match_evpn_route_type_by_name_or_number():
    for value in ("prefix", "5"):
        assert _matches({"evpn": {"route-type": value}}) == [
            {
                "condition": BGP + "evpn-route-type",
                "rmap-match-condition": {BGP + "evpn-route-type": "prefix"},
            }
        ]


def test_match_evpn_vni():
    assert _matches({"evpn": {"vni": 75100}}) == [
        {
            "condition": BGP + "evpn-vni",
            "rmap-match-condition": {BGP + "evpn-vni": 75100},
        }
    ]


def test_match_extcommunity_names_the_list():
    assert _matches({"extcommunity": "E"}) == [
        {
            "condition": BGP + "match-extcommunity",
            "rmap-match-condition": {BGP + "comm-list": {"comm-list-name": "E"}},
        }
    ]


def _lists(*items):
    changes = policy_model.community_list_changes(list(items))
    return policy_model.apply({}, changes)


def test_a_standard_extcommunity_list():
    content = _lists(
        {
            "community_type": "standard",
            "extended": True,
            "action": "permit",
            "name": "E",
            "value": "rt 300:300 soo 1.1.1.1:2",
        }
    )
    assert content == {
        "extended-community-list": [
            {
                "name": "E",
                "type": "standard",
                "entry": [
                    {
                        "sequence": 5,
                        "action": "permit",
                        "route-target": {
                            "as2": [{"global-admin": 300, "local-admin": 300}]
                        },
                        "route-origin": {
                            "ipv4": [{"global-admin": "1.1.1.1", "local-admin": 2}]
                        },
                    }
                ],
            }
        ]
    }


def test_an_extcommunity_list_entry_goes_with_its_values():
    entry = {
        "community_type": "standard",
        "extended": True,
        "action": "permit",
        "name": "E",
        "value": "rt 300:300",
    }
    assert _lists(entry, dict(entry, delete=True)) == {}


def test_an_unknown_extcommunity_kind_is_refused():
    with pytest.raises(policy_model.Refused):
        _lists(
            {
                "community_type": "standard",
                "extended": True,
                "action": "permit",
                "name": "E",
                "value": "bandwidth 100",
            }
        )
