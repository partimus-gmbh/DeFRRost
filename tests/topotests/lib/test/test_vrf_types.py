#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
"""
The type that lib/vrf_types.py gives each entry of the vrf list of a
complete document.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import vrf_types

SVC = "frr-services:services"
VRF = "frr-vrf:vrf"


def types(doc):
    return {e["name"]: e.get("type") for e in vrf_types.typed(doc)[VRF]}


def test_a_domain_makes_its_underlay():
    doc = {
        VRF: [{"name": "default"}],
        SVC: {"domain": [{"name": "dc", "underlay-vrf": "default"}]},
    }
    assert types(doc) == {"default": "underlay"}


def test_an_l3vpn_block_or_a_vpls_makes_a_tenant():
    doc = {
        VRF: [
            {"name": "A", "frr-services:l3vpn": {"domain": [{"name": "dc"}]}},
            {"name": "B"},
            {"name": "C"},
        ],
        SVC: {"vpls": [{"name": "bd", "vrf": "B"}]},
    }
    assert types(doc) == {"A": "tenant", "B": "tenant", "C": None}


def test_evpn_families_and_a_tenant_block_make_shared():
    doc = {
        VRF: [
            {
                "name": "default",
                "frr-bgp:bgp": {"address-family": {"l2vpn-evpn": {"x": 1}}},
                "frr-services:l3vpn": {"domain": [{"name": "dc"}]},
            }
        ]
    }
    assert types(doc) == {"default": "shared"}


def test_a_written_type_stays_and_joins_the_derived_one():
    doc = {
        VRF: [
            {"name": "A", "type": "underlay"},
            {"name": "B", "type": "underlay"},
            {"name": "C", "type": "tenant"},
        ],
        SVC: {"vpls": [{"name": "bd", "vrf": "B"}]},
    }
    assert types(doc) == {"A": "underlay", "B": "shared", "C": "tenant"}


def test_the_document_is_not_changed_and_the_order_stays():
    entry = {"name": "A", "linux-vrf": "a"}
    doc = {VRF: [entry], SVC: {"vpls": [{"name": "bd", "vrf": "A"}]}}
    out = vrf_types.typed(doc)
    assert "type" not in entry
    assert list(out[VRF][0]) == ["name", "type", "linux-vrf"]
    assert vrf_types.typed({SVC: {}}) == {SVC: {}}


def test_joined_keeps_the_type_each_entry_has():
    evpn = {"address-family": {"l2vpn-evpn": {"x": 1}}}
    doc = {
        VRF: [
            {"name": "default", "frr-bgp:bgp": evpn},
            {"name": "A"},
            {"name": "B", "type": "tenant"},
            {"name": "C"},
        ]
    }
    kinds = {"default": "tenant", "A": "underlay", "B": "underlay", "X": "shared"}
    out = vrf_types.joined(doc, kinds)
    assert {e["name"]: e.get("type") for e in out[VRF]} == {
        "default": "shared",
        "A": "underlay",
        "B": "tenant",
        "C": None,
    }
    assert "type" not in doc[VRF][0]
    assert vrf_types.joined({SVC: {}}, kinds) == {SVC: {}}
