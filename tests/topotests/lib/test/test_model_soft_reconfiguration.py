#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
"""
configure_bgp_soft_configuration() on a model bgpd.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import bgp, bgp_model_config


def test_inbound_keeps_the_received_routes_of_each_neighbor(monkeypatch):
    commits = []

    def commit(tgen, router, doc, removes):
        commits.append((router, doc, removes))
        return True

    monkeypatch.setattr(bgp_model_config, "commit", commit)
    neighbors = {"ipv4": "10.0.0.2", "ipv6": "fd00::2"}
    result = bgp.configure_bgp_soft_configuration(None, "r1", neighbors, "inbound")
    assert result is True
    ((router, doc, removes),) = commits
    assert router == "r1" and removes == []
    (entry,) = doc["frr-services:services"]["l3vpn"]
    assert entry["frr-bgp:bgp"]["neighbor"] == [
        {
            "address": "10.0.0.2",
            "address-family": {"ipv4-unicast": {"keep-pre-policy-routes": True}},
        },
        {
            "address": "fd00::2",
            "address-family": {"ipv6-unicast": {"keep-pre-policy-routes": True}},
        },
    ]


def test_outbound_does_not_exist(monkeypatch):
    monkeypatch.setattr(bgp_model_config, "commit", None)
    result = bgp.configure_bgp_soft_configuration(
        None, "r1", {"ipv4": "10.0.0.2"}, "outbound"
    )
    assert result is not True
