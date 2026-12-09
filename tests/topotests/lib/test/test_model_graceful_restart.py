#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
"""
The model edits of a JSON graceful-restart disable-eor.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import bgp_model_config

TOPO = {"r1": {"links": {}, "bgp": {"local_as": "100"}}}


def _edits(disable_eor):
    entry = {
        "bgp": {"local_as": "100", "graceful-restart": {"disable-eor": disable_eor}}
    }
    doc, removes = bgp_model_config.edits(TOPO, entry, "r1", state={})
    bgp = doc["frr-services:services"]["l3vpn"][0]["frr-bgp:bgp"]
    return bgp.get("graceful-restart"), [bgp_model_config.xpath(r) for r in removes]


def test_disable_eor_stops_end_of_rib():
    assert _edits(True) == ({"send-end-of-rib": False}, [])


def test_disable_eor_off_goes_back_to_the_default():
    assert _edits(False) == (
        None,
        [
            "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
            "/graceful-restart/send-end-of-rib"
        ],
    )
