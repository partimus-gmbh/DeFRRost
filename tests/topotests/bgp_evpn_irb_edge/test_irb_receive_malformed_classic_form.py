#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The classic command of the malformed route handling: a classic bgpd
takes `bgp evpn malformed-route-handling` in its global part only.
test_irb_receive_malformed.py tests the setting itself on a model bgpd.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config_refused
from lib.topogen import get_topogen

from irb_edge_common import start, stop_checked
from irb_receive_common import dataplane
from irb_receive_malformed_common import VALUES, handling, set_handling

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


# its subject is a command of a classic bgpd
CLASSIC_BGPD = True

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: malformed-route-handling under address-family l2vpn evpn"
    )
]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane)


def teardown_module(_mod):
    stop_checked(get_topogen())


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def test_no_form_in_the_address_family():
    """The setting has one place. bgpd refuses a form of it under
    address-family l2vpn evpn and keeps the value in effect.

    Control: test_irb_receive_malformed.py's test_setting_round_trip sets
    each value in that place."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    assert handling(leaf2) == VALUES[0]
    try:
        config_refused(
            leaf2,
            [
                ("", "configure terminal"),
                ("(config)", "router bgp 65000"),
                ("(config-router)", "address-family l2vpn evpn"),
                ("(config-router-af)", "malformed-route-handling reset-session"),
            ],
            "% Unknown command: malformed-route-handling reset-session",
        )
        assert handling(leaf2) == VALUES[0]
    finally:
        set_handling(leaf2, None)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
