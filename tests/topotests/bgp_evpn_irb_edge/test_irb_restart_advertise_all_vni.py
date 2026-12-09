#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
advertise-all-vni of a classic bgpd off and on under a standing IRB
configuration. The other restarts and flaps are test_irb_restart.py's.

Standard layout of irb_edge_common.py: VNI 100 mode 2 (vlan100 unique,
macvlan gw100 anycast), VNI 200 mode 1 (anycast on vlan200).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    check_set_state,
    check_std,
    check_zebra_std,
    config,
    expect,
)
from test_irb_restart import (  # pylint: disable=unused-import
    _tgen,
    check_gone,
    rds,
    setup_module,
    teardown_module,
    test_baseline,
    test_evpn_convergence,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


# its subject is a command of a classic bgpd
CLASSIC_BGPD = True

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: no advertise-all-vni"
    )
]


def test_advertise_all_vni_toggle():
    """no advertise-all-vni withdraws every route of leaf1, and the sets
    read evpn-not-ready while the devices are all there. advertise-all-vni
    makes zebra announce the VNIs again, and with them every IRB route."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    old = rds(leaf1)
    bgp = "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
    config(leaf1, bgp + "no advertise-all-vni\n")
    expect(check_gone, tgen, "leaf1", old)
    for vni, kind in ((100, "unique"), (100, "anycast"), (200, "anycast")):
        expect(check_set_state, leaf1, vni, "evpn-not-ready", kind)
    config(leaf1, bgp + "advertise-all-vni\n")
    expect(check_std, tgen, "leaf1", count=60)
    expect(check_zebra_std, leaf1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
