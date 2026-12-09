#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The RDs of a classic bgpd's configured VNI across advertise-all-vni off,
a router ID change and advertise-all-vni on, checked on the wire. The
other wire tests are test_irb_wire.py's.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import get_topogen

from irb_edge_common import LEAF_LO, config, expect
from irb_wire_common import (
    ASN,
    apply,
    check_rd,
    check_session,
    check_state,
    dataplane,
    setup_wire,
    teardown_wire,
)
from test_irb_wire import test_evpn_convergence  # pylint: disable=unused-import

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


# its subject is a command of a classic bgpd
CLASSIC_BGPD = True

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: vni under advertise-all-vni"
    )
]


def setup_module(mod):
    setup_wire(mod, dataplane)


def teardown_module(_mod):
    teardown_wire()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def evpn_af(leaf, *lines):
    "Lines below address-family l2vpn evpn of leaf's bgpd."
    head = ["configure terminal", "router bgp %d" % ASN, "address-family l2vpn evpn"]
    config(get_topogen().gears[leaf], "\n".join(head + list(lines)) + "\n")


NEW_RID = "10.10.10.11"


def test_router_id_change_with_evpn_off():
    """A configured VNI keeps no RD of an old router ID. With vni 100
    configured (no RD) on leaf1, advertise-all-vni goes off, the router ID
    changes to 10.10.10.11 and advertise-all-vni comes back on: the RDs of
    both MAC-VRFs are type 1 of the new router ID (RFC 7432 7.9), and
    leaf1 sends exactly its routes under them. The same way back to the old
    router ID, then the VNI's configuration goes."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    apply("enable")
    check_state("enable")
    evpn_af("leaf1", "vni 100", "exit-vni")
    for rid in (NEW_RID, LEAF_LO["leaf1"]):
        evpn_af("leaf1", "no advertise-all-vni")
        config(
            leaf1, "configure terminal\nrouter bgp %d\n bgp router-id %s\n" % (ASN, rid)
        )
        evpn_af("leaf1", "advertise-all-vni")
        expect(check_session, "leaf1", count=60)
        check_state("enable")
        expect(check_rd, "leaf1", rid=rid)
    evpn_af("leaf1", "no vni 100")
    check_state("enable")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
