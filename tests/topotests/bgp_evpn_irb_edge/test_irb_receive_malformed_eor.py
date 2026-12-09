#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The End-of-RIB marker of L2VPN EVPN is an UPDATE whose only attribute is
an MP_UNREACH_NLRI without a route.

RFC 4724 section 2: the marker of an address family other than IPv4
unicast is "an UPDATE message with only the MP_UNREACH_NLRI attribute
with no withdrawn routes for that <AFI, SAFI>". An UPDATE that carries
another attribute next to the empty MP_UNREACH_NLRI is no marker,
whatever bgpd does with that attribute: treats the UPDATE as withdrawn
by the policy of the neighbor, discards the attribute, or takes it.

The injector restarts gracefully. leaf2 keeps its two routes as stale
and waits for the marker. Each case first sends the UPDATE that is no
marker: the routes stay stale and leaf2 keeps waiting. Then the marker,
built the same way without the other attribute: the wait is over and the
stale routes are gone.
"""

import os
import struct
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import get_topogen
from irb_edge_common import ROOT, check_vteps, config, edit_ok, expect, std_services
from irb_receive_common import (
    INJ_HOLD,
    INJ_IP,
    INJ_RD,
    _tgen,
    check_injected,
    check_remote_mac,
    inject,
    injector,
    injector_peer,
    setup_module,  # pylint: disable=unused-import
    start_injector,
    teardown_module,  # pylint: disable=unused-import
)
from irb_receive_malformed_common import (
    CONTROL,
    MAC_A,
    VNI,
    attribute,
    check_more_updates,
    check_session_kept,
    plain,
    send_raw,
    session,
    update,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

# The injector with the Graceful Restart capability for L2VPN EVPN (RFC
# 4724 section 3, Restart Time 120 s, forwarding state preserved). It
# sends no End-of-RIB marker of its own: the test sends it.
GR_CONF = """neighbor 10.20.1.2 {
	router-id %s;
	local-address %s;
	local-as 65000;
	peer-as 65000;
	manual-eor true;
	hold-time %d;
	capability {
		graceful-restart 120;
	}
	family {
		l2vpn evpn;
	}
}
""" % (
    INJ_IP,
    INJ_IP,
    INJ_HOLD,
)

# RFC 4271 5.1.6: ATOMIC_AGGREGATE, well-known discretionary, no value
ATOMIC_AGGREGATE = attribute(0x40, 6, b"")

# RFC 4760 section 4: an MP_UNREACH_NLRI of L2VPN EVPN without a route
EMPTY_MP_UNREACH = attribute(0x80, 15, struct.pack("!HB", 25, 70))

# What leaf2 does with the ATOMIC_AGGREGATE next to the MP_UNREACH_NLRI,
# and the `neighbor path-attribute` policy that selects it
HOWS = {"treat-as-withdraw": "treat-as-withdraw", "discard": "discard", "valid": None}
ORDERS = ["front", "behind"]


# its run-time configuration is classic BGP text
CLASSIC_BGPD = True


def tgen_of_module():
    """The topology, also behind a failed test: each test here starts
    from a new session of the injector and sets what it needs itself, so
    the failure of one says nothing about the next."""
    return get_topogen()


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP and take the standard sets."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in ("leaf1", "leaf2"):
        edit_ok(tgen.gears[name], "merge", ROOT, std_services(name))


def attribute_policy(leaf2, policy, on):
    "leaf2 applies policy to an ATOMIC_AGGREGATE of the injector, or not."
    line = "neighbor %s path-attribute %s 6" % (INJ_IP, policy)
    config(
        leaf2, "configure terminal\nrouter bgp 65000\n" + (line if on else "no " + line)
    )


def stale_paths(leaf2):
    "The number of stale paths leaf2 holds under the injector's RD."
    rd = INJ_RD % VNI
    out = leaf2.vtysh_cmd("show bgp l2vpn evpn route rd %s json" % rd, isjson=True)

    def count(node):
        if isinstance(node, list):
            return sum(count(n) for n in node)
        if not isinstance(node, dict):
            return 0
        own = 1 if node.get("stale") is True else 0
        return own + sum(count(n) for n in node.values())

    return count(out)


def end_of_rib_received(leaf2):
    "leaf2 has the End-of-RIB marker of L2VPN EVPN from the injector."
    received = session(leaf2)["gracefulRestartInfo"]["endOfRibRecv"]
    return received.get("l2VpnEvpn", False)


def check_stale_down(leaf2, before):
    """leaf2 dropped the session of before and holds the two routes of
    the injector as stale."""
    now = session(leaf2)
    if now["connectionsDropped"] != before["connectionsDropped"] + 1:
        return "leaf2: the injector's session was not dropped once"
    if stale_paths(leaf2) != 2:
        return "leaf2: %d stale paths of the injector, expected 2" % stale_paths(leaf2)
    return None


def check_restarted(leaf2, before):
    "The injector has a new session after the one of before."
    now = session(leaf2)
    if now["bgpState"] != "Established":
        return "leaf2: injector session is %s" % now["bgpState"]
    if now["connectionsEstablished"] != before["connectionsEstablished"] + 1:
        return "leaf2: no new session of the injector"
    return None


def check_waiting(leaf2, before):
    """On the session of before, leaf2 holds the two routes of the
    injector as stale and has no End-of-RIB marker from it."""
    stale = stale_paths(leaf2)
    marker = end_of_rib_received(leaf2)
    if stale != 2 or marker:
        return (
            "leaf2: %d stale paths of the injector and End-of-RIB received %s, "
            "expected 2 and False" % (stale, marker)
        )
    return (
        check_session_kept(leaf2, before)
        or check_injected(leaf2, 2)
        or check_remote_mac(leaf2, VNI, CONTROL, True)
        or check_remote_mac(leaf2, VNI, MAC_A, True)
    )


def check_wait_over(leaf2, before):
    """On the session of before, leaf2 has the End-of-RIB marker of the
    injector and none of its routes any more."""
    stale = stale_paths(leaf2)
    marker = end_of_rib_received(leaf2)
    if stale != 0 or not marker:
        return (
            "leaf2: %d stale paths of the injector and End-of-RIB received %s, "
            "expected 0 and True" % (stale, marker)
        )
    return (
        check_session_kept(leaf2, before)
        or check_injected(leaf2, 0)
        or check_remote_mac(leaf2, VNI, CONTROL, False)
        or check_remote_mac(leaf2, VNI, MAC_A, False)
    )


def restart(tgen):
    """leaf2 has two routes of the injector. The injector goes without a
    NOTIFICATION and comes back with no route and no End-of-RIB marker:
    leaf2 holds the two routes as stale and waits. Returns the new
    session."""
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, [plain(CONTROL), plain(MAC_A)], conf=GR_CONF)
    for mac in (CONTROL, MAC_A):
        expect(check_remote_mac, leaf2, VNI, mac, True)
    before = session(leaf2)
    proc = injector.pop("proc")
    proc.kill()
    proc.wait()
    expect(check_stale_down, leaf2, before)
    start_injector(tgen, [], GR_CONF)
    expect(check_restarted, leaf2, before, count=60)
    now = session(leaf2)
    expect(check_waiting, leaf2, now)
    return now


def send(tgen, text):
    "The injector sends the UPDATE text, leaf2 has handled it on return."
    leaf2 = tgen.gears["leaf2"]
    mark = session(leaf2)
    send_raw(tgen, [text])
    expect(check_more_updates, leaf2, mark, 1)


@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("how", list(HOWS))
def test_marker_is_a_lone_mp_unreach(how, order):
    """leaf2 waits for the End-of-RIB marker of the restarted injector
    and holds its routes as stale. An UPDATE with an ATOMIC_AGGREGATE in
    front of or behind (order) an MP_UNREACH_NLRI without a route is no
    marker, whether the policy of the neighbor makes it a withdrawal,
    discards the attribute or takes it (how): the routes stay stale and
    leaf2 keeps waiting. The MP_UNREACH_NLRI alone is the marker: the
    wait ends and the stale routes go."""
    tgen = tgen_of_module()
    leaf2 = tgen.gears["leaf2"]
    policy = HOWS[how]
    injector_peer(leaf2)
    if policy:
        attribute_policy(leaf2, policy, True)
    try:
        now = restart(tgen)
        withdrawn = now["prefixStats"]["withdrawn"]
        if order == "front":
            send(tgen, update(front=ATOMIC_AGGREGATE, extra=EMPTY_MP_UNREACH))
        else:
            send(tgen, update(front=EMPTY_MP_UNREACH, extra=ATOMIC_AGGREGATE))
        expect(check_waiting, leaf2, now, count=5)
        # the policy acted on the UPDATE
        more = 1 if how == "treat-as-withdraw" else 0
        assert session(leaf2)["prefixStats"]["withdrawn"] == withdrawn + more

        send(tgen, update(extra=EMPTY_MP_UNREACH))
        expect(check_wait_over, leaf2, now)
    finally:
        if policy:
            attribute_policy(leaf2, policy, False)
