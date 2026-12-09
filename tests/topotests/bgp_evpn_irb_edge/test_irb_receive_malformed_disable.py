#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Malformed EVPN routes with `bgp evpn malformed-route-handling disable-safi`.

RFC 4760 section 7: "the speaker MUST delete all the BGP routes received
from that neighbor whose AFI/SAFI is the same as the one carried in the
incorrect MP_REACH_NLRI or MP_UNREACH_NLRI attribute. For the duration of
the BGP session over which the UPDATE message was received, the speaker
then SHOULD ignore all the subsequent routes with that AFI/SAFI received
over that session." RFC 7606 section 2 calls it "AFI/SAFI disable".

The session stays, other address families on it keep working, leaf2 keeps
sending its own EVPN routes, and the state ends with the session.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    ROOT,
    check_vteps,
    config,
    edit_ok,
    expect,
    std_services,
)
from irb_receive_common import (
    INJ_IP,
    _tgen,
    check_injected,
    inject,
    injector_peer,
    reload_injector,
    setup_module,  # pylint: disable=unused-import
    teardown_module,  # pylint: disable=unused-import
)
from irb_receive_malformed_common import (
    accepted_v4,
    BORR,
    EORR,
    route_refresh,
    send_raw,
    type2_nlri,
    update,
    MAC_B,
    CASE_IDS,
    CASES,
    case,
    check_family_disabled,
    check_more_updates,
    check_routes_deleted,
    check_routes_kept,
    check_v4,
    CONTROL,
    handling,
    MAC_A,
    MAC_C,
    plain,
    run_reach,
    run_unreach,
    session,
    set_handling,
    UNREACH_CASES,
    UNREACH_IDS,
    v4_conf,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

VALUE = "disable-safi"


# its run-time configuration is classic BGP text
CLASSIC_BGPD = True


def test_evpn_convergence():
    """Both leaves see each other as remote VTEP and take the standard
    sets, leaf2 has the setting."""
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in ("leaf1", "leaf2"):
        edit_ok(tgen.gears[name], "merge", ROOT, std_services(name))
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, VALUE)
    assert handling(leaf2) == VALUE


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_reach(case):
    "run_reach(): the injector's EVPN routes are deleted and ignored."
    run_reach(_tgen(), VALUE, case)


@pytest.mark.parametrize("case", UNREACH_CASES, ids=UNREACH_IDS)
def test_unreach(case):
    "run_unreach(): the injector's EVPN routes are deleted and ignored."
    run_unreach(_tgen(), VALUE, case)


def evpn_sent(leaf2):
    "The EVPN routes leaf2 advertises to the injector."
    out = leaf2.vtysh_cmd(
        "show bgp l2vpn evpn neighbors %s advertised-routes json" % INJ_IP,
        isjson=True,
    )
    return out["totalPrefixCounter"]


def check_evpn_sent(leaf2):
    "leaf2 advertises EVPN routes to the injector."
    if not evpn_sent(leaf2):
        return "leaf2 advertises no EVPN route to the injector"
    return None


def check_sent_more(leaf2, before):
    "leaf2 sent the injector an UPDATE since before and advertises EVPN routes."
    sent = session(leaf2)["messageStats"]["updatesSent"]
    if sent <= before["messageStats"]["updatesSent"]:
        return "leaf2: no UPDATE to the injector since"
    return check_evpn_sent(leaf2)


def test_only_the_family_until_clear():
    """The injector has EVPN and IPv4 unicast on one session. A malformed
    EVPN route deletes its EVPN routes and nothing else:
    - the IPv4 route stays and a new one is taken
    - EVPN routes announced and withdrawn later are ignored
    - leaf2 still advertises its EVPN routes to the injector, and sends
      them again on a soft clear outbound
    - the neighbor output shows the state with reason and time
    - a clear of the session ends it: the routes of both families are
      back."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    base = [plain(CONTROL), plain(MAC_A)]
    bad = case("type-2 MAC length 40")
    assert bad.name == "type-2 MAC length 40"
    injector_peer(leaf2)
    config(
        leaf2,
        "configure terminal\nrouter bgp 65000\naddress-family ipv4 unicast\n"
        "neighbor %s activate" % INJ_IP,
    )
    one = ["192.0.2.0/24"]
    two = one + ["198.51.100.0/24"]
    inject(tgen, base, conf=v4_conf(tgen, one))
    expect(check_v4, leaf2, one)
    before = session(leaf2)
    expect(check_routes_kept, leaf2, before, 2)
    expect(check_evpn_sent, leaf2)

    reload_injector(tgen, base + [bad.bad])
    expect(check_more_updates, leaf2, before)
    expect(check_routes_deleted, leaf2, before)
    expect(check_v4, leaf2, one)

    # a later EVPN route, announced and withdrawn
    mark = session(leaf2)
    reload_injector(tgen, base + [bad.bad, plain(MAC_C)])
    expect(check_more_updates, leaf2, mark)
    expect(check_routes_deleted, leaf2, before)
    mark = session(leaf2)
    reload_injector(tgen, base)
    expect(check_more_updates, leaf2, mark)
    expect(check_routes_deleted, leaf2, before)

    # the other family
    v4_conf(tgen, two)
    reload_injector(tgen, base)
    expect(check_v4, leaf2, two)
    expect(check_routes_deleted, leaf2, before)

    # leaf2's own EVPN routes
    mark = session(leaf2)
    leaf2.vtysh_cmd("clear bgp l2vpn evpn %s soft out" % INJ_IP)
    expect(check_sent_more, leaf2, mark)
    expect(check_routes_deleted, leaf2, before)

    leaf2.vtysh_cmd("clear bgp %s" % INJ_IP)
    expect(check_injected, leaf2, 2, count=60)
    expect(check_family_disabled, leaf2, False)
    expect(check_v4, leaf2, two)
    assert session(leaf2)["connectionsEstablished"] > before["connectionsEstablished"]


def other_neighbors_routes(leaf2):
    "The EVPN routes leaf2 holds from each neighbor but the injector."
    out = leaf2.vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    return {
        name: peer.get("pfxRcd")
        for name, peer in out.get("peers", {}).items()
        if name != INJ_IP
    }


def check_refreshes_received(leaf2, before, more):
    "leaf2 received more ROUTE-REFRESH messages from the injector since before."
    got = session(leaf2)["messageStats"]["routeRefreshRecv"]
    want = before["messageStats"]["routeRefreshRecv"] + more
    if got != want:
        return "leaf2: %d ROUTE-REFRESH from the injector, expected %d" % (got, want)
    return None


def test_family_disabled_during_enhanced_refresh():
    """RFC 7313 4: between the BoRR and the EoRR of a neighbor its routes
    are kept as stale. RFC 4760 section 7 has the routes deleted: when a
    malformed route arrives while the injector's refresh is open, leaf2
    deletes its EVPN routes and their forwarding state right away, not at
    the EoRR or when the stale timer of 360 s ends. The routes of leaf2's
    other neighbor and the injector's IPv4 route stay.

    Control: after the BoRR alone leaf2 still holds the routes."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, VALUE)
    v4 = ["192.0.2.0/24"]
    before = accepted_v4(tgen, v4)
    capability = before["neighborCapabilities"]["enhancedRouteRefresh"]
    assert capability == "advertisedAndReceived", capability
    others = other_neighbors_routes(leaf2)
    assert others and all(others.values()), others

    send_raw(tgen, [route_refresh(BORR)])
    expect(check_refreshes_received, leaf2, before, 1)
    expect(check_routes_kept, leaf2, before, 2)

    send_raw(tgen, [update(reach=[type2_nlri(MAC_B, mac_len=40)])])
    expect(check_more_updates, leaf2, before)
    expect(check_routes_deleted, leaf2, before)
    assert other_neighbors_routes(leaf2) == others
    assert check_v4(leaf2, v4) is None

    send_raw(tgen, [route_refresh(EORR)])
    expect(check_refreshes_received, leaf2, before, 2)
    expect(check_routes_deleted, leaf2, before)
    assert other_neighbors_routes(leaf2) == others


def refreshes_sent(leaf2):
    "The ROUTE-REFRESH messages leaf2 sent the injector."
    return session(leaf2)["messageStats"]["routeRefreshSent"]


def check_refreshes_sent(leaf2, want):
    "leaf2 sent the injector want ROUTE-REFRESH messages so far."
    got = refreshes_sent(leaf2)
    if got != want:
        return "leaf2 sent the injector %d ROUTE-REFRESH, expected %d" % (got, want)
    return None


EVPN_NEIGHBOR = (
    "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
    "%%sneighbor %s " % INJ_IP
)


@pytest.mark.parametrize("stored", [False, True], ids=["refresh", "stored routes"])
def test_no_refresh_of_a_disabled_family(stored):
    """leaf2 asks the injector for nothing it would ignore: with its EVPN
    routes disabled, a soft clear inbound, a soft clear of both
    directions and a change of the inbound policy send no ROUTE-REFRESH
    for L2VPN EVPN, with soft-reconfiguration inbound off and on. A soft
    clear inbound of IPv4 unicast behind them sends the one ROUTE-REFRESH
    counted: bgpd sends its messages in order. The soft clear of both
    directions still sends leaf2's own EVPN routes.

    Control, without stored routes: before the family is disabled the
    same soft clear inbound sends a ROUTE-REFRESH."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, VALUE)
    edit_ok(
        leaf2,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {"name": "A52-IN", "entry": [{"sequence": 10, "action": "permit"}]}
                ]
            }
        },
    )
    before = accepted_v4(tgen, ["192.0.2.0/24"])
    soft = "clear bgp l2vpn evpn %s soft" % INJ_IP
    try:
        if stored:
            config(leaf2, EVPN_NEIGHBOR % "" + "soft-reconfiguration inbound")
        else:
            mark = refreshes_sent(leaf2)
            leaf2.vtysh_cmd(soft + " in")
            expect(check_refreshes_sent, leaf2, mark + 1)

        send_raw(tgen, [update(reach=[type2_nlri(MAC_B, mac_len=40)])])
        expect(check_routes_deleted, leaf2, before)

        mark = refreshes_sent(leaf2)
        sent = session(leaf2)
        leaf2.vtysh_cmd(soft + " in")
        config(leaf2, EVPN_NEIGHBOR % "" + "route-map A52-IN in")
        leaf2.vtysh_cmd(soft)
        leaf2.vtysh_cmd("clear bgp ipv4 unicast %s soft in" % INJ_IP)
        expect(check_refreshes_sent, leaf2, mark + 1)
        expect(check_sent_more, leaf2, sent)
        expect(check_routes_deleted, leaf2, before)
    finally:
        config(leaf2, EVPN_NEIGHBOR % "no " + "route-map A52-IN in")
        if stored:
            config(leaf2, EVPN_NEIGHBOR % "no " + "soft-reconfiguration inbound")
