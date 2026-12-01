#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Malformed EVPN routes with `malformed-route-handling disable-safi`.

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
    CASE_IDS,
    CASES,
    check_family_disabled,
    check_more_updates,
    check_routes_deleted,
    check_routes_kept,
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
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

VALUE = "disable-safi"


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


V4_CONF = """neighbor 10.20.1.2 {
	router-id %s;
	local-address %s;
	local-as 65000;
	peer-as 65000;
	family {
		l2vpn evpn;
		ipv4 unicast;
	}
	static {
%s	}
}
"""


def v4_conf(tgen, prefixes):
    "The injector's configuration with IPv4 unicast and routes for prefixes."
    routes = "".join("\t\troute %s next-hop %s;\n" % (p, INJ_IP) for p in prefixes)
    text = V4_CONF % (INJ_IP, INJ_IP, routes)
    with open(os.path.join(tgen.logdir, "exabgp6.conf"), "w") as f:
        f.write(text)
    return text


def check_v4(leaf2, prefixes):
    "leaf2 holds exactly the IPv4 unicast routes of prefixes from the injector."
    out = leaf2.vtysh_cmd(
        "show bgp ipv4 unicast neighbors %s routes json" % INJ_IP, isjson=True
    )
    got = sorted(out.get("routes", {}))
    if got != sorted(prefixes):
        return "leaf2: IPv4 routes of the injector %s, expected %s" % (got, prefixes)
    return None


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
    bad = CASES[2]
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
