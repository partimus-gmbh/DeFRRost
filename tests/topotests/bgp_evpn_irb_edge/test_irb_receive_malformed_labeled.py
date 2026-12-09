#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The withdrawal of a labeled-unicast route and the neighbor's Adj-RIB-In.

A labeled-unicast route (RFC 8277) lives in the unicast table. Whether
bgpd keeps the neighbor's Adj-RIB-In is a setting of the address family
the route came in: `neighbor soft-reconfiguration inbound` under
labeled-unicast. A withdrawal has to ask the same setting as the
announcement did, or the route stays behind in one of the two places:
in `received-routes` of the neighbor, or in the table.

leaf2 holds two labeled routes of the injector. One is withdrawn in two
ways: by an UPDATE that announces it again and is treated as withdrawn
for a malformed EVPN route under withdraw-update, and by an
MP_UNREACH_NLRI. The setting is on and off in labeled-unicast and in
unicast, all four combinations. Each case first sends its control, an
UPDATE built the same way that withdraws nothing: both routes stay.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import get_topogen
from irb_edge_common import (
    BGP,
    MODULE,
    ROOT,
    check_vteps,
    edit_ok,
    edits_ok,
    expect,
    std_services,
)
from irb_receive_common import (
    INJ_IP,
    _tgen,
    injector_peer,
    setup_module,  # pylint: disable=unused-import
    teardown_module,  # pylint: disable=unused-import
)
from irb_receive_malformed_common import (
    LABELED,
    MAC_B,
    accepted,
    check_more_updates,
    check_routes_kept,
    labeled_nlri,
    send_raw,
    session,
    set_handling,
    type2_nlri,
    update,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

# the labeled route no case changes, the one a case withdraws and one
# leaf2 never holds
LU_CONTROL = "198.18.11.0/24"
LU_HELD = "198.18.12.0/24"
LU_OTHER = "198.18.13.0/24"

BAD = type2_nlri(MAC_B, mac_len=40)
GOOD = type2_nlri(MAC_B)

# soft-reconfiguration inbound in labeled-unicast and in unicast
FLAGS = [(True, False), (False, True), (False, False), (True, True)]
FLAG_IDS = ["labeled", "unicast", "neither", "both"]
HOWS = ["update-withdrawn", "mp-unreach"]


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


def labeled_family(leaf2, labeled, unicast):
    """The injector is a neighbor of leaf2 in IPv4 labeled-unicast, not
    in IPv4 unicast (bgpd refuses both for one neighbor). leaf2 keeps
    its Adj-RIB-In for labeled-unicast (labeled) and for unicast
    (unicast), or not."""
    families = {"ipv4-labeled-unicast": labeled, "ipv4-unicast": unicast}
    af = {"ipv4-labeled-unicast": {"admin-state": "enable"}}
    edits = []
    for family, keep in families.items():
        if keep:
            af.setdefault(family, {})["keep-pre-policy-routes"] = True
        else:
            path = "%s/neighbor[address='%s']/address-family/%s/keep-pre-policy-routes"
            edits.append(("remove", path % (BGP, INJ_IP, family), None))
    bgp = {"neighbor": [{"address": INJ_IP, "address-family": af}]}
    entry = {"name": "default", "frr-bgp:bgp": bgp}
    edits.append(("merge", ROOT, {MODULE: {"l3vpn": [entry]}}))
    edits_ok(leaf2, edits)


def check_installed(leaf2, prefixes):
    """The unicast table of leaf2 holds a path of the injector for
    exactly the prefixes of prefixes."""
    out = leaf2.vtysh_cmd("show bgp ipv4 unicast json", isjson=True)
    got = sorted(
        prefix
        for prefix, paths in out.get("routes", {}).items()
        if any(path.get("peerId") == INJ_IP for path in paths)
    )
    if got != sorted(prefixes):
        return "leaf2: labeled routes of the injector %s, expected %s" % (got, prefixes)
    return None


def check_received(leaf2, prefixes):
    """The Adj-RIB-In of the injector in labeled-unicast holds exactly
    the prefixes of prefixes. None: leaf2 keeps no Adj-RIB-In there."""
    out = leaf2.vtysh_cmd(
        "show bgp ipv4 labeled-unicast neighbors %s received-routes json" % INJ_IP,
        isjson=True,
    )
    if prefixes is None:
        if "warning" not in out:
            return "leaf2 keeps an Adj-RIB-In of the injector: %s" % out
        return None
    got = sorted(out.get("receivedRoutes", {}))
    if got != sorted(prefixes):
        return "leaf2: received-routes of the injector %s, expected %s" % (
            got,
            prefixes,
        )
    return None


def check_labeled(leaf2, before, prefixes, kept):
    """On the session of before leaf2 holds the two EVPN routes of the
    injector and exactly the labeled routes of prefixes, in the table and
    (kept) in the Adj-RIB-In."""
    return (
        check_routes_kept(leaf2, before, 2)
        or check_installed(leaf2, prefixes)
        or check_received(leaf2, prefixes if kept else None)
    )


def send(tgen, messages):
    "The injector sends messages, leaf2 has handled them when this returns."
    leaf2 = tgen.gears["leaf2"]
    mark = session(leaf2)
    send_raw(tgen, messages)
    expect(check_more_updates, leaf2, mark, len(messages))


@pytest.mark.parametrize("how", HOWS)
@pytest.mark.parametrize("flags", FLAGS, ids=FLAG_IDS)
def test_labeled_route_withdrawn(flags, how):
    """leaf2 holds LU_CONTROL and LU_HELD. LU_HELD is withdrawn, by an
    UPDATE that announces it again next to a malformed EVPN route under
    withdraw-update (how update-withdrawn) or by an MP_UNREACH_NLRI (how
    mp-unreach). It leaves the table and, where leaf2 keeps one, the
    Adj-RIB-In, whatever the setting is in unicast. LU_CONTROL stays in
    both.

    Control: the same UPDATE with a well-formed EVPN route, or an
    MP_UNREACH_NLRI for LU_OTHER. Both labeled routes stay."""
    tgen = tgen_of_module()
    leaf2 = tgen.gears["leaf2"]
    labeled, unicast = flags
    set_handling(leaf2, "withdraw-update")
    injector_peer(leaf2)
    labeled_family(leaf2, labeled, unicast)
    before = accepted(tgen)
    both = [LU_CONTROL, LU_HELD]
    again = [labeled_nlri(LU_HELD)]

    send(tgen, [update(reach=[labeled_nlri(p) for p in both], family=LABELED)])
    expect(check_labeled, leaf2, before, both, labeled)

    if how == "update-withdrawn":
        good = update(reach=again, family=LABELED, unreach=[GOOD])
        bad = update(reach=again, family=LABELED, unreach=[BAD])
    else:
        good = update(unreach=[labeled_nlri(LU_OTHER)], unreach_family=LABELED)
        bad = update(unreach=again, unreach_family=LABELED)

    send(tgen, [good])
    expect(check_labeled, leaf2, before, both, labeled)

    send(tgen, [bad])
    expect(check_labeled, leaf2, before, [LU_CONTROL], labeled)
