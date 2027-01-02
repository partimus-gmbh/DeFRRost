#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A test chooses which backend of mgmtd applies a
commit first (lib/mgmt_apply_order.py, deliver(); the hook is
lib/mgmt_be_client.c, hidden in ENABLE_NODE of every backend).

One commit changes bgpd (the default local preference of the base
instance, `show bgp state-text`) and zebra (the VRF of the l3vpn
apply-order in frr-services, read back as oper-vrf, a state leaf that only
zebra's applied services give: `show mgmt get-data` without the
configuration). Both halves are nodes of model-driven modules: the MD-CLI
edits no other (frr-interface and frr-vrf are legacy). bgpd takes the vrf
leaf of an l3vpn too (bgpd/bgp_model.c, bgp_config_xpaths), but an l3vpn
without frr-bgp:bgp is no BGP tenant: bgpd runs nothing for it.

- zebra held: bgpd applies, zebra runs the old VRF and the commit is not
  answered; at the release zebra applies and the commit succeeds.
- bgpd held: the other way round.
- The hook on and released before any commit: a commit applies at both at
  once. Never set: every other test of the suite.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.mgmt_apply_order import HOLD, RELEASE, apply_state, deliver, hook, wait
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
BGP_MODULE = "frr-bgp:bgp"
SERVICES = "/frr-services:services"
SERVICES_MODULE = "frr-services:services"
L3VPN = "apply-order"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with zebra, mgmtd and bgpd --model."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    config_loads_ok(tgen.gears["r1"])
    yield tgen
    tgen.stop_topology()


def bgp_edit(preference):
    "The edit of bgpd's part: the base instance with a default local preference."
    instance = {"autonomous-system": 65001, "default-local-preference": preference}
    return ("merge", BGP, {BGP_MODULE: instance})


def zebra_edit(vrf):
    "The edit of zebra's part: the l3vpn apply-order with VRF vrf (at most 15 bytes)."
    l3vpn = {"name": L3VPN, "vrf": vrf}
    return ("merge", SERVICES, {SERVICES_MODULE: {"l3vpn": [l3vpn]}})


def preference_line(preference):
    return "bgp default local-preference %u" % preference


def bgpd_runs(router, preference):
    "bgpd runs with the default local preference."
    out = router.vtysh_cmd("show bgp state-text")
    return preference_line(preference) in [line.strip() for line in out.splitlines()]


def zebra_runs(router, vrf):
    """zebra runs the l3vpn apply-order with VRF vrf: oper-vrf comes from
    zebra's applied services only (the operational datastore, without the
    configuration mgmtd holds)."""
    out = router.vtysh_cmd("show mgmt get-data %s json" % SERVICES)
    l3vpns = json.loads(out).get(SERVICES_MODULE, {}).get("l3vpn", [])
    return any(e.get("name") == L3VPN and e.get("oper-vrf") == vrf for e in l3vpns)


def runs(router, preference, vrf):
    "A check for wait(): bgpd and zebra run with the values."
    got = (bgpd_runs(router, preference), zebra_runs(router, vrf))
    if got == (True, True):
        return None
    return "bgpd with %s: %s, zebra with %r: %s" % (
        preference,
        got[0],
        vrf,
        got[1],
    )


def seed(router, preference, vrf):
    "The values every case starts from, at both daemons."
    edit_ok(router, *bgp_edit(preference))
    edit_ok(router, *zebra_edit(vrf))
    assert runs(router, preference, vrf) is None


def hold_state(router, daemon):
    """The hold and the kept apply of daemon's hook (apply-state
    also names the last transaction applied, appliedTxnId)."""
    state = apply_state(router, daemon)
    return {key: state[key] for key in ("hold", "held", "heldTxnId") if key in state}


def no_hold(router):
    "Neither daemon holds or keeps an apply."
    for daemon in ("bgpd", "zebra"):
        state = hold_state(router, daemon)
        assert state == {"hold": False, "held": False}, "%s: %s" % (daemon, state)


@pytest.mark.parametrize(
    "first,held_daemon",
    [("bgpd", "zebra"), ("zebra", "bgpd")],
    ids=["bgpd-first", "zebra-first"],
)
def test_one_commit_applied_in_the_order_chosen(tgen, first, held_daemon):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    old = (110, "old-" + first)
    new = (120, "new-" + first)
    seed(r1, *old)
    no_hold(r1)

    def applied(daemon, values):
        if daemon == "bgpd":
            return bgpd_runs(r1, values[0])
        return zebra_runs(r1, values[1])

    with deliver(
        r1, (first, held_daemon), [bgp_edit(new[0]), zebra_edit(new[1])]
    ) as release:
        wait(
            lambda: None if applied(first, new) else "not applied",
            "%s did not apply the commit first" % first,
        )
        assert applied(held_daemon, old), "%s applied the commit it holds" % held_daemon
        assert not applied(held_daemon, new), "%s runs the new value" % held_daemon
        state = apply_state(r1, held_daemon)
        assert state.get("hold") and state.get("held"), state
        # the commit is not answered while held_daemon keeps the apply
        release()
    # deliver() returned: the commit was answered after the release, and succeeded
    assert runs(r1, *new) is None, runs(r1, *new)
    no_hold(r1)


def test_a_hold_released_before_any_commit_holds_nothing(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    seed(r1, 130, "before")
    hook(r1, "zebra", HOLD)
    assert hold_state(r1, "zebra") == {"hold": True, "held": False}
    hook(r1, "zebra", RELEASE)
    no_hold(r1)
    edit_ok(r1, *bgp_edit(140))
    edit_ok(r1, *zebra_edit("after"))
    # edit_ok() returns with mgmtd's answer: both applied by then
    assert runs(r1, 140, "after") is None, runs(r1, 140, "after")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
