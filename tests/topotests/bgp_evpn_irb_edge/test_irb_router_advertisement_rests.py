#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Interface configuration that rests, and the warning of a router
advertisement that announces no default router.

Topology, fixtures and helpers: irb_router_advertisement_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    VPLS,
    bd,
    config,
    edit_ok,
    expect,
    set_leaf,
    set_setting,
)
from irb_ra_common import (
    Capture,
    check_ra_oper,
    check_routers,
    ra_oper,
)
from irb_router_advertisement_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_sending as setup_module,
    teardown_module,
    FAST,
    H1DEV,
    ROUTER,
    _tgen,
    apply,
    by_leaf,
    check_none_warning,
    none_logged,
    wait_sent,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


# runs on a classic bgpd, with the files under classic/
CLASSIC_BGPD = True


def test_interface_configuration_rests():
    """'ipv6 nd' settings on the device that sends for the IRB are not
    sent while the IRB has it, also not the final advertisement when they
    are switched off again. Without the IRB's router-advertisement the
    interface sends its own, and rests again when the IRB is back."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    own = "configure terminal\ninterface gw100v6 vrf t10\n"
    apply(tgen.gears["leaf2"], None)

    def leaf1_lifetimes(count=3):
        cap = Capture(leaf1, "leaf1-eth0", underlay=True)
        wait = ra_oper(leaf1, 100)
        if wait:
            wait_sent(leaf1, count)
        else:
            sent = lambda: int(
                leaf1.vtysh_cmd("show interface gw100v6 json", isjson=True)[
                    "gw100v6"
                ].get("ndRouterAdvertisementsSent", 0)
            )
            base = sent()
            expect(lambda: None if sent() >= base + count else sent(), count=60)
        ras, _ = cap.stop()
        return sorted({r["lifetime"] for r in by_leaf(ras, "leaf1")[1:]})

    config(
        leaf1,
        own + "no ipv6 nd suppress-ra\nipv6 nd ra-interval 3\nipv6 nd ra-lifetime 77\n",
    )
    assert leaf1_lifetimes() == [12]
    log = leaf1.run("cat %s/zebra.log" % leaf1.gearlogdir)
    assert 'the interface\'s own "ipv6 nd" configuration rests' in log

    # the interface's settings off and on again under the IRB: nothing of them is sent
    config(leaf1, own + "ipv6 nd suppress-ra\n")
    config(leaf1, own + "no ipv6 nd suppress-ra\n")
    assert leaf1_lifetimes() == [12]

    apply(leaf1, None)
    assert leaf1_lifetimes() == [77]
    apply(leaf1, dict(FAST))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    assert leaf1_lifetimes() == [12]

    config(
        leaf1,
        own + "ipv6 nd suppress-ra\nno ipv6 nd ra-lifetime\nno ipv6 nd ra-interval\n",
    )
    assert leaf1_lifetimes() == [12]
    apply(tgen.gears["leaf2"], dict(FAST))
    expect(check_routers, h1, H1DEV, ROUTER, count=40)


def test_send_none_warning():
    """evpn/arp-nd-community/send none in a domain of the bridge domain
    while its IRB announces a default router (router-lifetime unset or
    above 0) is accepted with the warning no-arp-nd-community in the IRB's
    router-advertisement state, and logged once when the case begins. The
    warning comes and goes with every way into and out of the case: none
    at the node, the domain or the bridge domain, a more specific level
    with another value, router-lifetime 0 and above 0, router-advertisement
    removed and added again. A change inside the case logs nothing more.
    Every commit is accepted (edit_ok)."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    send = "arp-nd-community/send"
    ra_xpath = VPLS.format(bd(100)) + "/irb/router-advertisement"
    apply(leaf2, dict(FAST))
    expect(check_ra_oper, leaf2, 100, "sending")
    base = none_logged(leaf2)

    steps = [
        # (what changes, warning on after it, case begins with it)
        (lambda: set_setting(leaf2, send, "none", "global"), True, True),
        (lambda: set_setting(leaf2, send, "always", "domain"), False, False),
        (lambda: set_setting(leaf2, send, "none", "bridge-domain", 100), True, True),
        (lambda: set_setting(leaf2, send, "none", "domain"), True, False),
        (
            lambda: set_setting(leaf2, send, "gateway-only", "bridge-domain", 100),
            False,
            False,
        ),
        (lambda: set_setting(leaf2, send, None, "bridge-domain", 100), True, True),
        (
            lambda: set_leaf(leaf2, 100, "irb/router-advertisement/router-lifetime", 0),
            False,
            False,
        ),
        (
            lambda: set_leaf(
                leaf2, 100, "irb/router-advertisement/router-lifetime", 100
            ),
            True,
            True,
        ),
        (lambda: edit_ok(leaf2, "remove", ra_xpath), False, False),
        (
            lambda: set_leaf(leaf2, 100, "irb/router-advertisement", dict(FAST)),
            True,
            True,
        ),
        (lambda: set_setting(leaf2, send, None, "domain"), True, False),
        (lambda: set_setting(leaf2, send, None, "global"), False, False),
        (lambda: set_setting(leaf2, send, "none", "domain"), True, True),
        (lambda: set_setting(leaf2, send, None, "domain"), False, False),
    ]
    logged = base
    for i, (change, on, begins) in enumerate(steps):
        change()
        expect(check_none_warning, leaf2, on, count=15)
        if begins:
            logged += 1
            expect(lambda: None if none_logged(leaf2) == logged else none_logged(leaf2))
        assert none_logged(leaf2) == logged, "step %d: %d log lines, expected %d" % (
            i,
            none_logged(leaf2),
            logged,
        )

    apply(leaf2, dict(FAST))
