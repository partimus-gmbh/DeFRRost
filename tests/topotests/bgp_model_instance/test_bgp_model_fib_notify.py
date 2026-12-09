#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Zebra's route notifications to bgpd end with the last instance that wants
them.

advertise-after-fib-install (classic: bgp suppress-fib-pending) asks zebra
to tell bgpd the fate of its routes. An instance that is deleted while the
setting is on no longer wants that. r1 deletes its instance through the
model, r2 through the classic `no router bgp`.
"""

import json

import pytest
from lib.mgmt_edit import config, edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: r2's classic no router bgp and bgp suppress-fib-pending"
    ),
]

# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config(extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def local_as(router):
    "The AS of the base instance of router, None when it has none."
    try:
        return json.loads(router.vtysh_cmd("show ip bgp json")).get("localAS")
    except ValueError:
        return None


@retry(retry_timeout=30)
def wait_local_as(router, want):
    got = local_as(router)
    return None if got == want else "AS %s where %s was due" % (got, want)


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def notified(router):
    """Whether zebra tells a bgp client of its routes' fate
    (routeOwnerNotification of "show zebra client json", zebra/zserv.c)."""
    clients = json.loads(router.vtysh_cmd("show zebra client json")).get("bgp", [])
    return any(client.get("routeOwnerNotification") for client in clients)


@retry(retry_timeout=30)
def wait_notified(router, want):
    got = notified(router)
    return None if got == want else "notification %s where %s was due" % (got, want)


def test_the_model_ends_the_notification_with_the_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    assert wait_notified(r1, False) is None

    edit_ok(
        r1,
        "merge",
        BGP,
        {MODULE: {"autonomous-system": 65001, "advertise-after-fib-install": True}},
    )
    assert wait_local_as(r1, 65001) is None
    assert wait_notified(r1, True) is None

    # the instance goes while the setting is on: its BGP goes whole, an
    # instance that writes a leaf needs its AS
    edit_ok(r1, "delete", BGP)
    assert wait_local_as(r1, None) is None
    assert wait_notified(r1, False) is None

    # made again and switched off: the gone instance holds no part of it
    edit_ok(
        r1,
        "merge",
        BGP,
        {MODULE: {"autonomous-system": 65001, "advertise-after-fib-install": True}},
    )
    assert wait_local_as(r1, 65001) is None
    assert wait_notified(r1, True) is None
    edit_ok(r1, "delete", BGP + "/advertise-after-fib-install")
    assert wait_notified(r1, False) is None

    # the AS was its last leaf: the instance goes with it
    edit_ok(r1, "delete", BGP + "/autonomous-system")
    assert wait_local_as(r1, None) is None


def test_the_classic_commands_end_the_notification_with_the_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    assert wait_notified(r2, False) is None

    config(r2, "configure terminal\nrouter bgp 65020\n bgp suppress-fib-pending\n")
    assert wait_local_as(r2, 65020) is None
    assert wait_notified(r2, True) is None

    # the instance goes while the setting is on
    config(r2, "configure terminal\nno router bgp 65020\n")
    assert wait_local_as(r2, None) is None
    assert wait_notified(r2, False) is None

    # made again and switched off: the gone instance holds no part of it
    config(r2, "configure terminal\nrouter bgp 65020\n bgp suppress-fib-pending\n")
    assert wait_local_as(r2, 65020) is None
    assert wait_notified(r2, True) is None
    config(r2, "configure terminal\nrouter bgp 65020\n no bgp suppress-fib-pending\n")
    assert wait_notified(r2, False) is None

    config(r2, "configure terminal\nno router bgp 65020\n")
    assert wait_local_as(r2, None) is None
