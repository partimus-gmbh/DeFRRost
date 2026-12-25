#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Nothing of a tenant's BGP and no labeled unicast
of a view is accepted and ignored.

- The BGP of a tenant (/frr-services:services/l3vpn/frr-bgp:bgp): bgpd builds
  its instance leaves (bgp_model_vpn/). What it does
  not build yet is refused by the path of the node (bgpd/bgp_model_rules.c,
  which mgmtd compiles): of the vpn-leaking of a family its
  SID and route-maps, and every SRv6 node (srv6, best-path
  prefer-mpls-over-srv6, a neighbor's encapsulation). It builds the neighbors and the rest of the
  families;
  labeled unicast of a tenant's neighbor or neighbor-defaults is refused
  as not of the family.
- An l3vpn without BGP is taken: bgpd runs no instance for it. The name
  base is one like any other.
- Labeled unicast is a family of l3vpn default alone: a
  network of a view there, a view's neighbor and its neighbor-defaults
  there, and a network of a tenant there are refused as not of the family.

Each refused commit leaves running and candidate as they were, with bgpd
running also what bgpd holds (show bgp state-text), and the session of r2
(AS 65002) to r1's BGP of l3vpn default stays the one from before. mgmtd
refuses the same commits with bgpd stopped, from the same code; bgpd
started again takes mgmtd's running in full.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config_loads_ok, datastore, edit_ok, edit_refused
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1 = "192.0.2.1"
SERVICES = "/frr-services:services"
# The instance of the default VRF, and the top that holds the views.
BASE = SERVICES + "/l3vpn[name='default']/frr-bgp:bgp"
TOP = "/frr-bgp:bgp"

# The texts of bgpd/bgp_model.h, behind the path of the node and ": ".
NOT_BUILT = "this setting is not built yet in bgpd, remove it from the configuration"
NOT_OF_FAMILY = (
    "bgpd has no such setting in this address family of this instance, "
    "remove it from the configuration"
)

# mgmtd's warning on a refused initial transfer (mgmtd/mgmt_txn_cfg.c)
INIT_FAILED = "Initial config of 'bgpd' failed"

# r1's BGP of l3vpn default with r2 as neighbor, tried every second.
INSTANCE = {
    "autonomous-system": 65001,
    "ebgp-requires-policy": False,
    "send-hard-reset-on-administrative-reset": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [{"address": "192.0.2.2", "remote-as": 65002}],
}

TENANT = SERVICES + "/l3vpn[name='red']/frr-bgp:bgp/"
IN_VIEW = "view v1: /frr-bgp:bgp/view[name='v1']/"
PREFIX = "192.0.2.0/24"

# r2's session to r1 before the refusals (session())
BEFORE = {}


def tenant(data):
    "The merge of the l3vpn red with data as its BGP."
    return {"frr-services:services": {"l3vpn": [{"name": "red", "frr-bgp:bgp": data}]}}


def view(data):
    "The merge of the view v1 with AS 65010 and data."
    entry = {"name": "v1", "autonomous-system": 65010}
    entry.update(data)
    return {"frr-bgp:bgp": {"view": [entry]}}


def labeled(data, family="ipv4-labeled-unicast"):
    "Families with data in a labeled unicast family."
    return {"address-family": {family: data}}


# The root of the merge, its data, the text of the refusal, an id.
CASES = [
    # a tenant's neighbors are built, labeled unicast stays refused
    (
        SERVICES,
        tenant(
            {
                "neighbor": [
                    dict(
                        {"address": "192.0.2.9", "remote-as": 65009},
                        **labeled({"admin-state": "enable"})
                    )
                ]
            }
        ),
        TENANT
        + "neighbor[address='192.0.2.9']/address-family/ipv4-labeled-unicast"
        + "/admin-state: "
        + NOT_OF_FAMILY,
        "tenant-neighbor-labeled",
    ),
    (
        SERVICES,
        tenant(
            {
                "neighbor-defaults": labeled(
                    {"admin-state": "enable"}, "ipv6-labeled-unicast"
                )
            }
        ),
        TENANT
        + "neighbor-defaults/address-family/ipv6-labeled-unicast/admin-state: "
        + NOT_OF_FAMILY,
        "tenant-neighbor-defaults-labeled",
    ),
    (
        # a tenant's leaking is built, its SID is not
        SERVICES,
        tenant(
            {
                "address-family": {
                    "ipv4-unicast": {"vpn-leaking": {"export-srv6-sid": "auto"}}
                }
            }
        ),
        TENANT
        + "address-family/ipv4-unicast/vpn-leaking/export-srv6-sid: "
        + NOT_BUILT,
        "tenant-vpn-leaking",
    ),
    # bgpd builds no SRv6, a value written as its default counts too
    (
        SERVICES,
        tenant({"srv6": {"locator": "loc1"}}),
        TENANT + "srv6/locator: " + NOT_BUILT,
        "tenant-srv6-locator",
    ),
    (
        SERVICES,
        tenant({"srv6": {"srv6-only": True}}),
        TENANT + "srv6/srv6-only: " + NOT_BUILT,
        "tenant-srv6-only",
    ),
    (
        SERVICES,
        tenant({"srv6": {"vpn-sid": 7}}),
        TENANT + "srv6/vpn-sid: " + NOT_BUILT,
        "tenant-srv6-vpn-sid",
    ),
    (
        SERVICES,
        tenant({"srv6": {"encapsulation-behavior": "h-encaps"}}),
        TENANT + "srv6/encapsulation-behavior: " + NOT_BUILT,
        "tenant-srv6-encapsulation-behavior",
    ),
    (
        SERVICES,
        tenant({"best-path": {"prefer-mpls-over-srv6": True}}),
        TENANT + "best-path/prefer-mpls-over-srv6: " + NOT_BUILT,
        "tenant-prefer-mpls-over-srv6",
    ),
    (
        SERVICES,
        tenant(
            {
                "neighbor": [
                    {
                        "address": "192.0.2.9",
                        "remote-as": 65009,
                        "address-family": {"ipv6-unicast": {"encapsulation": "srv6"}},
                    }
                ]
            }
        ),
        TENANT
        + "neighbor[address='192.0.2.9']/address-family/ipv6-unicast"
        + "/encapsulation: "
        + NOT_BUILT,
        "tenant-neighbor-encapsulation",
    ),
    (
        SERVICES,
        tenant(labeled({"network": [{"prefix": PREFIX}]})),
        TENANT
        + "address-family/ipv4-labeled-unicast/network[prefix='%s']: " % PREFIX
        + NOT_OF_FAMILY,
        "tenant-labeled-network",
    ),
    (
        TOP,
        view(labeled({"network": [{"prefix": PREFIX}]})),
        IN_VIEW
        + "address-family/ipv4-labeled-unicast/network[prefix='%s']: " % PREFIX
        + NOT_OF_FAMILY,
        "view-labeled-network",
    ),
    (
        TOP,
        view(
            {
                "neighbor": [
                    dict(
                        {"address": "192.0.2.9", "remote-as": 65009},
                        **labeled({"admin-state": "enable"})
                    )
                ]
            }
        ),
        IN_VIEW
        + "neighbor[address='192.0.2.9']/address-family/ipv4-labeled-unicast"
        + "/admin-state: "
        + NOT_OF_FAMILY,
        "view-neighbor-labeled",
    ),
    (
        TOP,
        view(
            {
                "neighbor-defaults": labeled(
                    {"admin-state": "enable"}, "ipv6-labeled-unicast"
                )
            }
        ),
        IN_VIEW
        + "neighbor-defaults/address-family/ipv6-labeled-unicast/admin-state: "
        + NOT_OF_FAMILY,
        "view-neighbor-defaults-labeled",
    ),
]
IDS = [case[3] for case in CASES]
REFUSED = [case[:3] for case in CASES]


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 with bgpd --model, on one switch."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def wait_for(check, what, count=60, wait=1):
    """Run check until it answers None, at most count times wait seconds
    apart (topotest.run_and_expect()). Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def backend(router, present=True):
    "A check: bgpd is (present) or is not a backend of router's mgmtd."

    def check():
        out = router.vtysh_cmd("show mgmt backend-adapter all")
        if ("bgpd" in out) == present:
            return None
        return "bgpd %s a backend of mgmtd: %s" % (
            "is not" if present else "is still",
            out,
        )

    return check


def neighbor(router, address):
    "bgpd's answer about one neighbor (show bgp neighbors X json), {} if none."
    reply = json.loads(router.vtysh_cmd("show bgp neighbors %s json" % address))
    return reply.get(address, {})


def session(router, address):
    """What tells one session from the next at router: its NOTIFICATIONs
    received and its count of established sessions."""
    got = neighbor(router, address)
    return {
        "notes": got.get("messageStats", {}).get("notificationsRecv", 0),
        "connections": got.get("connectionsEstablished", 0),
    }


def established(router, address):
    "A check: router's session to address is Established."

    def check():
        got = neighbor(router, address).get("bgpState")
        if got == "Established":
            return None
        return "%s: the session to %s is %s" % (router.name, address, got)

    return check


def same_session(router, address, before):
    """A check: the session of before (session()) is still the one at
    router, Established, with no NOTIFICATION more."""

    def check():
        if neighbor(router, address).get("bgpState") != "Established":
            return "%s: the session to %s is down" % (router.name, address)
        now = session(router, address)
        if now != before:
            return "%s: the session to %s was replaced: %s -> %s" % (
                router.name,
                address,
                before,
                now,
            )
        return None

    return check


def state_text(router):
    "What r1's bgpd runs with (show bgp state-text)."
    return router.vtysh_cmd("show bgp state-text")


def state_unchanged(router, before):
    """A check for edit_refused(): bgpd's state text is before. It asserts
    by itself."""

    def check():
        after = state_text(router)
        assert after == before, "bgpd's state changed: %s -> %s" % (before, after)

    return check


def no_tenant_instance(router):
    "A check: bgpd runs no instance of the VRF red (its state text has none)."

    def check():
        text = state_text(router)
        if "vrf red" in text:
            return "bgpd runs an instance for red: %s" % text
        return None

    return check


def l3vpn_names(router):
    "The names of the l3vpn entries of r1's running configuration."
    tree = datastore(router, "running", SERVICES)
    return sorted(
        entry["name"]
        for entry in tree.get("frr-services:services", {}).get("l3vpn", [])
    )


def mgmtd_log(router):
    return router.run("cat %s/mgmtd.log" % router.gearlogdir)


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    edit_ok(
        r2,
        "merge",
        BASE,
        {
            "frr-bgp:bgp": {
                "autonomous-system": 65002,
                "ebgp-requires-policy": False,
                "neighbor": [
                    {
                        "address": R1,
                        "remote-as": 65001,
                        "timers": {"connect-retry": 1},
                    }
                ],
            }
        },
    )
    edit_ok(r1, "merge", BASE, {"frr-bgp:bgp": INSTANCE})
    wait_for(established(r2, R1), "r2 never reached r1")
    BEFORE.update(session(r2, R1))


def test_an_l3vpn_without_bgp_is_taken(tgen):
    """An l3vpn with no BGP of its own is taken (its BGP node holds the
    defaults only), and bgpd runs no instance for it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1, "merge", SERVICES, {"frr-services:services": {"l3vpn": [{"name": "red"}]}}
    )
    assert l3vpn_names(r1) == ["default", "red"], l3vpn_names(r1)
    wait_for(no_tenant_instance(r1), "the l3vpn made a BGP instance")


def test_an_l3vpn_named_base_is_taken(tgen):
    """The name base names no instance: an l3vpn of that name is taken as
    any other, and goes again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1, "merge", SERVICES, {"frr-services:services": {"l3vpn": [{"name": "base"}]}}
    )
    assert l3vpn_names(r1) == ["base", "default", "red"], l3vpn_names(r1)
    edit_ok(r1, "remove", SERVICES + "/l3vpn[name='base']")
    assert l3vpn_names(r1) == ["default", "red"], l3vpn_names(r1)


@pytest.mark.parametrize("root,data,message", REFUSED, ids=IDS)
def test_refused_with_bgpd(tgen, root, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" in r1.vtysh_cmd("show mgmt backend-adapter all")
    edit_refused(
        r1,
        "merge",
        root,
        data,
        message,
        root,
        unchanged=state_unchanged(r1, state_text(r1)),
    )


def test_the_refusals_left_the_session(tgen):
    "r2's session is the one from before the l3vpn and the refusals."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    assert BEFORE, "no session to compare with"
    wait_for(same_session(r2, R1, BEFORE), "a commit touched r2's session")


def test_bgpd_stops(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")


@pytest.mark.parametrize("root,data,message", REFUSED, ids=IDS)
def test_refused_while_bgpd_is_away(tgen, root, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" not in r1.vtysh_cmd("show mgmt backend-adapter all")
    edit_refused(r1, "merge", root, data, message, root)


def test_bgpd_takes_the_configuration_at_its_start(tgen):
    """What mgmtd holds after the refusals is what a new bgpd takes in
    full: the session to r2, and no instance for the l3vpn."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = len(mgmtd_log(r1))
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_for(established(r2, R1), "r2 never reached r1 again")
    wait_for(no_tenant_instance(r1), "bgpd made a BGP instance for the l3vpn")
    failed = [
        line for line in mgmtd_log(r1)[before:].splitlines() if INIT_FAILED in line
    ]
    assert failed == [], failed


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
