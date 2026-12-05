#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A bgpd --model
makes, changes and removes the neighbors, interface neighbors and
peer-groups of a tenant through the code of the base instance's and the
views' neighbors, the instance as a parameter.

r1 runs bgpd --model with the base instance (AS 65001) and r2 (classic,
AS 65002) at 192.0.2.2 as its neighbor. The tenant RED has no AS of its
own (the base instance's: the CEs talk to AS 65001). r3 (classic, AS
65003) is RED's neighbor at 192.0.2.2 as well, behind r1-eth1 in the VRF
red; r4 (classic, AS 65004) is RED's interface neighbor on r1-eth2
(tenant_neighbor_lib).

- RED made before its VRF, the VRF made: no listener while RED has no
  neighbor. r3 as RED's neighbor opens the listener of red, talks to AS
  65001 and RED takes r3's route into red (BGP and zebra), the base
  instance has none of it. The base instance's neighbor at the same
  address stays Established beside it: each VRF has its own addresses.
- r4 as RED's interface neighbor: r3 has r4's route and r4 r3's, each
  through AS 65001. The same interface as an interface neighbor of the
  base instance is refused.
- RED's neighbor-defaults admin-state disable, enable, unset; RED's
  peer-group G disables with a text, r3 joins it, r3's override enables,
  the override goes, G enables, G's admin-state goes: each CE is told
  once where its session goes, the other CE and r2 are not touched.
- The VRF goes: the sessions go (at r1 at once; r3 and r4 by their hold
  timers, nothing can tell them: tenant_neighbor_lib.lost_with_the_vrf()),
  RED keeps its neighbors, r1 shows the
  interface neighbor's interface as not in the VRF; the VRF made again:
  the sessions come back and the listener with them.
- The last neighbor removed closes the listener, the neighbors made
  again open it.
- RED removed with its neighbors in one commit, r3 and r4 offering no
  graceful restart: each is told once, r1's log shows one NOTIFICATION
  sent to r3, the listener goes, r2 is not touched.
- RED with its neighbors after a restart of bgpd and a cold start of r1.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config, config_loads_ok, edit_ok, edit_refused
from tenant_lib import (
    BGP,
    UNLINKED,
    backend,
    cold_start,
    established,
    instance_is,
    linked,
    restart_bgpd,
    same_session,
    session,
    wait_for,
)
from tenant_neighbor_lib import (
    ADMIN_SHUTDOWN,
    BASE_AS,
    CE,
    DECONFIGURED,
    NET3,
    NET4,
    R1,
    R4_IF,
    RED_IF,
    away,
    back_up,
    ce3,
    ce4,
    commit_base,
    commit_red,
    delete_red,
    has_route,
    in_rib,
    listens,
    log_length,
    log_since,
    lost_with_the_vrf,
    make_red,
    not_established,
    notifications_sent,
    red_path,
    route_via,
    shut_down_with,
    start,
    talks_to,
    told,
    vrf_established,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the text of bgpd/bgp_model.h (BGP_MODEL_SHARED_INTERFACE) with its front
SHARED_IFACE = (
    "interface-neighbor r1-eth2 is in the base instance and in l3vpn RED: an "
    "interface is in one VRF at a time, so it is the interface neighbor of one "
    "instance at most"
)

# r2's session to the base instance before the tenant (test_the_base_session_comes_up())
BEFORE = {}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 to r2 on s1, to r3 on s2, to r4 on s3."
    tgen = start(request, {"s1": ("r1", "r2"), "s2": ("r1", "r3"), "s3": ("r1", "r4")})
    yield tgen
    tgen.stop_topology()


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_base_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit_base(r1)
    wait_for(established(r2, R1), "r2 never reached r1")
    BEFORE.update(session(r2, R1))


def test_a_tenant_without_neighbors_has_no_listener(tgen):
    """RED made before its VRF waits unlinked; the VRF made, RED links and
    still has no listener: it has no neighbor."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit_red(r1)
    wait_for(instance_is(r1, "red", {"vrfId": UNLINKED}), "RED waits for red")
    make_red(r1)
    wait_for(
        instance_is(r1, "red", linked(r1, "red", **{"as": BASE_AS})),
        "RED did not link to red",
    )
    wait_for(listens(r1, "red", False), "RED listens without a neighbor")


def test_a_neighbor_of_the_tenant(tgen):
    """r3 as RED's neighbor: the listener of red opens, r3 talks to the
    base instance's AS, its route is in red and nowhere else."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    commit_red(r1, neighbor=[ce3()])
    wait_for(listens(r1, "red"), "RED's neighbor opened no listener")
    wait_for(talks_to(r3, R1, BASE_AS), "r3 does not talk to RED", count=90)
    wait_for(has_route(r1, NET3, vrf="red"), "red lacks r3's route")
    wait_for(in_rib(r1, NET3, "red"), "zebra's red lacks r3's route")
    wait_for(has_route(r1, NET3, present=False), "the base instance has r3's route")
    wait_for(has_route(r2, NET3, present=False), "r2 has r3's route")
    wait_for(same_session(r2, R1, BEFORE), "RED's neighbor touched r2's session")


def test_one_address_in_the_base_instance_and_the_tenant(tgen):
    """192.0.2.2 is r2 in the default VRF and r3 in red: r1 runs both
    sessions (the rule of one address per instance is the default VRF's)."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_for(established(r1, CE), "r1's base session to 192.0.2.2 is down")
    wait_for(vrf_established(r1, CE), "r1's red session to 192.0.2.2 is down")


def test_an_interface_neighbor_of_the_tenant(tgen):
    """r4 on r1-eth2 in red: r3 and r4 each get the other's route through
    AS 65001, and r1 shows no interface of r4's neighbor as away."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3, r4 = tgen.gears["r1"], tgen.gears["r3"], tgen.gears["r4"]
    before3 = session(r3, R1)
    commit_red(r1, **{"interface-neighbor": [ce4()]})
    wait_for(talks_to(r4, R4_IF, BASE_AS), "r4 does not talk to RED", count=90)
    wait_for(has_route(r1, NET4, vrf="red"), "red lacks r4's route")
    wait_for(route_via(r3, NET4, "%s 65004" % BASE_AS), "r3 lacks r4's route")
    wait_for(route_via(r4, NET3, "%s 65003" % BASE_AS), "r4 lacks r3's route")
    wait_for(away(r1, RED_IF, {}), "r1 shows r1-eth2 as away")
    wait_for(same_session(r3, R1, before3), "r4's neighbor touched r3's session")


def test_one_interface_in_two_instances_is_refused(tgen):
    "r1-eth2 as an interface neighbor of the base instance as well: refused."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r4 = tgen.gears["r1"], tgen.gears["r4"]
    before4 = session(r4, R4_IF)
    edit_refused(
        r1,
        "merge",
        BGP,
        {"frr-bgp:bgp": {"interface-neighbor": [ce4()]}},
        SHARED_IFACE,
        BGP,
        unchanged=same_session(r4, R4_IF, before4),
    )


def test_the_neighbor_defaults_of_the_tenant(tgen):
    """admin-state of RED's neighbor-defaults: disable tells r3 and r4
    once, enable brings both back, unset touches neither; r2 stays."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3, r4 = (tgen.gears[name] for name in ("r1", "r2", "r3", "r4"))
    before3, before4 = session(r3, R1), session(r4, R4_IF)
    commit_red(r1, **{"neighbor-defaults": {"admin-state": "disable"}})
    wait_for(shut_down_with(r3, R1, before3, None), "r3 was not told once")
    wait_for(shut_down_with(r4, R4_IF, before4, None), "r4 was not told once")
    before3, before4 = session(r3, R1), session(r4, R4_IF)
    commit_red(r1, **{"neighbor-defaults": {"admin-state": "enable"}})
    wait_for(back_up(r3, R1, before3), "r3 did not come back", count=90)
    wait_for(back_up(r4, R4_IF, before4), "r4 did not come back", count=90)
    before3, before4 = session(r3, R1), session(r4, R4_IF)
    edit_ok(r1, "remove", red_path("/neighbor-defaults/admin-state"))
    wait_for(same_session(r3, R1, before3), "the unset default touched r3")
    wait_for(same_session(r4, R4_IF, before4), "the unset default touched r4")
    wait_for(same_session(r2, R1, BEFORE), "RED's defaults touched r2's session")


def test_a_group_of_the_tenant_and_an_override(tgen):
    """G of RED disables with a text, r3 joins it; r3 enables itself,
    then the override goes; G enables, then its admin-state goes. r4 is
    in no group and stays."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3, r4 = tgen.gears["r1"], tgen.gears["r3"], tgen.gears["r4"]
    member = red_path("/neighbor[address='%s']" % CE)
    before3, before4 = session(r3, R1), session(r4, R4_IF)
    commit_red(
        r1,
        **{
            "peer-group": [
                {
                    "name": "G",
                    "remote-as": "external",
                    "admin-state": "disable",
                    "shutdown-message": "red group",
                }
            ],
            "neighbor": [{"address": CE, "peer-group": "G"}],
        }
    )
    wait_for(shut_down_with(r3, R1, before3, "red group"), "r3 was not told G's")
    before3 = session(r3, R1)
    commit_red(r1, neighbor=[{"address": CE, "admin-state": "enable"}])
    wait_for(back_up(r3, R1, before3), "the override did not bring r3 up", count=90)
    before3 = session(r3, R1)
    edit_ok(r1, "remove", member + "/admin-state")
    wait_for(shut_down_with(r3, R1, before3, "red group"), "G's did not come back")
    before3 = session(r3, R1)
    commit_red(r1, **{"peer-group": [{"name": "G", "admin-state": "enable"}]})
    wait_for(back_up(r3, R1, before3), "G enabled did not bring r3 up", count=90)
    before3 = session(r3, R1)
    edit_ok(r1, "remove", red_path("/peer-group[name='G']/admin-state"))
    wait_for(same_session(r3, R1, before3), "G's admin-state unset touched r3")
    wait_for(same_session(r4, R4_IF, before4), "RED's group touched r4's session")


def test_the_vrf_goes_and_comes_back(tgen):
    """The VRF red deleted: r3 and r4 lose their sessions, RED runs on
    unlinked with its neighbors, its listener goes, and r1 shows r1-eth2
    as not in red. red made again: both sessions and the listener come
    back, with the routes."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3, r4 = (tgen.gears[name] for name in ("r1", "r2", "r3", "r4"))
    before3, before4 = session(r3, R1), session(r4, R4_IF)
    delete_red(r1)
    # r1 takes the sessions down at once, the CEs by their hold timers
    wait_for(vrf_established(r1, CE, up=False), "r1 kept RED's session to r3")
    wait_for(vrf_established(r1, RED_IF, up=False), "r1 kept RED's session to r4")
    lost_with_the_vrf(r3, R1, "r3 kept its session")
    lost_with_the_vrf(r4, R4_IF, "r4 kept its session")
    wait_for(instance_is(r1, "red", {"vrfId": UNLINKED}), "RED kept its link")
    wait_for(listens(r1, "red", False), "RED kept its listener without red")
    wait_for(away(r1, RED_IF, {"interface": RED_IF}), "r1-eth2 is not shown away")
    make_red(r1)
    wait_for(back_up(r3, R1, before3), "r3 did not come back", count=90)
    wait_for(back_up(r4, R4_IF, before4), "r4 did not come back", count=90)
    wait_for(listens(r1, "red"), "red made again without RED's listener")
    wait_for(away(r1, RED_IF, {}), "r1 still shows r1-eth2 as away")
    wait_for(route_via(r3, NET4, "%s 65004" % BASE_AS), "r3 lacks r4's route")
    wait_for(route_via(r4, NET3, "%s 65003" % BASE_AS), "r4 lacks r3's route")
    wait_for(same_session(r2, R1, BEFORE), "red's end touched r2's session")


def test_the_last_neighbor_closes_the_listener(tgen):
    """r3's neighbor removed: r3 is told, the listener stays for r4; r4's
    removed: the listener goes. Both made again in one commit: the
    listener and both sessions come back."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3, r4 = tgen.gears["r1"], tgen.gears["r3"], tgen.gears["r4"]
    before3, before4 = session(r3, R1), session(r4, R4_IF)
    edit_ok(r1, "remove", red_path("/neighbor[address='%s']" % CE))
    wait_for(told(r3, R1, before3, DECONFIGURED), "r3 was not told the removal")
    wait_for(listens(r1, "red"), "the listener went with a neighbor left")
    edit_ok(r1, "remove", red_path("/interface-neighbor[interface='%s']" % RED_IF))
    wait_for(told(r4, R4_IF, before4, DECONFIGURED), "r4 was not told the removal")
    wait_for(listens(r1, "red", False), "the last neighbor left the listener")
    before3, before4 = session(r3, R1), session(r4, R4_IF)
    commit_red(r1, neighbor=[ce3()], **{"interface-neighbor": [ce4()]})
    wait_for(listens(r1, "red"), "RED's neighbors opened no listener")
    wait_for(back_up(r3, R1, before3), "r3 did not come back", count=90)
    wait_for(back_up(r4, R4_IF, before4), "r4 did not come back", count=90)


def test_the_tenant_removed_with_its_neighbors(tgen):
    """r3 and r4 offer no graceful restart to RED first (a neighbor that
    exchanged it is told nothing at the end of its instance, so that it
    keeps the routes as a helper). Then RED's BGP goes in one commit: each
    is told once, r1 sent r3 one NOTIFICATION, red has no listener and no
    instance, r2 is not touched."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3, r4 = (tgen.gears[name] for name in ("r1", "r2", "r3", "r4"))
    before3, before4 = session(r3, R1), session(r4, R4_IF)
    config(
        r3,
        "configure terminal\nrouter bgp 65003\n neighbor %s graceful-restart-disable\n"
        % R1,
    )
    config(
        r4,
        "configure terminal\nrouter bgp 65004\n neighbor %s graceful-restart-disable\n"
        % R4_IF,
    )
    wait_for(back_up(r3, R1, before3), "r3 did not come back", count=90)
    wait_for(back_up(r4, R4_IF, before4), "r4 did not come back", count=90)
    before3, before4 = session(r3, R1), session(r4, R4_IF)
    at = log_length(r1)
    edit_ok(r1, "remove", red_path())
    wait_for(told(r3, R1, before3, ADMIN_SHUTDOWN), "r3 was not told the end")
    wait_for(told(r4, R4_IF, before4, ADMIN_SHUTDOWN), "r4 was not told the end")
    wait_for(not_established(r3, R1), "r3's session stayed")
    wait_for(not_established(r4, R4_IF), "r4's session stayed")
    wait_for(instance_is(r1, "red", None), "RED's instance stayed")
    wait_for(listens(r1, "red", False), "RED's listener stayed")
    sent = notifications_sent(log_since(r1, at), CE)
    assert len(sent) == 1, "r1 sent 192.0.2.2 %s NOTIFICATIONs: %s" % (len(sent), sent)
    wait_for(same_session(r2, R1, BEFORE), "RED's end touched r2's session")


def ces_up(r1, r3, r4):
    "A check: r3 and r4 talk to RED, which has both their routes."
    checks = (
        talks_to(r3, R1, BASE_AS),
        talks_to(r4, R4_IF, BASE_AS),
        has_route(r1, NET3, vrf="red"),
        has_route(r1, NET4, vrf="red"),
    )

    def check():
        for one in checks:
            result = one()
            if result:
                return result
        return None

    return check


def test_the_tenant_and_its_neighbors_after_a_restart_and_a_cold_start(tgen):
    """RED with r3 and r4 again: a restart of r1's bgpd and a cold start of
    r1 bring both sessions back with their routes."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3, r4 = (tgen.gears[name] for name in ("r1", "r2", "r3", "r4"))
    commit_red(r1, neighbor=[ce3()], **{"interface-neighbor": [ce4()]})
    wait_for(ces_up(r1, r3, r4), "RED's neighbors made again", count=90)
    peers = ((r2, R1), (r3, R1), (r4, R4_IF))
    restart_bgpd(r1, peers=peers)
    wait_for(ces_up(r1, r3, r4), "RED's neighbors after a restart of bgpd", count=90)
    cold_start(
        r1, ces_up(r1, r3, r4), "RED's neighbors after a cold start", peers=peers
    )
    wait_for(established(r2, R1), "r2 did not come back after the cold start")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
