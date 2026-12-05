#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The values of the leaves that mgmtd refuses for an
interface neighbor of the model
(bgp_model_interface_neighbor_refused() and local_as_layers_validate(),
bgpd/bgp_model_rules.c), at the neighbor and through its peer-group G,
with bgpd running and with bgpd stopped, while r1's interface neighbor
r1-eth0 has a running session with r2 (classic):

- ttl-security-hops 2 (the peer is one hop away: at most 1);
- ebgp-multihop, connected-check false, transport/source-address,
  transport/source-interface, transport/bind-interface;
- capability/extended-next-hop false;
- a local-as option at the neighbor under G's as-number (an option is set
  only beside an as-number of its own layer).

Each refused commit leaves running and candidate as they were, what r1's
bgpd runs (show bgp state-text) and r2's session (no NOTIFICATION, no new
connection). A bgpd started after the refusals takes what mgmtd kept and
the session comes up again. ttl-security-hops 1 is taken
(test_bgp_model_neighbor_interface_transport).
"""

import os
import sys

import pytest
from lib.mgmt_edit import config_loads_ok, edit_refused

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import setters_refused, start_two_links, talks
from layers_lib import state_text
from neighbor_lib import (
    BGP,
    INSTANCE,
    MODULE,
    backend,
    classic,
    commit,
    loads_ok,
    session,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1_IF = "r1-eth0"
R2_IF = "r2-eth0"
LABEL = "interface-neighbor %s: " % R1_IF

# The texts of bgpd/bgp_model_rules.c.
ONE_HOP = "the peer at the other end of an interface is one hop away"
TTL_SECURITY = "ttl-security-hops 2: " + ONE_HOP + ", at most 1"
MULTIHOP = "ebgp-multihop: " + ONE_HOP
CONNECTED = (
    "connected-check false: the peer at the other end of an interface is "
    "directly connected"
)
SOURCE = "%s: the session of an interface neighbor uses the address of its interface"
BIND = (
    "transport/bind-interface: the session of an interface neighbor is bound to "
    "its interface"
)
ENHE = (
    "capability/extended-next-hop false: an interface neighbor carries IPv4 routes "
    "with an IPv6 next hop (RFC 8950)"
)
OPTIONS_ONLY = (
    "local-as: prepend-on-receive, prepend-instance-as-on-send and dual-as are "
    "set only beside as-number"
)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request)
    yield tgen
    tgen.stop_topology()


def own(**leaves):
    "r1's interface neighbor with leaves, as a list of the instance."
    entry = {"interface": R1_IF}
    entry.update(leaves)
    return {"interface-neighbor": [entry]}


def group(**leaves):
    "G with leaves, as a list of the instance."
    entry = {"name": "G"}
    entry.update(leaves)
    return {"peer-group": [entry]}


def unchanged(r1, r2):
    """A check for edit_refused(): what r1's bgpd runs and r2's session are
    as before. It asserts by itself."""
    text = state_text(r1)
    before = session(r2, R2_IF)

    def check():
        assert state_text(r1) == text, "r1's bgpd changed: %s" % state_text(r1)
        now = session(r2, R2_IF)
        assert now["notes"] == before["notes"], (before, now)
        assert now["connections"] == before["connections"], (before, now)

    return check


def with_group_as(**leaves):
    "G's local-as as-number 65100 and r1's interface neighbor with leaves."
    data = group(**{"local-as": {"as-number": 65100}})
    data.update(own(**leaves))
    return data


REFUSED = [
    (own(**{"ttl-security-hops": 2}), TTL_SECURITY),
    (group(**{"ttl-security-hops": 2}), TTL_SECURITY),
    (own(**{"ebgp-multihop": 2}), MULTIHOP),
    (group(**{"ebgp-multihop": 255}), MULTIHOP),
    (own(**{"connected-check": False}), CONNECTED),
    (group(**{"connected-check": False}), CONNECTED),
    (
        own(transport={"source-address": "10.0.0.0"}),
        SOURCE % "transport/source-address",
    ),
    (
        group(transport={"source-interface": "r1-eth1"}),
        SOURCE % "transport/source-interface",
    ),
    (own(transport={"bind-interface": R1_IF}), BIND),
    (group(transport={"bind-interface": R1_IF}), BIND),
    (own(capability={"extended-next-hop": False}), ENHE),
    (group(capability={"extended-next-hop": False}), ENHE),
    (with_group_as(**{"local-as": {"prepend-on-receive": False}}), OPTIONS_ONLY),
    (with_group_as(**{"local-as": {"dual-as": True}}), OPTIONS_ONLY),
]

IDS = [
    "ttl-security-hops-2",
    "ttl-security-hops-2-of-the-group",
    "ebgp-multihop",
    "ebgp-multihop-of-the-group",
    "connected-check-false",
    "connected-check-false-of-the-group",
    "source-address",
    "source-interface-of-the-group",
    "bind-interface",
    "bind-interface-of-the-group",
    "extended-next-hop-false",
    "extended-next-hop-false-of-the-group",
    "prepend-on-receive-under-the-group-s-as-number",
    "dual-as-under-the-group-s-as-number",
]


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s interface remote-as external\n"
        " neighbor %s timers connect 1\n" % (R2_IF, R2_IF),
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["peer-group"] = [{"name": "G", "remote-as": "external"}]
    tree["interface-neighbor"] = [{"interface": R1_IF, "peer-group": "G"}]
    commit(r1, tree)
    wait_for(talks(r2, R2_IF, True), "r2 never reached r1", count=90)


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_with_bgpd(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(talks(r2, R2_IF, True), "r2 is not up")
    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: data},
        LABEL + message,
        BGP,
        unchanged=unchanged(r1, r2),
    )


def test_bgpd_stops(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_while_bgpd_is_away(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(r1, "merge", BGP, {MODULE: data}, LABEL + message, BGP)


def test_bgpd_starts_with_what_mgmtd_kept(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_for(talks(r2, R2_IF, True), "r2 did not come back", count=150)


def test_no_setter_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    lines = setters_refused(tgen.gears["r1"])
    assert lines == [], lines
