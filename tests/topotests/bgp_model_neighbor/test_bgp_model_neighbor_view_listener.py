#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The listening socket of the default VRF, which the BGP of l3vpn default
and the views of a model bgpd share. r1 (bgpd --model), and r2 (classic),
which peers with r1 only in the last case; r1's listener is read in the
kernel (ss -ltn, port 179): the IPv4 wildcard socket bound to no device,
which r1's IPv4 neighbors need. The default instance listens while it is
there; a view needs the socket while it has a neighbor whose AS is known.

- The view v1 alone, without the default instance: no listener.
- v1's first neighbor: the listener opens.
- A second view without a neighbor made and ended: the listener stays.
- The default instance made and ended while v1 has its neighbor: the
  listener stays.
- v1's last neighbor removed: the listener closes, v1 stays.
- A cold start of bgpd with v1 alone: no listener, as before the restart.
  With v1's neighbor again and a cold start: the listener is there.
- v1, which opened the listener, ends while v2 has r2 as a passive
  neighbor: r2's connection comes up in v2, through the socket v1 opened.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config_loads_ok, edit_ok
from neighbor_lib import (
    BGP,
    R1,
    R2,
    R3,
    backend,
    commit,
    loads_ok,
    start,
    wait_for,
)
from view_lib import NET2, classic_external, remove_view, talks_to, view

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R2_NEIGHBOR = {"address": R2, "remote-as": 65002}
R2_PATH = "/neighbor[address='%s']" % R2
# what r2 sees as r1's AS in v2
V2_AS = 65020
# the IPv4 wildcard listener of the default VRF (ss: no %device)
IPV4_ANY = "0.0.0.0:179"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def listeners(router):
    """The local addresses of the kernel's listening TCP sockets of router
    on port 179 (ss: State Recv-Q Send-Q Local Peer). A failed ss raises."""
    out = router.cmd_raises("ss -ltnH '( sport = :179 )'")
    return [line.split()[3] for line in out.splitlines() if line.strip()]


def listens(router, want=True):
    """A check: router has the IPv4 wildcard listener of the default VRF
    (want), or no socket on port 179 at all."""

    def check():
        got = listeners(router)
        if (IPV4_ANY in got) if want else not got:
            return None
        return "%s: %s on port 179: %s" % (
            router.name,
            "no listener" if want else "listening",
            got,
        )

    return check


def instances(router):
    """The names of the instances router's bgpd runs ("default": the BGP of
    l3vpn default), from show bgp view all summary json. Fails on an answer
    that is no JSON object."""
    out = router.vtysh_cmd("show bgp view all summary json")
    got = json.loads(out)
    assert isinstance(got, dict), "%s: not a JSON object: %s" % (router.name, out)
    return set(got)


def runs(router, name, want=True, beside="v1"):
    """A check: router's bgpd runs the instance name (want) or does not. It
    does not only where the show lists beside, an instance that stays, so
    that an answer without instances never reads as an ended one."""

    def check():
        got = instances(router)
        if not want and beside not in got:
            return "%s: the instances are %s, without %s" % (
                router.name,
                sorted(got),
                beside,
            )
        if (name in got) == want:
            return None
        return "%s: the instances are %s, %s %s" % (
            router.name,
            sorted(got),
            "without" if want else "with",
            name,
        )

    return check


def has_neighbor(router, address, name="v1"):
    "A check: router's view name has the neighbor address."

    def check():
        out = router.vtysh_cmd("show bgp view %s neighbors %s json" % (name, address))
        if address in json.loads(out or "{}"):
            return None
        return "%s: view %s has no neighbor %s: %s" % (router.name, name, address, out)

    return check


def cold_start(router):
    """Stop and start router's bgpd, which takes mgmtd's running at its
    start (no session to wait for: r1 has no peer)."""
    router.net.killRouterDaemons(["bgpd"])
    wait_for(backend(router, present=False), "bgpd did not stop")
    router.net.startRouterDaemons(["bgpd"])
    config_loads_ok(router)
    wait_for(backend(router), "bgpd did not come back")


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_a_view_alone_opens_no_listener(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, {"view": [view()]})
    wait_for(runs(r1, "v1"), "r1 does not run v1")
    # the instance opens its sockets when it is made, before it shows
    assert listens(r1, False)() is None, listens(r1, False)()


def test_the_view_s_first_neighbor_opens_the_listener(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, {"view": [view(neighbor=[R2_NEIGHBOR])]})
    wait_for(listens(r1), "v1's neighbor opened no listener")


def test_a_view_without_neighbor_ending_keeps_the_listener(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, {"view": [view(name="v2", asn=65020)]})
    wait_for(runs(r1, "v2"), "r1 does not run v2")
    remove_view(r1, name="v2")
    wait_for(runs(r1, "v2", False), "r1 still runs v2")
    # the end of the instance closes what it closes before it leaves the show
    assert listens(r1)() is None, listens(r1)()


def test_the_default_instance_ending_keeps_the_view_s_listener(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, {"autonomous-system": 65001})
    wait_for(runs(r1, "default"), "r1 does not run the default instance")
    edit_ok(r1, "delete", BGP + "/autonomous-system")
    wait_for(runs(r1, "default", False), "r1 still runs the default instance")
    assert listens(r1)() is None, listens(r1)()


def test_the_last_neighbor_gone_closes_the_listener(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    remove_view(r1, R2_PATH)
    wait_for(listens(r1, False), "the listener stays without a neighbor")
    assert runs(r1, "v1")() is None, runs(r1, "v1")()


def test_a_cold_start_with_a_view_alone_opens_no_listener(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    cold_start(r1)
    wait_for(runs(r1, "v1"), "r1 does not run v1 after the restart")
    assert listens(r1, False)() is None, listens(r1, False)()


def test_a_cold_start_with_the_view_s_neighbor_listens(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, {"view": [view(neighbor=[R2_NEIGHBOR])]})
    wait_for(listens(r1), "v1's neighbor opened no listener")
    cold_start(r1)
    wait_for(has_neighbor(r1, R2), "v1 has no neighbor after the restart")
    wait_for(listens(r1), "no listener after the restart")


def test_the_opener_ending_keeps_the_listener_for_another_view(tgen):
    """v1 has the listener open (its neighbor), v2 gets r2 as a passive
    neighbor, and v1 ends. r2 connects: r1 opens no connection to r2, so
    the session comes up only through the listener v1 opened."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(listens(r1), "v1's neighbor opened no listener")
    remove_view(r1, R2_PATH)
    commit(r1, {"view": [view(neighbor=[{"address": R3, "remote-as": 65003}])]})
    wait_for(listens(r1), "v1's other neighbor keeps no listener")
    passive = {"address": R2, "remote-as": 65002, "transport": {"passive-mode": True}}
    commit(r1, {"view": [view(name="v2", asn=V2_AS, neighbor=[passive])]})
    remove_view(r1)
    wait_for(runs(r1, "v1", False, beside="v2"), "r1 still runs v1")
    assert listens(r1)() is None, listens(r1)()
    classic_external(r2, 65002, NET2)
    wait_for(talks_to(r2, R1, V2_AS), "r2's connection did not come up in v2")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
