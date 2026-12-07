#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

r"""
The versions of the IPv4 VPN RIB of r1 only grow, also across an RD whose
table is released with its last route and made again with the next one.

    r1 --- s1 --- r2
            \---- r3

r1 originates VPN networks under the RD 65000:1 and has the iBGP peers r2
and r3 with the same outbound policy, so they belong to one update group.
r3 starts shut down.

The network 10.1.2.0/24 comes and goes a few times under the RD, so its
changes are numbered; then the RD loses its last network and goes from
r1's VPN table, and the network 10.1.1.0/24 comes back under it.

- `show bgp ipv4 vpn version N` with N above every number given before the
  RD went shows the network that came back.
- r3, brought up then, walks the VPN table into a subgroup of its own. That
  subgroup and r2's have handled the same changes, hold the same routes and
  merge into one.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

RD = "65000:1"
BACK = "10.1.1.0/24"
FLAP = "10.1.2.0/24"
R2 = "192.168.1.2"
R3 = "192.168.1.3"


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for rname in ["r1", "r2", "r3"]:
        tgen.add_router(rname)
        switch.add_link(tgen.gears[rname])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def expect(check, what, count=60):
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def vpn_json(router, cmd="show bgp ipv4 vpn json"):
    """The JSON object of a show at router; None where the reply is no JSON
    object (no output, "% bgpd unavailable"): no answer is no empty table."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def vpn_rds(router, cmd="show bgp ipv4 vpn json"):
    """{RD: {prefix: paths}} of a VPN table show at router; None where bgpd
    did not answer with the table of its default instance. A table without
    any RD is the reply {} alone, which a hidden default instance answers as
    well: {} is an empty table only where `show bgp vrfs json` names the
    default instance."""
    out = vpn_json(router, cmd)
    if out is None:
        return None
    if out == {}:
        vrfs = (vpn_json(router, "show bgp vrfs json") or {}).get("vrfs")
        return {} if isinstance(vrfs, dict) and "default" in vrfs else None
    routes = out.get("routes")
    rds = routes.get("routeDistinguishers") if isinstance(routes, dict) else None
    return rds if isinstance(rds, dict) else None


def prefixes_under(rds, rd):
    "The prefixes under rd in rds (vpn_rds()), None where there was no answer."
    return None if rds is None else sorted(rds.get(rd, {}))


def check_prefixes(router, rd, want):
    "A check: router's VPN table holds exactly want under rd."
    got = prefixes_under(vpn_rds(router), rd)
    if got == sorted(want):
        return None
    return "{} holds {} under {}, not {}".format(router.name, got, rd, sorted(want))


def check_no_rd(router, rd):
    "A check: router answers with its VPN table and the table does not name rd."
    rds = vpn_rds(router)
    if rds is None:
        return "{} did not answer with its VPN table".format(router.name)
    return "{} names {}: {}".format(router.name, rd, rds[rd]) if rd in rds else None


def check_established(router, peer):
    out = router.vtysh_cmd("show bgp neighbors {} json".format(peer), isjson=True)
    state = out.get(peer, {}).get("bgpState")
    return (
        None
        if state == "Established"
        else "{} to {}: {}".format(router.name, peer, state)
    )


def network(r1, prefix, add):
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65000\naddress-family ipv4 vpn\n"
        "{}network {} rd {} label 100".format("" if add else "no ", prefix, RD)
    )


def subgroups(r1):
    """The subgroups of r1's IPv4 VPN update groups: the peers of each; None
    where bgpd did not answer."""
    out = vpn_json(r1, "show bgp ipv4 vpn update-groups json")
    if out is None:
        return None
    return [
        sorted(subgrp.get("peers", []))
        for updgrp in out.get("default", {}).values()
        for subgrp in updgrp.get("subGroup", [])
    ]


def check_one_subgroup(r1):
    "A check: r2 and r3 are the peers of one subgroup, and it is the only one."
    got = subgroups(r1)
    if got == [[R2, R3]]:
        return None
    return "r1's VPN subgroups: {}".format(got)


def test_converge():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    expect(functools.partial(check_established, r2, "192.168.1.1"), "no session")
    expect(functools.partial(check_prefixes, r2, RD, [BACK]), "r2 lacks the route")


def test_rd_made_again_numbers_on():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]

    for _ in range(3):
        network(r1, FLAP, True)
        expect(functools.partial(check_prefixes, r2, RD, [BACK, FLAP]), "flap in")
        network(r1, FLAP, False)
        expect(functools.partial(check_prefixes, r2, RD, [BACK]), "flap out")
    before = (vpn_json(r1) or {}).get("tableVersion")
    assert before, "r1 shows no table version"

    network(r1, BACK, False)
    expect(functools.partial(check_prefixes, r2, RD, []), "r2 keeps the route")
    expect(functools.partial(check_no_rd, r1, RD), "the RD stays at r1")

    network(r1, BACK, True)
    expect(functools.partial(check_prefixes, r2, RD, [BACK]), "the route came back")

    cmd = "show bgp ipv4 vpn version {} json".format(before + 1)
    got = prefixes_under(vpn_rds(r1, cmd), RD)
    assert got == [BACK], "`{}` shows {} under {}, not {}".format(cmd, got, RD, [BACK])

    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65000\nno neighbor {} shutdown".format(R3)
    )
    expect(functools.partial(check_established, r3, "192.168.1.1"), "no session r3")
    expect(functools.partial(check_prefixes, r3, RD, [BACK]), "r3 lacks the route")
    expect(functools.partial(check_one_subgroup, r1), "r2 and r3 apart")


def test_memory_leaks():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
