#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A route reflected back with ACCEPT_OWN whose admission an edit
gives or takes.

r1 is a classic PE, r2 its route reflector. RED exports 10.10.1.0/24 with
RD 65001:1 and route-target 65001:101; r2 sends it back to r1 with
ACCEPT_OWN and the route-targets 65001:9 and 65001:201. BLUE imports
65001:201. No VRF exports 65001:9 at the start: S has the RD 65001:9 and no
route-target, so r1 refuses the reflected route ("originator is us"). r1
keeps r2's routes (soft reconfiguration inbound) and retains every VPN
route at the start.

Each state is observed where it shows: r1's VPN table (the path of r2),
BLUE's table, and zebra's BLUE table. A fresh session to r2 is the cold
start of the same configuration.

- The gain case: IMPV's `import vrf S` is the first
  import of S, which derives S's export route-target 65001:9 from its RD.
  Accept-own reads the export route-targets of the VRFs: the reflected
  route is admitted, as after a fresh session.
- Without retain-all, BLUE
  is the only importer of the reflected route. BLUE's import goes: the
  prune removes the reflected path from r1's VPN table, as receipt would
  refuse it, also after a fresh session. BLUE's import back: the route is
  admitted again.
"""

import os

import pytest
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="not converted to the model yet: accept_own_admission_frr.conf and the run-time text"
    ),
]

CWD = os.path.dirname(os.path.realpath(__file__))

RED_RD = "65001:1"
RED_NET = "10.10.1.0/24"
R2 = "10.0.12.2"


def build_topo(tgen):
    "r1-eth0 towards r2 (s1)"
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_switch("s1").add_link(tgen.gears["r1"])
    tgen.gears["s1"].add_link(tgen.gears["r2"])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    for vrf, table in [("RED", 10), ("BLUE", 20), ("S", 90), ("IMPV", 91)]:
        r1.run("ip link add {} type vrf table {}".format(vrf, table))
        r1.run("ip link set {} up".format(vrf))
    r1.run("ip link add red0 type dummy")
    r1.run("ip link set red0 master RED")
    r1.run("ip link set red0 up")
    r1.run("ip address add 10.10.1.1/24 dev red0")

    for rname in ["r1", "r2"]:
        tgen.gears[rname].load_frr_config(
            os.path.join(CWD, "{}/accept_own_admission_frr.conf".format(rname))
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def expect(func, what, count=60):
    "Wait for func to answer None, else fail with what."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def routers():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"], tgen.gears["r2"]


def reflected_paths(r1):
    """The paths of RED's route under RED's RD in r1's VPN table that r2
    sent, None where bgpd did not answer (TopoRouter.vtysh_json())."""
    output = r1.vtysh_json("show bgp ipv4 vpn rd {} {} json".format(RED_RD, RED_NET))
    if output is None:
        return None
    return [
        path
        for path in output.get(RED_RD, {}).get("paths", [])
        if path.get("peer", {}).get("peerId") == R2
    ]


def blue_has_bgp(r1):
    "Whether BLUE's table has RED_NET, None where bgpd printed no table of BLUE."
    output = r1.vtysh_json("show bgp vrf BLUE ipv4 unicast json")
    if output is None or "routes" not in output:
        return None
    return RED_NET in output["routes"]


def blue_has_zebra(r1):
    "Whether zebra's BLUE has RED_NET, None where zebra did not answer."
    output = r1.vtysh_json("show ip route vrf BLUE {} json".format(RED_NET))
    if output is None:
        return None
    return RED_NET in output


def admitted(r1):
    "A check: r2's path in r1's VPN table, its import in BLUE and in zebra."

    def check():
        paths = reflected_paths(r1)
        if paths is None or len(paths) != 1:
            return "r1 holds {} paths of r2".format(paths and len(paths))
        if not blue_has_bgp(r1):
            return "BLUE lacks {}".format(RED_NET)
        if not blue_has_zebra(r1):
            return "zebra's BLUE lacks {}".format(RED_NET)
        return None

    return check


def refused(r1):
    "A check: no path of r2 in r1's VPN table, nothing of it in BLUE or zebra."

    def check():
        paths, bgp, zebra = reflected_paths(r1), blue_has_bgp(r1), blue_has_zebra(r1)
        if None in (paths, bgp, zebra):
            return "no answer: r1's paths {}, BLUE {}, zebra {}".format(
                paths, bgp, zebra
            )
        if paths:
            return "r1 holds r2's path"
        if bgp:
            return "BLUE has {}".format(RED_NET)
        if zebra:
            return "zebra's BLUE has {}".format(RED_NET)
        return None

    return check


def configure(r1, instance, family, *lines):
    return r1.vtysh_cmd(
        "\n".join(
            ["configure terminal", instance, "address-family {}".format(family)]
            + list(lines)
        )
    )


def vrf(r1, name, *lines):
    return configure(r1, "router bgp 65001 vrf {}".format(name), "ipv4 unicast", *lines)


def vpn(r1, *lines):
    return configure(r1, "router bgp 65001", "ipv4 vpn", *lines)


def neighbor(r1):
    "bgpd's answer about r2, {} where the show failed or did not show r2."
    return (r1.vtysh_json("show bgp neighbors {} json".format(R2)) or {}).get(R2, {})


def fresh_session(r1):
    """The cold start of the configuration: a new session to r2 (the
    connection count advances), its routes received anew."""
    before = neighbor(r1).get("connectionsEstablished")
    assert before is not None, "r1 did not show r2"
    r1.vtysh_cmd("clear bgp {}".format(R2))

    def new_one():
        info = neighbor(r1)
        if info.get("connectionsEstablished", 0) <= before:
            return "no new session to r2"
        if info.get("bgpState") != "Established":
            return "r1's session to r2 {}".format(info.get("bgpState"))
        return None

    expect(new_one, "r1's new session to r2")

    def received():
        output = r1.vtysh_cmd(
            "show bgp ipv4 vpn neighbors {} received-routes json".format(R2)
        )
        return None if RED_NET in output else "r2 has not sent {} again".format(RED_NET)

    expect(received, "r2's route received again")


def test_start():
    "No VRF exports 65001:9 or 65001:201: r2's path refused, BLUE has nothing of it."
    r1, _ = routers()
    fresh_session(r1)
    expect(refused(r1), "the reflected route at the start")


def test_first_import_gives_admission():
    """
    The first `import vrf S` derives S's export
    route-target 65001:9: the reflected route is admitted, BLUE imports it;
    a fresh session gives the same.
    """
    r1, _ = routers()
    vrf(r1, "IMPV", "import vrf S")

    def s_exports_9():
        leak = r1.vtysh_json("show bgp vrf S ipv4 unicast route-leak json") or {}
        rts = leak.get("exportRts")
        return None if rts == "65001:9" else "S exports {}".format(rts)

    expect(s_exports_9, "S's derived export route-target")
    expect(admitted(r1), "the reflected route after S's first export")
    fresh_session(r1)
    expect(admitted(r1), "the reflected route after a fresh session")


def test_prune_takes_accept_own():
    """
    Without retain-all BLUE's import is the only
    interest in the reflected route: kept. BLUE's import goes: the prune
    removes r2's path from r1's VPN table, also after a fresh session.
    BLUE's import back: admitted again.
    """
    r1, _ = routers()
    vpn(r1, "no bgp retain route-target all")
    expect(admitted(r1), "the reflected route without retain-all")

    vrf(r1, "BLUE", "no import vpn")
    expect(refused(r1), "the reflected route after BLUE's import went")
    fresh_session(r1)
    expect(refused(r1), "the reflected route after a fresh session")

    vrf(r1, "BLUE", "import vpn")
    expect(admitted(r1), "the reflected route with BLUE's import back")
    vpn(r1, "bgp retain route-target all")


if __name__ == "__main__":
    args = ["-s"] + os.sys.argv[1:]
    os.sys.exit(pytest.main(args))
