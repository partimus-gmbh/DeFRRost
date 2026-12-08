#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

r"""
`version N` shows the routes changed at or after N, in every family the
command shows and over the whole range of a table's version.

    r1 --- s1 --- r2
            \---- r3

r1 originates the VPN network 10.1.1.0/24 under the RD 65000:1 and, with
r2 activated in L2VPN EVPN, EVPN IP prefix routes (RT-5) of its own.

- `show bgp ipv4 vpn version N` takes a threshold N above 2^32 - 1, up
  to the largest the command takes, and shows no route for it, while N 1
  shows r1's route. (The table's own version stays small: no version
  above 32 bits is emitted.)
- r1 originates the RT-5 A, then the RT-5 B: `show bgp all version N json`
  with N the version of B shows B and not A in its EVPN part, with N 1
  both.
- `show bgp all cidr-only json`, a filter the EVPN table has no form of,
  shows the EVPN part as a warning, not as a set of routes.
- Activating r2 in L2VPN EVPN resets r1's session to r2. Once r1 has
  advertised its VPN route to r2 again, `show bgp all neighbors R2
  advertised-routes|received-routes json [brief]` print one valid JSON
  document whose keys are exactly r2's families at r1, each holding what
  the show of that family alone prints. Both forms find r1's VPN route
  under its RD, in every family and in the VPN family alone.
- r1 withdraws its VPN network, the last route of its only RD: `show bgp
  all version 1 json` still prints one valid JSON document, with an
  object for the VPN family.

Every JSON show is read strictly: one document, no key twice.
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
from lib.mgmt_edit import config
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

RD = "65000:1"
BACK = "10.1.1.0/24"
R1 = "192.168.1.1"
R2 = "192.168.1.2"
EVPN_A = ("1:1", "10.40.1.0/24", "[5]:[0]:[24]:[10.40.1.0]")
EVPN_B = ("1:2", "10.40.2.0/24", "[5]:[0]:[24]:[10.40.2.0]")
RT5 = (
    "network {} rd {} ethtag 0 label 10 esi 00:11:22:33:44:55:66:77:88:99 "
    "gwip 10.40.1.1 routermac 00:11:22:33:44:55"
)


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


def show_json(router, cmd):
    """The JSON object of a show at router; None where the reply is no JSON
    object (no output, "% bgpd unavailable"): no answer is no empty table."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def strict_json(text):
    """The one JSON object text holds, read strictly. A key repeated in an
    object, a second document, or text that is no JSON object raise
    ValueError."""

    def unique(pairs):
        keys = [key for key, _ in pairs]
        repeated = sorted({key for key in keys if keys.count(key) > 1})
        if repeated:
            raise ValueError("repeated keys {}".format(repeated))
        return dict(pairs)

    out = json.loads(text, object_pairs_hook=unique)
    if not isinstance(out, dict):
        raise ValueError("no JSON object")
    return out


def strict_show(router, cmd):
    "The JSON object of a show at router; fails where it is no valid document."
    text = router.vtysh_cmd(cmd)
    try:
        return strict_json(text)
    except ValueError as error:
        raise AssertionError(
            "`{}` printed no valid JSON document ({}): {!r}".format(cmd, error, text)
        )


def peer_state(router, peer):
    "The BGP state of peer at router; None where bgpd did not answer."
    out = show_json(router, "show bgp neighbors {} json".format(peer))
    if out is None or not isinstance(out.get(peer), dict):
        return None
    return out[peer].get("bgpState")


def check_state(router, peer, established):
    "A check: router's session to peer is Established, or is not (and bgpd answers)."
    state = peer_state(router, peer)
    if state is not None and (state == "Established") == established:
        return None
    return "{} to {}: {}".format(router.name, peer, state)


def vpn_pairs(routes):
    """The (RD, prefix) pairs of the "routes" of a VPN table show; None
    where it is not one."""
    rds = routes.get("routeDistinguishers") if isinstance(routes, dict) else None
    if not isinstance(rds, dict):
        return None
    return sorted(
        (rd, prefix)
        for rd, prefixes in rds.items()
        if isinstance(prefixes, dict)
        for prefix in prefixes
    )


def evpn_pairs(routes):
    """The (RD, key) pairs of an EVPN table show (its RDs, numPrefix and
    numPaths); None where it is not one."""
    if not isinstance(routes, dict) or "numPrefix" not in routes:
        return None
    return sorted(
        (rd, key)
        for rd, prefixes in routes.items()
        if isinstance(prefixes, dict)
        for key in prefixes
        if key.startswith("[")
    )


def prefix_version(entry):
    """The version of the destination of a prefix entry of the EVPN detail
    show: each of its paths carries it ("paths": [[{"version": N, ...}],
    ...]). None where the entry has no path or its paths disagree."""
    paths = entry.get("paths") if isinstance(entry, dict) else None
    if not isinstance(paths, list):
        return None
    versions = set()
    for group in paths:
        if not isinstance(group, list):
            return None
        for path in group:
            version = path.get("version") if isinstance(path, dict) else None
            if not isinstance(version, int):
                return None
            versions.add(version)
    return versions.pop() if len(versions) == 1 else None


def evpn_versions(router):
    """{(RD, key): version} of router's EVPN table, from the detail show;
    None where bgpd did not answer with it or a prefix of it lacks its
    version."""
    out = show_json(router, "show bgp l2vpn evpn route detail json")
    if out is None or "numPrefix" not in out:
        return None
    versions = {}
    for rd, prefixes in out.items():
        if not isinstance(prefixes, dict):
            continue
        for key, entry in prefixes.items():
            if not key.startswith("["):
                continue
            version = prefix_version(entry)
            if version is None:
                return None
            versions[(rd, key)] = version
    return versions


def check_evpn(router, want):
    "A check: router's EVPN table holds the (RD, key) pairs of want, at least."
    versions = evpn_versions(router)
    if versions is None:
        return "{} did not answer with its EVPN table".format(router.name)
    missing = [pair for pair in want if pair not in versions]
    return "{} lacks {}".format(router.name, missing) if missing else None


def check_advertised(router, peer):
    """A check: router has advertised its VPN route to peer, read from the
    show of the VPN family alone."""
    cmd = "show bgp ipv4 vpn neighbors {} advertised-routes json".format(peer)
    out = show_json(router, cmd)
    routes = out.get("advertisedRoutes") if out is not None else None
    rd = routes.get(RD) if isinstance(routes, dict) else None
    if isinstance(rd, dict) and BACK in rd:
        return None
    return "`{}` at {}: {}".format(cmd, router.name, out)


def test_converge():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    expect(functools.partial(check_state, r2, R1, True), "no session")


def test_version_threshold_above_32_bits():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    for number, want in (
        (1, [(RD, BACK)]),
        (2**32, []),
        (2**63 - 1, []),
    ):
        cmd = "show bgp ipv4 vpn version {} json".format(number)
        out = strict_show(r1, cmd)
        got = vpn_pairs(out.get("routes"))
        assert got == want, "`{}` shows {}, not {}".format(cmd, got, want)
        version = out.get("tableVersion")
        assert (
            isinstance(version, int) and version >= 0
        ), "`{}` shows the table version {!r}".format(cmd, version)


def test_evpn_version_filter():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    pair_a, pair_b = (EVPN_A[0], EVPN_A[2]), (EVPN_B[0], EVPN_B[2])

    config(
        r1,
        "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
        "neighbor {} activate\n".format(R2) + RT5.format(EVPN_A[1], EVPN_A[0]),
    )
    expect(functools.partial(check_evpn, r1, [pair_a]), "no RT-5 A")
    config(
        r1,
        "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
        + RT5.format(EVPN_B[1], EVPN_B[0]),
    )
    expect(functools.partial(check_evpn, r1, [pair_b]), "no RT-5 B")
    versions = evpn_versions(r1)
    assert versions, "r1 did not answer with its EVPN table"
    version_a, version_b = versions.get(pair_a), versions.get(pair_b)
    assert (
        isinstance(version_a, int)
        and isinstance(version_b, int)
        and version_a < version_b
    ), "the versions of A and B: {} {}".format(version_a, version_b)

    for number, want in ((version_b, [pair_b]), (1, sorted([pair_a, pair_b]))):
        cmd = "show bgp all version {} json".format(number)
        out = show_json(r1, cmd)
        assert out is not None, "r1 did not answer `{}`".format(cmd)
        evpn = evpn_pairs((out.get("l2VpnEvpn") or {}).get("routes"))
        assert evpn == want, "`{}` shows the EVPN routes {}, not {}".format(
            cmd, evpn, want
        )
        vpn = vpn_pairs((out.get("ipv4Vpn") or {}).get("routes"))
        assert vpn is not None, "`{}` shows no VPN table".format(cmd)


def test_evpn_refuses_other_filters():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    cmd = "show bgp all cidr-only json"
    out = show_json(r1, cmd)
    assert out is not None, "r1 did not answer `{}`".format(cmd)
    evpn = (out.get("l2VpnEvpn") or {}).get("routes")
    assert (
        isinstance(evpn, dict) and "warning" in evpn and "numPrefix" not in evpn
    ), "`{}` shows the EVPN part {}".format(cmd, evpn)


def test_all_neighbor_adjacencies_json():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    # the session the EVPN activation reset is back and has the VPN route
    expect(functools.partial(check_advertised, r1, R2), "r1 does not advertise")

    for kind, key in (
        ("advertised-routes", "advertisedRoutes"),
        ("received-routes", "receivedRoutes"),
    ):
        for form in ("json", "json brief"):
            cmd = "show bgp all neighbors {} {} {}".format(R2, kind, form)
            out = strict_show(r1, cmd)
            assert sorted(out) == [
                "ipv4Vpn",
                "l2VpnEvpn",
            ], "`{}` does not show exactly r2's families: {}".format(cmd, out)
            for family, value in out.items():
                assert isinstance(
                    value, dict
                ), "`{}` shows the family {} as {!r}".format(cmd, family, value)
            vpn = out["ipv4Vpn"]
            alone = "show bgp ipv4 vpn neighbors {} {} {}".format(R2, kind, form)
            assert vpn == strict_show(
                r1, alone
            ), "`{}` shows the VPN family as {}, `{}` as {}".format(
                cmd, vpn, alone, strict_show(r1, alone)
            )
            if kind == "received-routes":
                # r2 has no soft reconfiguration at r1
                assert "warning" in vpn, "`{}` shows the VPN family {}".format(cmd, vpn)
                continue
            routes = vpn.get(key)
            rd = routes.get(RD) if isinstance(routes, dict) else None
            assert (
                isinstance(rd, dict) and BACK in rd
            ), "`{}` does not show {} under {}: {}".format(cmd, BACK, RD, vpn)


def test_vpn_neighbor_brief_json():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    cmd = "show bgp ipv4 vpn neighbors {} advertised-routes json brief".format(R2)
    out = strict_show(r1, cmd)
    routes = out.get("advertisedRoutes")
    rd = routes.get(RD) if isinstance(routes, dict) else None
    assert (
        isinstance(rd, dict) and BACK in rd
    ), "`{}` does not show {} under {}: {}".format(cmd, BACK, RD, out)


def test_all_version_json_without_rd():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    config(
        r1,
        "configure terminal\nrouter bgp 65000\naddress-family ipv4 vpn\n"
        "no network {} rd {} label 100\n".format(BACK, RD),
    )

    def rd_gone():
        out = show_json(r1, "show bgp ipv4 vpn json")
        return None if out == {} else "r1's VPN table is {}".format(out)

    expect(rd_gone, "r1 keeps an RD")

    cmd = "show bgp all version 1 json"
    out = strict_show(r1, cmd)
    vpn = out.get("ipv4Vpn")
    assert isinstance(vpn, dict), "`{}` shows the VPN family as {!r}".format(cmd, vpn)
    assert not vpn_pairs(vpn.get("routes")), "`{}` shows VPN routes: {}".format(
        cmd, vpn
    )


def test_memory_leaks():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
