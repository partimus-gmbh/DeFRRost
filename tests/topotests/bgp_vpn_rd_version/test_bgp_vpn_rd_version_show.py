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
  advertised-routes|received-routes [json [brief]]` show exactly r2's
  families at r1, the VPN family as the show of that family alone does,
  in JSON and in text. The advertised routes list r1's VPN route under
  its RD. Without soft reconfiguration the received routes are a
  warning.
- r1 withdraws its VPN network, the last route of its only RD: `show bgp
  all version 1 json` still prints one valid JSON document, with an
  object for the VPN family.
- r2 activates r1 in L2VPN EVPN and originates a VPN route and an RT-5 of
  its own. r1 keeps what r2 sends before its policy, and its policy
  rejects r2's VPN routes. Then the shows of all families list r1's RT-5
  routes as advertised in the EVPN family, r2's routes as received in
  both families, and r2's VPN route as filtered, again with the VPN
  family as its show alone has it.

Every JSON show is read strictly: one document, no key twice.
"""

import functools
import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

RD = "65000:1"
BACK = "10.1.1.0/24"
R1 = "192.168.1.1"
R2 = "192.168.1.2"
EVPN_A = ("1:1", "10.40.1.0/24", "[5]:[0]:[24]:[10.40.1.0]")
EVPN_B = ("1:2", "10.40.2.0/24", "[5]:[0]:[24]:[10.40.2.0]")
EVPN_C = ("2:1", "10.50.1.0/24", "[5]:[0]:[24]:[10.50.1.0]")
R2_RD = "65000:2"
R2_NET = "10.2.2.0/24"
# r2's families at r1: the key of the JSON show of all families, the
# heading of its text form
FAMILIES = {"ipv4Vpn": "IPv4 VPN", "l2VpnEvpn": "L2VPN EVPN"}
# the key of the routes of an adjacency show
ROUTES_KEY = {
    "advertised-routes": "advertisedRoutes",
    "received-routes": "receivedRoutes",
    "filtered-routes": "receivedRoutes",
}
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"


def bgp(data):
    "data in the BGP of l3vpn default, for a merge."
    return {MODULE: data}


def rt5(pair):
    """The address family l2vpn-evpn with the static RT-5 of pair (RD, prefix,
    key): Ethernet tag 0, label 10, a gateway IP and a router MAC."""
    administrator, number = pair[0].split(":")
    entry = {
        "administrator": int(administrator),
        "assigned-number": int(number),
        "ethernet-tag": 0,
        "prefix": pair[1],
        "label": 10,
        "gateway-ip": "10.40.1.1",
        "router-mac": "00:11:22:33:44:55",
    }
    return {"l2vpn-evpn": {"network": {"rd-as2": [entry]}}}


def evpn_neighbor(address, **leaves):
    "The neighbor address with L2VPN EVPN enabled and leaves in it."
    family = {"admin-state": "enable"}
    family.update(leaves)
    return {"address": address, "address-family": {"l2vpn-evpn": family}}


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for rname in ["r1", "r2", "r3"]:
        tgen.add_router(rname)
        switch.add_link(tgen.gears[rname])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "show", rname, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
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


def adj_pairs(family, kind):
    """The (RD, key) pairs of the routes of a family's object in an
    adjacency show of kind, its form brief or not."""
    routes = family.get(ROUTES_KEY[kind])
    if not isinstance(routes, dict):
        return []
    return sorted(
        (rd, key)
        for rd, entries in routes.items()
        if isinstance(entries, dict)
        for key, entry in entries.items()
        if isinstance(entry, dict)
    )


def text_sections(text):
    """{heading: body} of the text show of all families, each body
    stripped; None where text holds anything before the first heading or
    a heading twice."""
    parts = re.split(r"^For address family: (.+)$", text, flags=re.M)
    if parts[0].strip():
        return None
    sections = {}
    for heading, body in zip(parts[1::2], parts[2::2]):
        if heading in sections:
            return None
        sections[heading] = body.strip()
    return sections


def check_all_adjacencies(router, peer, kind, form, want):
    """A check: `show bgp all neighbors PEER KIND FORM` shows exactly
    peer's families, the VPN family as the show of that family alone does,
    and at least the (RD, key) pairs of want ({family key: pairs}). The
    form "" is the text form: there want's RDs and VPN prefixes must
    appear in their family's section. A JSON reply that is no valid
    document fails at once."""
    cmd = "show bgp all neighbors {} {} {}".format(peer, kind, form).strip()
    alone = "show bgp ipv4 vpn neighbors {} {} {}".format(peer, kind, form).strip()
    if form:
        out = strict_show(router, cmd)
        if sorted(out) != sorted(FAMILIES):
            return "`{}` does not show exactly r2's families: {}".format(cmd, out)
        for family, value in out.items():
            if not isinstance(value, dict):
                return "`{}` shows the family {} as {!r}".format(cmd, family, value)
        vpn = strict_show(router, alone)
        if out["ipv4Vpn"] != vpn:
            return "`{}` shows the VPN family as {}, `{}` as {}".format(
                cmd, out["ipv4Vpn"], alone, vpn
            )
        for family, pairs in want.items():
            got = adj_pairs(out[family], kind)
            missing = [pair for pair in pairs if pair not in got]
            if missing:
                return "`{}` lacks {} in {}: {}".format(cmd, missing, family, out)
        return None

    text = router.vtysh_cmd(cmd)
    sections = text_sections(text)
    if sections is None or sorted(sections) != sorted(FAMILIES.values()):
        return "`{}` does not show exactly r2's families: {!r}".format(cmd, text)
    vpn = router.vtysh_cmd(alone).strip()
    if sections[FAMILIES["ipv4Vpn"]] != vpn:
        return "`{}` shows the VPN family as {!r}, `{}` as {!r}".format(
            cmd, sections[FAMILIES["ipv4Vpn"]], alone, vpn
        )
    for family, pairs in want.items():
        section = sections[FAMILIES[family]]
        for rd, key in pairs:
            if "Route Distinguisher: {}".format(rd) not in section or (
                family == "ipv4Vpn" and key not in section
            ):
                return "`{}` lacks {} in {}: {!r}".format(cmd, (rd, key), family, text)
    return None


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

    edit_ok(
        r1,
        "merge",
        BGP,
        bgp({"neighbor": [evpn_neighbor(R2)], "address-family": rt5(EVPN_A)}),
    )
    expect(functools.partial(check_evpn, r1, [pair_a]), "no RT-5 A")
    edit_ok(r1, "merge", BGP, bgp({"address-family": rt5(EVPN_B)}))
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


def test_all_neighbor_adjacencies():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    # the session the EVPN activation reset is back and has the VPN route
    expect(functools.partial(check_advertised, r1, R2), "r1 does not advertise")

    for form in ("json", "json brief", ""):
        expect(
            functools.partial(
                check_all_adjacencies,
                r1,
                R2,
                "advertised-routes",
                form,
                {"ipv4Vpn": [(RD, BACK)]},
            ),
            "the advertised routes of all families, {!r}".format(form),
        )

    # r2 has no soft reconfiguration at r1
    for form in ("json", "json brief"):
        check = functools.partial(
            check_all_adjacencies, r1, R2, "received-routes", form, {}
        )
        expect(check, "the received routes of all families, {!r}".format(form))
        cmd = "show bgp all neighbors {} received-routes {}".format(R2, form)
        vpn = strict_show(r1, cmd)["ipv4Vpn"]
        assert "warning" in vpn, "`{}` shows the VPN family {}".format(cmd, vpn)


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

    administrator, number = RD.split(":")
    edit_ok(
        r1,
        "remove",
        BGP
        + "/address-family/ipv4-vpn/network/rd-as2[administrator='{}']"
        "[assigned-number='{}'][prefix='{}']".format(administrator, number, BACK),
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


def test_all_neighbor_adjacencies_received():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    edit_ok(
        r1,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {"name": "R2_IN", "entry": [{"sequence": 10, "action": "deny"}]}
                ]
            }
        },
    )
    r2_at_r1 = evpn_neighbor(R2, **{"keep-pre-policy-routes": True})
    r2_at_r1["address-family"]["ipv4-vpn"] = {
        "keep-pre-policy-routes": True,
        "import-route-map": "R2_IN",
    }
    edit_ok(r1, "merge", BGP, bgp({"neighbor": [r2_at_r1]}))
    administrator, number = R2_RD.split(":")
    vpn = {
        "administrator": int(administrator),
        "assigned-number": int(number),
        "prefix": R2_NET,
        "label": 200,
    }
    families = rt5(EVPN_C)
    families["ipv4-vpn"] = {"network": {"rd-as2": [vpn]}}
    edit_ok(
        r2,
        "merge",
        BGP,
        bgp({"neighbor": [evpn_neighbor(R1)], "address-family": families}),
    )

    advertised = {
        "l2VpnEvpn": [(EVPN_A[0], EVPN_A[2]), (EVPN_B[0], EVPN_B[2])],
    }
    received = {
        "ipv4Vpn": [(R2_RD, R2_NET)],
        "l2VpnEvpn": [(EVPN_C[0], EVPN_C[2])],
    }
    filtered = {"ipv4Vpn": [(R2_RD, R2_NET)]}
    for kind, forms, want in (
        ("advertised-routes", ("json", "json brief", ""), advertised),
        ("received-routes", ("json", "json brief", ""), received),
        ("filtered-routes", ("json", ""), filtered),
    ):
        for form in forms:
            expect(
                functools.partial(check_all_adjacencies, r1, R2, kind, form, want),
                "the {} of all families, {!r}".format(kind, form),
            )


def test_memory_leaks():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
