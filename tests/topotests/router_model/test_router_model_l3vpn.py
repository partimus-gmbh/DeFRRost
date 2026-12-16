#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra applies the router of an l3vpn to the l3vpn's VRF.

r1 has the kernel VRFs red and green from the start, a model bgpd with an
instance in the l3vpns default and red, and static routes in the default
VRF and in red: a default route, a route over a next hop that only the
default route covers, and a route over a connected next hop. Every setting
is read from zebra, unset, set, changed and deleted, in the default l3vpn
and in red:

- the router ID by zebra's show and by the router ID bgpd takes from
  zebra; the IPv6 router ID by zebra's show;
- resolve-via-default by zebra's next hop tracking and the route over the
  next hop only the default route covers; unset it follows the profile of
  defaults, also when the profile changes;
- the nexthop filter by zebra's show and the route over the connected
  next hop, which a route-map that denies all leaves unresolved; a
  protocol's route-map before that of all protocols;
- the install filter by zebra's show and the route over the connected
  next hop, which zebra does not select while it is denied;
- mpls-fec-nexthop-resolution by zebra's log of the change (debug zebra
  mpls): the setting has no show;
- an l3vpn with only a name (green) changes nothing in zebra;
- the VRF made after the configuration (blue) takes it when it appears,
  and again when it goes and comes back; an l3vpn that names another VRF
  takes its settings along;
- a setting held by the l3vpn's router and frr-zebra's settings of the
  same VRF (the classic commands) is refused in both orders, naming both,
  in the default l3vpn and in red. Another setting of the VRF is taken.

The tests run in order and each leaves the configuration as it found it.
"""

import json
import os
import re

import pytest
from lib import topotest
from lib.md_cli import md_ok
from lib.mgmt_edit import config, datastore, edit_ok, refused, vtysh_lines
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

SERVICES = "/frr-services:services"
DEFAULTS = "/frr-defaults:defaults"
BOTH = "an l3vpn's router and frr-zebra both hold a setting of VRF"
VRFS = ["default", "red"]
TABLES = {"red": 1001, "green": 1002, "blue": 1003}
# the route over a next hop only the default route covers, the route over
# a connected next hop
RECURSIVE = {4: "10.9.9.0/24", 6: "2001:db8:99::/64"}
DIRECT = {4: "10.8.8.0/24", 6: "2001:db8:88::/64"}
IP = {4: "ip", 6: "ipv6"}
FEC_LOG = "VRF %s: FEC nexthop resolution %s, reevaluate FECs"


def add_vrf(router, name):
    "A kernel VRF with a dummy device on 192.0.2.1/24 and 2001:db8:1::1/64."
    router.cmd_raises("ip link add %s type vrf table %d" % (name, TABLES[name]))
    router.cmd_raises("ip link set %s up" % name)
    add_dummy(router, "d-" + name, name)


def add_dummy(router, dev, vrf=None):
    router.cmd_raises("ip link add %s type dummy" % dev)
    if vrf:
        router.cmd_raises("ip link set %s master %s" % (dev, vrf))
    router.cmd_raises("ip addr add 192.0.2.1/24 dev %s" % dev)
    router.cmd_raises("ip -6 addr add 2001:db8:1::1/64 dev %s nodad" % dev)
    router.cmd_raises("ip link set %s up" % dev)


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    add_dummy(r1, "d-default")
    add_vrf(r1, "red")
    add_vrf(r1, "green")
    r1.load_frr_config(
        os.path.join(CWD, "l3vpn/r1/frr.conf"),
        extra_daemons=["staticd", ("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


@pytest.fixture(scope="module")
def r1(tgen):
    return tgen.gears["r1"]


#
# helpers
#


def l3vpn(name):
    "The MD-CLI path of the l3vpn name."
    return '/configure services l3vpn "%s"' % name


def router(name):
    "The MD-CLI path of the router of the l3vpn name."
    return l3vpn(name) + " router"


def configure(node, lines):
    "Commit lines in an exclusive MD-CLI session of their own."
    return md_ok(
        node, ["edit-config exclusive"] + lines + ["commit", "exit all", "quit-config"]
    )


def services(node):
    "frr-services in mgmtd's running datastore."
    return datastore(node, "running", SERVICES)


def router_config(node, name):
    "The router of the l3vpn name in running, {} when it holds nothing."
    for entry in services(node).get("frr-services:services", {}).get("l3vpn", []):
        if entry["name"] == name:
            return entry.get("frr-router:router", {})
    return {}


def md_refused(node, what, lines, message):
    """lines committed in an exclusive MD-CLI session must be refused with
    message, and leave running as it was."""
    before = services(node)
    status, out = vtysh_lines(
        node, ["/!md-cli", "edit-config exclusive"] + lines + ["commit", "quit-config"]
    )
    refused(node, what, status, out, message)
    assert services(node) == before
    return out


def legacy_refused(node, what, lines, message):
    """lines of the classic CLI, from configure terminal on, must be refused
    with message."""
    status, out = vtysh_lines(node, ["configure terminal"] + lines)
    refused(node, what, status, out, message)
    return out


def expect(check, *args):
    "check(*args) returns None in time, else the test fails with its last answer."
    ok, result = topotest.run_and_expect(lambda: check(*args), None, count=40, wait=0.5)
    assert ok, result


def classic_vrf(vrf, lines):
    "Classic lines for the settings of vrf, from configure terminal on."
    if vrf == "default":
        return "\n".join(lines) + "\n"
    return "vrf %s\n%s\nexit-vrf\n" % (vrf, "\n".join(" " + line for line in lines))


def router_id(node, vrf, family=4):
    """zebra's router ID of vrf set by configuration, None if none: show ip
    router-id has no JSON form."""
    out = node.vtysh_cmd("show %s router-id vrf %s" % (IP[family], vrf))
    found = re.search(r"router-id (\S+) vrf %s" % vrf, out)
    return found.group(1) if found else None


def bgp_router_id(node, vrf):
    "The router ID of bgpd's instance in vrf, which it takes from zebra."
    out = node.vtysh_cmd("show bgp vrf %s json" % vrf, isjson=True)
    return out.get("routerId")


def nht_resolve_via_default(node, vrf, family):
    "resolveViaDefault of zebra's next hop tracking of vrf and family."
    try:
        out = json.loads(node.vtysh_cmd("show %s nht vrf %s json" % (IP[family], vrf)))
    except ValueError:
        return None
    return out.get(vrf, {}).get("ipv%d" % family, {}).get("resolveViaDefault")


def route(node, vrf, prefix, family):
    "(selected, installed) of zebra's route prefix in vrf."
    out = node.vtysh_cmd(
        "show %s route vrf %s %s json" % (IP[family], vrf, prefix), isjson=True
    )
    entries = out.get(prefix, [])
    return (
        any(entry.get("selected") for entry in entries),
        any(entry.get("installed") for entry in entries),
    )


def nht_route_maps(node, vrf, family):
    "zebra's nexthop filters of vrf: {protocol: route-map or 'none'}."
    out = node.vtysh_cmd(
        "show %s nht route-map vrf %s json" % (IP[family], vrf), isjson=True
    )
    return out.get("vrfs", {}).get(vrf, {}).get("protocols", {})


def install_route_maps(node, vrf, family):
    "zebra's install filters of vrf: {protocol: route-map}, without 'none'."
    out = node.vtysh_cmd("show %s protocol vrf %s" % (IP[family], vrf))
    maps = {}
    for line in out.splitlines():
        cells = [cell.strip() for cell in line.split(":")]
        if (
            len(cells) == 2
            and cells[0] != "VRF"
            and cells[1] not in ("none", "route-map")
        ):
            maps[cells[0]] = cells[1]
    return maps


def log_length(node):
    return len(node.run("cat %s/zebra.log" % node.gearlogdir))


def check_router_id(node, vrf, want, family=4):
    got = router_id(node, vrf, family)
    return None if got == want else "router ID of %s: %s, %s due" % (vrf, got, want)


def check_bgp_router_id(node, vrf, want):
    got = bgp_router_id(node, vrf)
    return (
        None if got == want else "bgpd's router ID in %s: %s, %s due" % (vrf, got, want)
    )


def check_resolution(node, vrf, family, on):
    """zebra resolves the nexthops of vrf and family over the default route
    (on) or not: its next hop tracking says so, and the route over the next
    hop only the default route covers is installed or not."""
    rvd = nht_resolve_via_default(node, vrf, family)
    state = route(node, vrf, RECURSIVE[family], family)
    if rvd != on or state[1] != on:
        return "%s IPv%d: resolveViaDefault %s, route %s, %s due" % (
            vrf,
            family,
            rvd,
            state,
            on,
        )
    return None


def check_direct(node, vrf, family, selected):
    "The route over the connected next hop is selected and installed, or neither."
    state = route(node, vrf, DIRECT[family], family)
    if state != (selected, selected):
        return "%s %s: %s, selected %s due" % (vrf, DIRECT[family], state, selected)
    return None


def check_nht_maps(node, vrf, family, want):
    "zebra's nexthop filters of vrf hold want: {protocol: route-map or 'none'}."
    maps = nht_route_maps(node, vrf, family)
    wrong = {p: maps.get(p) for p, rmap in want.items() if maps.get(p) != rmap}
    return "nexthop filters of %s: %s" % (vrf, maps) if wrong else None


def check_install_maps(node, vrf, family, want):
    "zebra's install filters of vrf are want: {protocol: route-map}."
    maps = install_route_maps(node, vrf, family)
    return (
        None
        if maps == want
        else "install filters of %s: %s, %s due" % (vrf, maps, want)
    )


def check_fec_logged(node, vrf, state, at):
    "zebra logged vrf's FEC nexthop resolution changing to state after at."
    log = node.run("cat %s/zebra.log" % node.gearlogdir)[at:]
    text = FEC_LOG % (vrf, state)
    return None if text in log else "no %r" % text


def zebra_view(node, vrf):
    "What zebra shows of vrf's settings, for a comparison."
    log = node.run("cat %s/zebra.log" % node.gearlogdir)
    view = {"fec": log.count("VRF %s: FEC" % vrf)}
    for family in (4, 6):
        view[family] = (
            router_id(node, vrf, family),
            nht_resolve_via_default(node, vrf, family),
            nht_route_maps(node, vrf, family),
            install_route_maps(node, vrf, family),
        )
    return view


def known_vrfs(node):
    "The VRFs zebra has."
    out = node.vtysh_cmd("show vrf json", isjson=True)
    return set(out.get("vrfs", out).keys())


#
# tests
#


def test_only_a_name_changes_nothing(r1):
    """An l3vpn with only a name changes nothing zebra shows of its VRF,
    made and deleted."""
    before = zebra_view(r1, "green")
    configure(r1, [l3vpn("green")])
    after = zebra_view(r1, "green")
    assert after == before, (before, after)
    configure(r1, ["delete " + l3vpn("green")])
    assert zebra_view(r1, "green") == before


@pytest.mark.parametrize("vrf", VRFS)
def test_router_id(r1, vrf):
    """The router ID unset, set, changed and deleted: zebra's show and the
    router ID bgpd takes from zebra follow. The IPv6 router ID likewise
    in zebra's show."""
    expect(check_router_id, r1, vrf, None)
    auto = bgp_router_id(r1, vrf)
    assert auto, "bgpd in %s has no router ID" % vrf
    for rid in ("10.0.0.1", "10.0.0.2"):
        configure(r1, [router(vrf) + " router-id " + rid])
        expect(check_router_id, r1, vrf, rid)
        expect(check_bgp_router_id, r1, vrf, rid)
    configure(r1, ["delete " + router(vrf) + " router-id"])
    expect(check_router_id, r1, vrf, None)
    expect(check_bgp_router_id, r1, vrf, auto)

    expect(check_router_id, r1, vrf, None, 6)
    for rid in ("2001:db8::1", "2001:db8::2"):
        configure(r1, [router(vrf) + " ipv6-router-id " + rid])
        expect(check_router_id, r1, vrf, rid, 6)
    configure(r1, ["delete " + router(vrf) + " ipv6-router-id"])
    expect(check_router_id, r1, vrf, None, 6)
    assert router_config(r1, vrf) == {}


def set_profile(node, profile):
    "The profile of defaults: None deletes the leaf, which means traditional."
    if profile is None:
        edit_ok(node, "delete", DEFAULTS + "/profile")
    else:
        value = {"frr-defaults:defaults": {"profile": "frr-defaults:" + profile}}
        edit_ok(node, "merge", DEFAULTS, value)


@pytest.mark.parametrize("family", [4, 6])
@pytest.mark.parametrize("vrf", VRFS)
def test_resolve_via_default(r1, vrf, family):
    """resolve-via-default unset follows the profile (traditional: on), set
    false and true it holds against the profile, deleted it follows the
    profile again, also after the profile changes."""
    leaf = "%s next-hop-tracking ipv%d-resolve-via-default" % (router(vrf), family)
    expect(check_resolution, r1, vrf, family, True)
    configure(r1, [leaf + " false"])
    expect(check_resolution, r1, vrf, family, False)
    configure(r1, [leaf + " true"])
    expect(check_resolution, r1, vrf, family, True)
    set_profile(r1, "datacenter")
    expect(check_resolution, r1, vrf, family, True)
    configure(r1, ["delete " + leaf])
    expect(check_resolution, r1, vrf, family, False)
    set_profile(r1, None)
    expect(check_resolution, r1, vrf, family, True)
    assert router_config(r1, vrf) == {}


@pytest.mark.parametrize("family", [4, 6])
@pytest.mark.parametrize("vrf", VRFS)
def test_nht_filter(r1, vrf, family):
    """The nexthop filter: a route-map that denies all leaves staticd's
    connected next hop unresolved, one that permits all resolves it. A
    protocol's route-map comes before that of all protocols."""
    filt = "%s next-hop-tracking ipv%d-filter" % (router(vrf), family)
    proto = filt + " protocol static"
    expect(check_nht_maps, r1, vrf, family, {"static": "none", "any": "none"})
    expect(check_direct, r1, vrf, family, True)
    configure(r1, [proto + ' route-map "DENY"'])
    expect(check_nht_maps, r1, vrf, family, {"static": "DENY", "any": "none"})
    expect(check_direct, r1, vrf, family, False)
    configure(r1, [proto + ' route-map "PERMIT"'])
    expect(check_nht_maps, r1, vrf, family, {"static": "PERMIT"})
    expect(check_direct, r1, vrf, family, True)
    configure(r1, [filt + ' all-protocols "DENY"'])
    expect(check_nht_maps, r1, vrf, family, {"static": "PERMIT", "any": "DENY"})
    expect(check_direct, r1, vrf, family, True)
    configure(r1, ["delete " + proto])
    expect(check_nht_maps, r1, vrf, family, {"static": "none", "any": "DENY"})
    expect(check_direct, r1, vrf, family, False)
    configure(r1, ["delete " + filt])
    expect(check_nht_maps, r1, vrf, family, {"static": "none", "any": "none"})
    expect(check_direct, r1, vrf, family, True)
    configure(r1, ["delete " + router(vrf) + " next-hop-tracking"])
    assert router_config(r1, vrf) == {}


@pytest.mark.parametrize("family", [4, 6])
@pytest.mark.parametrize("vrf", VRFS)
def test_install_filter(r1, vrf, family):
    """The install filter: zebra does not select a static route a
    protocol's route-map denies, and selects it again when the route-map
    permits or goes. The route-map of all protocols applies where a
    protocol has none."""
    filt = "%s install-filter ipv%d" % (router(vrf), family)
    proto = filt + " protocol static"
    expect(check_install_maps, r1, vrf, family, {})
    expect(check_direct, r1, vrf, family, True)
    configure(r1, [proto + ' route-map "DENY"'])
    expect(check_install_maps, r1, vrf, family, {"static": "DENY"})
    expect(check_direct, r1, vrf, family, False)
    configure(r1, [proto + ' route-map "PERMIT"'])
    expect(check_install_maps, r1, vrf, family, {"static": "PERMIT"})
    expect(check_direct, r1, vrf, family, True)
    configure(r1, ["delete " + proto, filt + ' all-protocols "DENY"'])
    expect(check_install_maps, r1, vrf, family, {"any": "DENY"})
    expect(check_direct, r1, vrf, family, False)
    configure(r1, ["delete " + filt])
    expect(check_install_maps, r1, vrf, family, {})
    expect(check_direct, r1, vrf, family, True)
    configure(r1, ["delete " + router(vrf) + " install-filter"])
    assert router_config(r1, vrf) == {}


@pytest.mark.parametrize("vrf", VRFS)
def test_fec_nexthop_resolution(r1, vrf):
    """mpls-fec-nexthop-resolution set true and false: zebra reevaluates
    the FECs of the VRF with the new value. Deleted while true, it is off
    again (unset is false)."""
    leaf = router(vrf) + " mpls-fec-nexthop-resolution"
    for value, state in (("true", "on"), ("false", "off"), ("true", "on")):
        at = log_length(r1)
        configure(r1, ["%s %s" % (leaf, value)])
        expect(check_fec_logged, r1, vrf, state, at)
    at = log_length(r1)
    configure(r1, ["delete " + leaf])
    expect(check_fec_logged, r1, vrf, "off", at)
    assert router_config(r1, vrf) == {}


def test_vrf_made_after_the_configuration(r1):
    """The router ID of the l3vpn blue, committed before zebra has the VRF
    blue: zebra applies it when the kernel VRF appears, bgpd's instance
    there takes it, and zebra applies it again when the VRF goes and comes
    back."""
    assert "blue" not in known_vrfs(r1)
    configure(
        r1,
        [
            l3vpn("blue") + " bgp autonomous-system 65001",
            router("blue") + " router-id 10.0.0.9",
        ],
    )
    assert "blue" not in known_vrfs(r1)
    add_vrf(r1, "blue")
    expect(check_router_id, r1, "blue", "10.0.0.9")
    expect(check_bgp_router_id, r1, "blue", "10.0.0.9")

    r1.cmd_raises("ip link del d-blue")
    r1.cmd_raises("ip link del blue")
    expect(lambda: None if "blue" not in known_vrfs(r1) else "zebra keeps blue")
    add_vrf(r1, "blue")
    expect(check_router_id, r1, "blue", "10.0.0.9")
    expect(check_bgp_router_id, r1, "blue", "10.0.0.9")

    configure(r1, ["delete " + router("blue")])
    expect(check_router_id, r1, "blue", None)
    configure(r1, ["delete " + l3vpn("blue")])


def test_l3vpn_names_another_vrf(r1):
    """An l3vpn's settings follow its vrf: taken back from the VRF it named
    before, applied to the one it names now, and taken back when its vrf
    names a VRF zebra does not have."""
    configure(r1, [l3vpn("T1") + " vrf green", router("T1") + " router-id 10.0.0.7"])
    expect(check_router_id, r1, "green", "10.0.0.7")
    configure(r1, [l3vpn("T1") + " vrf blue"])
    expect(check_router_id, r1, "green", None)
    expect(check_router_id, r1, "blue", "10.0.0.7")
    configure(r1, ["delete " + l3vpn("T1") + " vrf"])
    expect(check_router_id, r1, "blue", None)
    configure(r1, ["delete " + l3vpn("T1")])


@pytest.mark.parametrize("vrf", VRFS)
def test_both_models_refused(r1, vrf):
    """A setting of the VRF in both models is refused in either order,
    naming both, and running stays. Another setting of the VRF in the
    other model is taken, and zebra applies both."""
    ours = "/frr-services:services/l3vpn[name='%s']/frr-router:router" % vrf
    theirs = "/frr-vrf:lib/vrf[name='%s']/frr-zebra:zebra" % vrf
    message = "%s %s" % (BOTH, vrf)

    config(r1, "configure terminal\n" + classic_vrf(vrf, ["ip router-id 10.0.0.3"]))
    out = md_refused(r1, "router-id", [router(vrf) + " router-id 10.0.0.1"], message)
    assert ours + "/router-id" in out and theirs + "/router-id" in out, out
    config(
        r1,
        "configure terminal\n"
        + classic_vrf(vrf, ["ip protocol static route-map DENY"]),
    )
    out = md_refused(
        r1,
        "install-filter",
        [router(vrf) + ' install-filter ipv4 protocol static route-map "PERMIT"'],
        message,
    )
    assert "install-filter/ipv4/protocol[name='static']" in out, out
    config(
        r1,
        "configure terminal\n"
        + classic_vrf(
            vrf, ["no ip router-id 10.0.0.3", "no ip protocol static route-map DENY"]
        ),
    )
    expect(check_router_id, r1, vrf, None)

    configure(r1, [router(vrf) + " router-id 10.0.0.1"])
    out = legacy_refused(
        r1,
        "ip router-id",
        [line for line in classic_vrf(vrf, ["ip router-id 10.0.0.3"]).splitlines()],
        message,
    )
    assert ours + "/router-id" in out and theirs + "/router-id" in out, out
    expect(check_router_id, r1, vrf, "10.0.0.1")

    config(
        r1, "configure terminal\n" + classic_vrf(vrf, ["ipv6 router-id 2001:db8::5"])
    )
    expect(check_router_id, r1, vrf, "10.0.0.1")
    expect(check_router_id, r1, vrf, "2001:db8::5", 6)
    config(
        r1, "configure terminal\n" + classic_vrf(vrf, ["no ipv6 router-id 2001:db8::5"])
    )
    configure(r1, ["delete " + router(vrf)])
    expect(check_router_id, r1, vrf, None)
    expect(check_router_id, r1, vrf, None, 6)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
