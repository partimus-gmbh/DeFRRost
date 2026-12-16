#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The ipv4-resolve-via-default and ipv6-resolve-via-default leaves of an
l3vpn's router (next-hop-tracking) against the profile of defaults (the
leaf /frr-defaults:defaults/profile): on in traditional, off in
datacenter, for every VRF whose leaf is unset. The l3vpn of a VRF here has
the VRF's name, the default VRF's is the l3vpn default.

r1 has a default route and a static route over a next hop that only the
default route covers, in IPv4 and IPv6, in the default VRF and in each
named VRF. Whether zebra resolves through the default route shows in the
next hop tracking of staticd's next hop (show ip nht) and in the static
route being installed or not.

- frr.conf sets datacenter in its YANG section, at the end of the file.
  The default VRF and the kernel VRFs blue and green are made before any
  configuration is read, red by its text line before the section (its
  kernel device comes after the start).
- blue sets IPv4 on and IPv6 off, green IPv4 off and IPv6 on: each family
  is set to both values, one against the profile, one equal to it.
- The profile changes at run time: every unset VRF follows, no set one
  moves. A VRF made after the profile takes it as well.
- mgmtd's running datastore holds a set leaf, also when it equals the
  profile's value, and never an unset one.
- One commit that changes the profile and a VRF's leaves leaves the VRF at
  its leaves.
- A route whose recursive gateway only the default route covers and that
  nobody tracks (a sharpd route) follows a change of the profile, as does
  the multicast next hop tracking (show ip nht mrib).
- frr-reload.py: a leaf the file's YANG section no longer has, true or
  false, returns to unset, and the VRF follows the profile. A leaf the
  file has, true or false, is set. A second reload of the same file leaves
  every VRF as it was.

The tests run in order and each starts from the state the one before left.
"""

import json
import os

import pytest
from lib import static_model
from lib.mgmt_edit import config, datastore, edit_ok, edits_ok
from lib.router_model import (
    SERVICES,
    l3vpn_router_delete,
    l3vpn_router_merge,
)
from lib.topogen import Topogen
from lib.topotest import write_daemon_file
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [
    pytest.mark.mgmtd,
    pytest.mark.sharpd,
    pytest.mark.staticd,
]

DEFAULTS = "/frr-defaults:defaults"
PROFILE = DEFAULTS + "/profile"
RESOLVE = {"traditional": True, "datacenter": False}

# per family: the show keyword, the default prefix, the tracked next hop
# and the static route over it
FAMILY = {
    4: ("ip", "0.0.0.0/0", "198.51.100.1", "10.9.9.0/24"),
    6: ("ipv6", "::/0", "2001:db8:ff::1", "2001:db8:99::/64"),
}
ROUTES = (
    " ip route 0.0.0.0/0 192.0.2.2\n"
    " ip route 10.9.9.0/24 198.51.100.1\n"
    " ipv6 route ::/0 2001:db8:1::2\n"
    " ipv6 route 2001:db8:99::/64 2001:db8:ff::1\n"
)

# the leaves of frr.conf, per VRF and family; a VRF not named is unset
SET = {
    "blue": {4: True, 6: False},
    "green": {4: False, 6: True},
}
FRR_CONF = "/etc/frr/frr.conf"
DIVIDER = "yang-config json"
# the leaf of each family below next-hop-tracking
LEAF = {4: "ipv4-resolve-via-default", 6: "ipv6-resolve-via-default"}
TABLES = {"blue": 1001, "green": 1002, "red": 1003}
_late = []


def add_vrf(router, name, table):
    "A kernel VRF with a dummy device on 192.0.2.1/24 and 2001:db8:1::1/64."
    dev = "d-" + name
    router.cmd_raises("ip link add %s type vrf table %d" % (name, table))
    router.cmd_raises("ip link set %s up" % name)
    add_dummy(router, dev, name)


def add_dummy(router, dev, vrf=None):
    router.cmd_raises("ip link add %s type dummy" % dev)
    if vrf:
        router.cmd_raises("ip link set %s master %s" % (dev, vrf))
    router.cmd_raises("ip addr add 192.0.2.1/24 dev %s" % dev)
    router.cmd_raises("ip -6 addr add 2001:db8:1::1/64 dev %s nodad" % dev)
    router.cmd_raises("ip link set %s up" % dev)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    add_dummy(r1, "d-default")
    add_vrf(r1, "blue", TABLES["blue"])
    add_vrf(r1, "green", TABLES["green"])
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), extra_daemons=["sharpd", "staticd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def set_profile(router, profile):
    "Set the leaf (None: delete it, which means traditional)."
    if profile is None:
        edit_ok(router, "delete", PROFILE)
    else:
        edit_ok(router, *profile_edit(profile))


def running_profile(router):
    "The leaf in mgmtd's running datastore, None when unset."
    data = datastore(router, "running", DEFAULTS)
    value = data.get("frr-defaults:defaults", {}).get("profile")
    return value.split(":")[-1] if value else None


def vrfs():
    "Every VRF of r1 that carries the routes."
    return ["default", "red", "blue", "green"] + _late


def want(profile, vrf, family):
    "resolve-via-default of the VRF: its leaf, else the profile's value."
    return SET.get(vrf, {}).get(family, RESOLVE[profile])


def state(router, vrf, family):
    """What zebra does in the VRF for the family: (resolveViaDefault of
    show nht, the prefix the tracked next hop resolves over or None,
    whether the static route over it is installed)."""
    keyword, _, nexthop, prefix = FAMILY[family]
    cmd = "show %s nht vrf %s json" % (keyword, vrf)
    try:
        nht = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        nht = {}
    table = nht.get(vrf, {}).get("ipv4" if family == 4 else "ipv6", {})
    # a next hop staticd has not registered yet is no "unresolved"
    resolved = None if nexthop in table else "not tracked"
    for resolution in table.get(nexthop, {}).get("resolutions", []):
        if not resolution.get("unresolved"):
            resolved = resolution.get("prefix")
    cmd = "show %s route vrf %s %s json" % (keyword, vrf, prefix)
    try:
        routes = json.loads(router.vtysh_cmd(cmd)).get(prefix, [])
    except ValueError:
        routes = []
    installed = any(route.get("installed") for route in routes)
    return table.get("resolveViaDefault"), resolved, installed


@retry(retry_timeout=40)
def wait_state(router, profile):
    "Every VRF resolves through the default route as its leaf or the profile says."
    wrong = []
    for vrf in vrfs():
        for family in FAMILY:
            on = want(profile, vrf, family)
            expect = (on, FAMILY[family][1] if on else None, on)
            got = state(router, vrf, family)
            if got != expect:
                wrong.append("VRF %s IPv%d: %s, not %s" % (vrf, family, got, expect))
    return None if not wrong else "%s: %s" % (profile, "; ".join(wrong))


def profile_edit(profile):
    value = {"frr-defaults:defaults": {"profile": "frr-defaults:" + profile}}
    return ("merge", DEFAULTS, value)


def nht_tree(families):
    "The router's tree of the leaves of families ({family: on})."
    return {"next-hop-tracking": {LEAF[f]: on for f, on in families.items()}}


def set_leaves(router, vrf, families):
    "Set the leaves of families in the router of vrf's l3vpn, one commit."
    l3vpn_router_merge(router, vrf, nht_tree(families))


def held(router):
    """The leaves mgmtd's running datastore holds, per VRF:
    {vrf: {family: on}}."""
    data = datastore(router, "running", SERVICES).get("frr-services:services", {})
    got = {}
    for entry in data.get("l3vpn", []):
        nht = entry.get("frr-router:router", {}).get("next-hop-tracking", {})
        families = {f: nht[leaf] for f, leaf in LEAF.items() if leaf in nht}
        if families:
            got[entry["name"]] = families
    return got


def held_ok(router):
    "The set leaves are held, whatever the profile, the unset ones not."
    got = held(router)
    assert got == SET, "mgmtd holds %s, not %s" % (got, SET)


def add_late(router):
    "A VRF made now, its leaves unset."
    name = "late%d" % (len(_late) + 1)
    add_vrf(router, name, 1010 + len(_late))
    static_model.config(
        router, "configure terminal\nvrf %s\n%sexit-vrf\n" % (name, ROUTES)
    )
    _late.append(name)


def test_start_in_datacenter(tgen):
    "The section's datacenter reaches the VRFs made before it."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert running_profile(r1) == "datacenter"
    add_vrf(r1, "red", TABLES["red"])
    assert wait_state(r1, "datacenter") is None
    held_ok(r1)


def test_vrf_made_in_datacenter(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    add_late(r1)
    assert wait_state(r1, "datacenter") is None


def test_change_to_traditional(tgen):
    "The leaf deleted: every unset VRF resolves, the set ones do not move."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    set_profile(r1, None)
    assert running_profile(r1) is None
    assert wait_state(r1, "traditional") is None
    held_ok(r1)


def test_vrf_made_in_traditional(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    add_late(r1)
    assert wait_state(r1, "traditional") is None


def test_unset_after_set(tgen):
    """The router of green deleted with its leaves: green follows the
    profile, and set again it holds its leaves again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    leaves = SET.pop("green")
    l3vpn_router_delete(r1, "green", "")
    assert wait_state(r1, "traditional") is None
    held_ok(r1)

    SET["green"] = leaves
    set_leaves(r1, "green", leaves)
    assert wait_state(r1, "traditional") is None
    held_ok(r1)


def test_change_to_datacenter(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    set_profile(r1, "datacenter")
    assert running_profile(r1) == "datacenter"
    assert wait_state(r1, "datacenter") is None
    held_ok(r1)


MRIB_NEXTHOP = "198.51.100.9"


def mrib_state(router):
    """The multicast tracking of MRIB_NEXTHOP in the default VRF:
    (resolveViaDefault, the prefix it resolves over or None)."""
    try:
        nht = json.loads(router.vtysh_cmd("show ip nht mrib json"))
    except ValueError:
        nht = {}
    table = nht.get("default", {}).get("ipv4", {})
    resolved = None if MRIB_NEXTHOP in table else "not tracked"
    for resolution in table.get(MRIB_NEXTHOP, {}).get("resolutions", []):
        if not resolution.get("unresolved"):
            resolved = resolution.get("prefix")
    return table.get("resolveViaDefault"), resolved


@retry(retry_timeout=40)
def wait_mrib(router, profile):
    on = RESOLVE[profile]
    expect = (on, "0.0.0.0/0" if on else None)
    got = mrib_state(router)
    return (
        None
        if got == expect
        else "%s: mrib tracking %s, not %s" % (profile, got, expect)
    )


def test_mrib_tracking(tgen):
    """A next hop tracked in the MRIB of the default VRF, whose leaves are
    unset, only an MRIB default route covering it: the profile moves it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    static_model.config(r1, "configure terminal\nip mroute 0.0.0.0/0 192.0.2.2\n")
    r1.vtysh_cmd("sharp watch nexthop %s mrib" % MRIB_NEXTHOP)
    assert wait_mrib(r1, "datacenter") is None
    for profile in ("traditional", "datacenter"):
        set_profile(r1, profile)
        assert wait_mrib(r1, profile) is None
        assert wait_state(r1, profile) is None
    held_ok(r1)


def test_default_vrf_set(tgen):
    """The default VRF set, IPv4 equal to datacenter, IPv6 against it: both
    held, and traditional moves neither."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    SET["default"] = {4: False, 6: True}
    set_leaves(r1, "default", SET["default"])
    assert wait_state(r1, "datacenter") is None
    held_ok(r1)

    set_profile(r1, "traditional")
    assert running_profile(r1) == "traditional"
    assert wait_state(r1, "traditional") is None
    held_ok(r1)


def test_profile_and_leaves_in_one_transaction(tgen):
    """The profile and red's leaves, set to the new profile's value, in one
    commit: red ends at its leaves, in both directions and families."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    for profile in ("datacenter", "traditional"):
        on = RESOLVE[profile]
        SET["red"] = {4: on, 6: on}
        edits_ok(
            r1,
            [
                profile_edit(profile),
                (
                    "merge",
                    SERVICES,
                    {
                        "frr-services:services": {
                            "l3vpn": [
                                {
                                    "name": "red",
                                    "frr-router:router": nht_tree(SET["red"]),
                                }
                            ]
                        }
                    },
                ),
            ],
        )
        assert running_profile(r1) == profile
        assert wait_state(r1, profile) is None
        held_ok(r1)


def sharp_state(router, vrf):
    "Per family, whether the sharpd route of the VRF is installed."
    got = {}
    for family, prefix in SHARP.items():
        cmd = "show %s route vrf %s %s json" % (FAMILY[family][0], vrf, prefix)
        try:
            routes = json.loads(router.vtysh_cmd(cmd)).get(prefix, [])
        except ValueError:
            routes = []
        got[family] = any(route.get("installed") for route in routes)
    return got


@retry(retry_timeout=40)
def wait_sharp(router, vrf, profile):
    on = RESOLVE[profile]
    got = sharp_state(router, vrf)
    expect = {4: on, 6: on}
    return (
        None
        if got == expect
        else "%s: sharpd routes %s, not %s" % (profile, got, expect)
    )


# per family, the sharpd route and its gateway, covered by the default route only
SHARP = {4: "10.7.7.0/32", 6: "2001:db8:77::/128"}
SHARP_GATEWAY = {4: "198.51.100.7", 6: "2001:db8:ff::7"}


def test_route_without_tracking(tgen):
    """A sharpd route over a gateway only the default route covers, with no
    next hop tracking of it, in an unset VRF: the profile alone installs it
    and takes it out again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    vrf = _late[0]
    for family, prefix in SHARP.items():
        start = prefix.split("/")[0]
        r1.vtysh_cmd(
            "sharp install routes vrf %s %s nexthop %s 1"
            % (vrf, start, SHARP_GATEWAY[family])
        )
    assert wait_sharp(r1, vrf, "traditional") is None
    for profile in ("datacenter", "traditional"):
        set_profile(r1, profile)
        assert wait_sharp(r1, vrf, profile) is None
        assert wait_state(r1, profile) is None


RELOAD = "/usr/lib/frr/frr-reload.py"
RELOAD_FILE = "/tmp/nht-reload.conf"


def reload_file(router, profile, drop, add):
    """The saved configuration as a file to reload: without the leaves of
    the VRFs of drop, with the leaves of add ({vrf: {family: on}}), and the
    profile in the section (None: no leaf)."""
    router.vtysh_cmd("write memory")
    saved = router.cmd_raises("cat " + FRR_CONF)
    text, _, data = saved.partition("\n" + DIVIDER + "\n")
    data = json.loads(data) if data.strip() else {}
    l3vpns = data.setdefault("frr-services:services", {}).setdefault("l3vpn", [])
    for vrf in sorted(set(drop) | set(add)):
        entry = next((e for e in l3vpns if e["name"] == vrf), None)
        if entry is None:
            entry = {"name": vrf}
            l3vpns.append(entry)
        tree = entry.setdefault("frr-router:router", {})
        nht = tree.setdefault("next-hop-tracking", {})
        if vrf in drop:
            for leaf in LEAF.values():
                nht.pop(leaf, None)
        for family, on in add.get(vrf, {}).items():
            nht[LEAF[family]] = on
        if not nht:
            del tree["next-hop-tracking"]
        if not tree:
            del entry["frr-router:router"]
    data.pop("frr-defaults:defaults", None)
    if profile:
        data["frr-defaults:defaults"] = {"profile": "frr-defaults:" + profile}
    return text + "\n" + DIVIDER + "\n" + json.dumps(data, indent=2) + "\n"


def reload(router, mode, text):
    "frr-reload.py --mode on a file with text: its output, it must exit 0."
    write_daemon_file(router, RELOAD_FILE, text)
    status, out, err = router.net.cmd_status(
        "%s --%s %s" % (RELOAD, mode, RELOAD_FILE), warn=False
    )
    assert status == 0, "frr-reload.py --%s exited %d:\n%s%s" % (mode, status, out, err)
    return out


def reload_ok(router, profile, drop, add):
    """Reload the saved configuration changed by drop and add (reload_file()):
    a VRF of drop has its leaves unset and follows profile, one of add has
    the leaves of the file, a false one among them. A second reload of the
    same file leaves every VRF as it was."""
    text = reload_file(router, profile, drop, add)
    reload(router, "reload", text)
    for vrf in drop:
        SET.pop(vrf, None)
    for vrf, families in add.items():
        SET.setdefault(vrf, {}).update(families)
    assert running_profile(router) == (profile if profile else None)
    assert wait_state(router, profile or "traditional") is None
    held_ok(router)

    reload(router, "reload", text)
    assert wait_state(router, profile or "traditional") is None
    held_ok(router)


def test_reload_unsets_dropped_leaves_to_datacenter(tgen):
    """A reload of a file that no longer has a VRF's resolve-via-default
    leaves, true or false, in the default VRF and in a named one, returns
    them to unset: under datacenter they resolve as the profile says, and
    mgmtd holds nothing for them. The leaves the file adds, a false one
    among them, are set."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert running_profile(r1) == "traditional"
    assert SET["default"] == {4: False, 6: True}
    assert SET["blue"] == {4: True, 6: False}
    reload_ok(r1, "datacenter", ["default", "blue"], {_late[0]: {4: False, 6: True}})


def test_reload_unsets_dropped_leaves_to_traditional(tgen):
    """The other way: to traditional, the leaves of red, green and the late
    VRF dropped, IPv4 true and IPv6 false added in the default VRF."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert SET["red"] == {4: True, 6: True}
    reload_ok(r1, None, ["red", "green", _late[0]], {"default": {4: True, 6: False}})


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
