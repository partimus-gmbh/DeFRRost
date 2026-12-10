#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ip nht resolve-via-default and ipv6 nht resolve-via-default against the
profile of defaults (the leaf /frr-defaults:defaults/profile): on in
traditional, off in datacenter, for every VRF whose leaf is unset.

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
- The running configuration writes a set leaf, also when it equals the
  profile's value, and never an unset one.

The tests run in order and each starts from the state the one before left.
"""

import json
import os

import pytest
from lib.mgmt_edit import config, datastore, edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [
    pytest.mark.mgmtd,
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
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), extra_daemons=["staticd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def set_profile(router, profile):
    "Set the leaf (None: delete it, which means traditional)."
    if profile is None:
        edit_ok(router, "delete", PROFILE)
    else:
        value = {"frr-defaults:defaults": {"profile": "frr-defaults:" + profile}}
        edit_ok(router, "merge", DEFAULTS, value)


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


def written(router):
    """The resolve-via-default lines of the running configuration, per VRF
    ("default" for the lines outside a vrf block)."""
    lines = {}
    vrf = "default"
    for line in router.vtysh_cmd("show running-config").splitlines():
        if line.startswith("vrf "):
            vrf = line.split()[1]
        elif line.startswith("exit-vrf"):
            vrf = "default"
        elif "nht resolve-via-default" in line:
            lines.setdefault(vrf, []).append(line.strip())
    return lines


def written_ok(router):
    "The set leaves are written, whatever the profile, the unset ones not."
    expect = {}
    for vrf, families in SET.items():
        for family, on in sorted(families.items()):
            keyword = FAMILY[family][0]
            line = "%s%s nht resolve-via-default" % ("" if on else "no ", keyword)
            expect.setdefault(vrf, []).append(line)
    got = written(router)
    assert got == expect, "the running configuration writes %s, not %s" % (got, expect)


def add_late(router):
    "A VRF made now, its leaves unset."
    name = "late%d" % (len(_late) + 1)
    add_vrf(router, name, 1010 + len(_late))
    config(router, "configure terminal\nvrf %s\n%sexit-vrf\n" % (name, ROUTES))
    _late.append(name)


def test_start_in_datacenter(tgen):
    "The section's datacenter reaches the VRFs made before it."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert running_profile(r1) == "datacenter"
    add_vrf(r1, "red", TABLES["red"])
    assert wait_state(r1, "datacenter") is None
    written_ok(r1)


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
    written_ok(r1)


def test_vrf_made_in_traditional(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    add_late(r1)
    assert wait_state(r1, "traditional") is None


def test_unset_after_set(tgen):
    """no vrf green deletes its leaves: green follows the profile, and set
    again it holds its leaves again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    leaves = SET.pop("green")
    config(r1, "configure terminal\nno vrf green\nvrf green\n%sexit-vrf\n" % ROUTES)
    assert wait_state(r1, "traditional") is None
    written_ok(r1)

    SET["green"] = leaves
    config(
        r1,
        "configure terminal\nvrf green\n no ip nht resolve-via-default\n"
        " ipv6 nht resolve-via-default\nexit-vrf\n",
    )
    assert wait_state(r1, "traditional") is None
    written_ok(r1)


def test_change_to_datacenter(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    set_profile(r1, "datacenter")
    assert running_profile(r1) == "datacenter"
    assert wait_state(r1, "datacenter") is None
    written_ok(r1)


def test_default_vrf_set(tgen):
    """The default VRF set, IPv4 equal to datacenter, IPv6 against it: both
    written, and traditional moves neither."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    SET["default"] = {4: False, 6: True}
    config(
        r1,
        "configure terminal\nno ip nht resolve-via-default\n"
        "ipv6 nht resolve-via-default\n",
    )
    assert wait_state(r1, "datacenter") is None
    written_ok(r1)

    set_profile(r1, "traditional")
    assert running_profile(r1) == "traditional"
    assert wait_state(r1, "traditional") is None
    written_ok(r1)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
