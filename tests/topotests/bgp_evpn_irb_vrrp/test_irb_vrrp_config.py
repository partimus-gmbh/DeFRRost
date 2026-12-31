#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
redundancy-mode vrrp in the model, and a vrrp set that no vrrpd elects.

The commits the YANG musts and zebra's candidate checks refuse, with their
messages, and every value of every leaf of the vrrp container accepted
and read back, the IPv4 version after inheritance (vrrp/ipv4-version)
with it. They go to a bridge domain bd300 of gw1 that no device carries,
and a refused one leaves the running configuration and what gw1
advertises as they were.

Then the gateway pair with its vrrp set in VNI 100. vrrpd runs on
neither gateway, so neither serves the set: its devices are protodown
for the services engine, it reads standby with
both families in initialize, and only the unique routes reach the spine.
Next to it an all-active set and an external-vrrp set serve as before.
A change of the mode, the set's removal and a device made after the
configuration each move the protodown that zebra holds.
"""

import itertools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config_loads_ok
from lib.topogen import get_topogen

from vrrp_common import (
    GATEWAYS,
    GROUP_ID,
    MODULE,
    ROOT,
    ROUTED_VNI,
    VMAC4_200,
    VNI,
    VPLS,
    VRRP_DEV4,
    VRRP_MAC4,
    VRRP_MAC6,
    VRRP_MODE,
    add_macvlan,
    addr,
    check_addresses,
    device_addrs,
    FAMILY_DEV,
    anycast_oper,
    bd,
    check_held,
    check_routes,
    check_set_state,
    check_standby,
    check_std,
    check_std_all,
    check_vteps,
    datastore,
    edit_ok,
    edit_refused,
    edits_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    node_dataplane,
    set_leaf,
    start,
    vip,
    vip6,
    VLL,
    vrrp_oper,
    vpls,
    vpls_merge,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# no gateway runs vrrpd: no node elects the set (test_irb_vrrp_election.py
# runs it on both)
VRRPD = ()

MODEL_VNI = 300
MODEL_BD = VPLS.format(bd(MODEL_VNI))
V4 = "10.0.30.1"
V6 = "2001:db8:30::1"
LL = "fe80::30:1"


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=VRRPD)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# the model, on bridge domain bd300 of gw1
#


def model_set(vrrp=None, fam="46", **kw):
    """A vrrp set of bd300 with the addresses of fam ("4", "6", "46"), vrrp
    the vrrp container without group-id (None: none at all), kw more
    leaves of the set."""
    s = {"name": "g", "redundancy-mode": "vrrp"}
    if vrrp is not None:
        s["vrrp"] = dict({"group-id": GROUP_ID}, **vrrp)
    if "4" in fam:
        s["ipv4"] = [V4]
    if "6" in fam:
        s["ipv6"] = {"link-local": LL, "address": [V6]}
    s.update(kw)
    return s


def model_irb(sets, uoi="svi", **kw):
    irb = {
        "dataplane": {"linux": {"unique-on-interface": uoi}},
        "unique": {
            "ipv4": {"address": ["10.0.30.11/24"]},
            "ipv6": {"address": ["2001:db8:30::11/64"]},
        },
        "anycast": sets,
    }
    irb.update(kw)
    return irb


def model_merge(irb):
    v = vpls(MODEL_VNI, irb)
    return vpls_merge(MODEL_VNI, {"vrf": v["vrf"], "domain": v["domain"], "irb": irb})


def model_refused(irb, message):
    "Creating bd300 with irb is refused with message, nothing changes."
    tgen = _tgen()
    edit_refused(
        tgen.gears["gw1"],
        "merge",
        ROOT,
        model_merge(irb),
        message,
        ROOT,
        unchanged=lambda: expect(check_std, tgen, "gw1"),
    )


def read_vrrp(node, name="g"):
    """The vrrp container of set name of bd300 in the running configuration
    with its defaults, and the set's operational vrrp leaves."""
    xpath = "%s/irb/anycast[name='%s']" % (MODEL_BD, name)
    out = node.vtysh_cmd(
        "show mgmt get-data %s datastore running only-config with-defaults all json"
        % xpath,
        isjson=True,
    )
    cfg = {}
    for v in out.get(MODULE, {}).get("vpls", []):
        for a in v.get("irb", {}).get("anycast", []):
            if a["name"] == name:
                cfg = a.get("vrrp", {})
    return cfg, vrrp_oper(node, MODEL_VNI, name)


def model_accepted(irb, check=None):
    """Creating bd300 with irb commits. check(node) runs against it, then
    bd300 goes again."""
    gw1 = _tgen().gears["gw1"]
    edit_ok(gw1, "merge", ROOT, model_merge(irb))
    try:
        if check:
            check(gw1)
    finally:
        edit_ok(gw1, "remove", MODEL_BD)


DEFAULTS = {
    "group-id": GROUP_ID,
    "version": "3",
    "priority": 100,
    "preempt": True,
    "advertisement-interval": 100,
    "checksum-ipv4-pseudo-header": True,
    "admin-state": "enable",
    "ipv4": {"advertisement-family": "ipv4", "mac": "auto"},
    "ipv6": {"mac": "auto"},
}


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_vrrpd_runs_nowhere():
    "vrrpd runs on neither gateway."
    tgen = _tgen()
    for gw in GATEWAYS:
        assert "vrrpd" not in tgen.gears[gw].vtysh_cmd("show daemons"), "vrrpd on " + gw


def test_config():
    "Both gateways take the vrrp set and the routed bridge domain."
    tgen = _tgen()
    for gw in GATEWAYS:
        edit_ok(tgen.gears[gw], "merge", ROOT, gateway_services(gw))
    expect(check_std_all, tgen)


def test_no_vrrpd_serves_nothing():
    """No node serves the vrrp set without vrrpd. The set's macvlans are
    protodown for the services engine in the kernel and in zebra, the set
    reads standby with both
    families in initialize and the detail "vrrpd is not connected", the
    spine has the unique routes of VNI 100 and no route for a VRRP MAC.
    The MACs of the set are those of its group-id, the IPv4 version 3."""
    tgen = _tgen()
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        expect(check_held, node)
        expect(check_standby, node)
        a = anycast_oper(node, VNI)
        assert a.get("oper-mac-ipv4") == VRRP_MAC4, a
        assert a.get("oper-mac-ipv6") == VRRP_MAC6, a
        assert a["vrrp"].get("ipv4-version") == 3, a
    expect(check_std_all, tgen)


def test_admin_state_disable():
    "admin-state disable keeps the set standing by, its devices protodown."
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    path = "irb/anycast[name=gw]/vrrp/admin-state"
    set_leaf(gw1, VNI, path, "disable")
    expect(check_standby, gw1)
    expect(check_held, gw1)
    expect(check_std, tgen, "gw1")
    set_leaf(gw1, VNI, path, "enable")
    expect(check_standby, gw1)
    expect(check_held, gw1)


def set_mode(node, mode):
    """redundancy-mode of set gw in VNI 100 on node. Leaving vrrp takes
    the vrrp container with it in the same commit and keeps the set's MACs
    with auto-mac-id equal to the group-id, which a vrrp set ignores."""
    a = {"name": "gw", "redundancy-mode": mode, "auto-mac-id": GROUP_ID}
    if mode == "vrrp":
        a["vrrp"] = {"group-id": GROUP_ID}
    edits = [("merge", ROOT, vpls_merge(VNI, {"irb": {"anycast": [a]}}))]
    if mode != "vrrp":
        edits.insert(
            0, ("remove", VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']/vrrp", None)
        )
    edits_ok(node, edits)


# the set's addresses as the dataplane put them on its devices
SET_PREFIXES = {
    "ipv4": (vip(VNI) + "/32",),
    "ipv6": (VLL + "/64", vip6(VNI) + "/128"),
}


@pytest.mark.parametrize("mode", ["all-active", "external-vrrp"])
def test_mode_change(mode):
    """From vrrp to mode, the devices come out of protodown and the set
    serves both families as mode says. zebra took the set's addresses off
    the devices of the node that did not serve and gives no address back
    when the set leaves vrrp: the operator (or for external-vrrp the
    outside program) puts them on. Back to vrrp, zebra holds the devices
    protodown again, takes the addresses off and the set's routes go."""
    tgen = _tgen()
    gw1, spine = tgen.gears["gw1"], tgen.gears["spine"]
    set_mode(gw1, mode)
    for fam, prefixes in SET_PREFIXES.items():
        have = device_addrs(gw1, FAMILY_DEV[fam])
        for p in prefixes:
            if p.split("/")[0] not in have:
                addr(gw1, FAMILY_DEV[fam], p)
    expect(check_held, gw1, down=False)
    expect(check_set_state, gw1, VNI, "advertised", "anycast")
    expect(
        check_routes,
        spine,
        gw1,
        {VNI: [VRRP_MAC4, VRRP_MAC6], ROUTED_VNI: [VMAC4_200]},
    )
    set_mode(gw1, "vrrp")
    expect(check_held, gw1)
    expect(check_standby, gw1)
    for fam in SET_PREFIXES:
        expect(check_addresses, gw1, fam, False)
    expect(check_std, tgen, "gw1")


def test_set_removed_and_back():
    """Removing the vrrp set, and then the whole bridge domain, gives the
    devices back. Configured again, zebra holds them again."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    edit_ok(gw1, "remove", VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']")
    expect(check_held, gw1, down=False)
    edit_ok(gw1, "merge", ROOT, gateway_services("gw1"))
    expect(check_held, gw1)
    expect(check_standby, gw1)
    edit_ok(gw1, "remove", VPLS.format(bd(VNI)))
    expect(check_held, gw1, down=False)
    edit_ok(gw1, "merge", ROOT, gateway_services("gw1"))
    expect(check_held, gw1)
    expect(check_standby, gw1)
    expect(check_std, tgen, "gw1")


def test_device_after_config():
    """A macvlan made after the configuration is protodown once zebra sees
    it, and a recreated one again: zebra holds what the set's MAC names,
    not what it once found."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    gw1.cmd_raises("ip link del %s" % VRRP_DEV4)
    expect(check_set_state, gw1, VNI, "no-device", "anycast")
    add_macvlan(gw1, VRRP_DEV4, "vlan%d" % VNI, VRRP_MAC4, mode=VRRP_MODE)
    addr(gw1, VRRP_DEV4, vip(VNI) + "/32")
    expect(check_held, gw1)
    expect(check_standby, gw1)
    expect(check_std, tgen, "gw1")


@pytest.mark.parametrize("mode", ["all-active", "external-vrrp"])
def test_next_to_other_mode(mode):
    """A second set of mode in the same IRB, on its own macvlan, serves
    while the vrrp set stands by: the vrrp rule is per set."""
    tgen = _tgen()
    gw1, spine = tgen.gears["gw1"], tgen.gears["spine"]
    mac = "00:00:5e:00:01:07"
    add_macvlan(gw1, "o100", "vlan%d" % VNI, mac)
    addr(gw1, "o100", "10.0.100.7/32")
    other = {
        "name": "other",
        "redundancy-mode": mode,
        "auto-mac-id": 7,
        "ipv4": ["10.0.100.7"],
    }
    edit_ok(gw1, "merge", ROOT, vpls_merge(VNI, {"irb": {"anycast": [other]}}))
    try:
        expect(check_set_state, gw1, VNI, "advertised", "anycast", "other")
        expect(check_routes, spine, gw1, {VNI: [mac], ROUTED_VNI: [VMAC4_200]})
        expect(check_standby, gw1)
        expect(check_held, gw1)
        expect(check_held, gw1, devs=("o100",), down=False)
    finally:
        edit_ok(gw1, "remove", VPLS.format(bd(VNI)) + "/irb/anycast[name='other']")
        gw1.cmd_raises("ip link del o100")
    expect(check_std, tgen, "gw1")


#
# the model
#


def test_leaf_defaults():
    "A vrrp set with only its group-id reads every default back."

    def check(node):
        cfg, oper = read_vrrp(node)
        for k, v in DEFAULTS.items():
            assert cfg.get(k) == v, "%s: %s, expected %s (%s)" % (k, cfg.get(k), v, cfg)
        assert oper.get("ipv4-version") == 3, oper

    model_accepted(model_irb([model_set({})]), check)


LEAF_VALUES = [
    ("version", "2"),
    ("version", "3"),
    ("priority", 1),
    ("priority", 254),
    ("preempt", True),
    ("preempt", False),
    ("advertisement-interval", 1),
    ("advertisement-interval", 100),
    ("advertisement-interval", 4095),
    ("checksum-ipv4-pseudo-header", True),
    ("checksum-ipv4-pseudo-header", False),
    ("admin-state", "enable"),
    ("admin-state", "disable"),
    ("ipv4/version", "2"),
    ("ipv4/version", "3"),
    ("ipv4/advertisement-family", "ipv4"),
    ("ipv4/advertisement-family", "ipv6"),
]


@pytest.mark.parametrize(
    "leaf,value", LEAF_VALUES, ids=["%s=%s" % lv for lv in LEAF_VALUES]
)
def test_leaf_value(leaf, value):
    """Each value of each leaf of a dual-stack set is taken and read back.
    The interval is a whole second where the IPv4 instance speaks 2."""
    vrrp = {}
    node = vrrp
    parts = leaf.split("/")
    for p in parts[:-1]:
        node = node.setdefault(p, {})
    node[parts[-1]] = value
    if value == "2":
        vrrp["advertisement-interval"] = 200

    def check(n):
        cfg, _ = read_vrrp(n)
        got = cfg
        for p in parts:
            got = got.get(p, {})
        assert got == value, "%s: %s, expected %s (%s)" % (leaf, got, value, cfg)

    model_accepted(model_irb([model_set(vrrp)]), check)


VERSIONS = (None, "2", "3")
AF = (None, "ipv4", "ipv6")

# the messages of the musts of the vrrp container, in their schema order
MSG_V4_ONLY = "VRRP version 2 and ipv4/version apply to IPv4 only"
MSG_INTERVAL = "VRRP version 2 carries the interval in seconds."
MSG_SLOW = (
    "VRRP version 3 carries at most 4095 centiseconds, and IPv6 always speaks"
    " version 3."
)
MSG_CHECKSUM = "checksum-ipv4-pseudo-header only applies to VRRP version 3 for IPv4."
MSG_AF = (
    "ipv4 advertisement-family ipv6 needs IPv4 addresses, and the IPv6 instance"
    " speaks version 3."
)


def vrrp_of(version=None, v4=None, af=None, **more):
    "A vrrp container: version, ipv4/version v4, ipv4/advertisement-family af."
    vrrp = dict(more)
    if version:
        vrrp["version"] = version
    if v4:
        vrrp.setdefault("ipv4", {})["version"] = v4
    if af:
        vrrp.setdefault("ipv4", {})["advertisement-family"] = af
    return vrrp


def refusal(fam, vrrp):
    """The message the model refuses a set of the families fam with vrrp
    with, None if it takes it: the rules of DESIGN 5.3 as a table, the first
    rule that fails in the schema order of the musts."""
    v4 = vrrp.get("ipv4", {}).get("version")
    version = vrrp.get("version", "3")
    af = vrrp.get("ipv4", {}).get("advertisement-family", "ipv4")
    speaks2 = v4 == "2" or (v4 is None and version == "2")
    has4 = "4" in fam
    if not has4 and (version == "2" or v4):
        return MSG_V4_ONLY
    if speaks2 and vrrp.get("advertisement-interval", 100) % 100:
        return MSG_INTERVAL
    if vrrp.get("advertisement-interval", 100) > 4095 and not (
        speaks2 and "6" not in fam
    ):
        return MSG_SLOW
    if not vrrp.get("checksum-ipv4-pseudo-header", True) and not (
        has4 and af == "ipv4" and not speaks2
    ):
        return MSG_CHECKSUM
    if af == "ipv6" and not (has4 and not speaks2):
        return MSG_AF
    return None


def ipv4_version(fam, vrrp):
    "vrrp/ipv4-version of a set the model takes: absent without an IPv4 instance."
    ip4 = vrrp.get("ipv4", {})
    if "4" not in fam or ip4.get("advertisement-family") == "ipv6":
        return None
    return int(ip4.get("version") or vrrp.get("version") or "3")


def model_case(fam, vrrp):
    """The set of fam with vrrp on bd300: refused with the message of
    refusal(), or taken with vrrp/ipv4-version as ipv4_version() says and
    both families' states initialize."""
    irb = model_irb([model_set(vrrp, fam)])
    message = refusal(fam, vrrp)
    if message:
        model_refused(irb, message)
        return

    def check(node):
        _, oper = read_vrrp(node)
        want = ipv4_version(fam, vrrp)
        assert oper.get("ipv4-version") == want, "ipv4-version %s, expected %s: %s" % (
            oper.get("ipv4-version"),
            want,
            oper,
        )
        for f, state in (("4", "ipv4-state"), ("6", "ipv6-state")):
            want = "initialize" if f in fam else None
            assert oper.get(state) == want, "%s %s, expected %s: %s" % (
                state,
                oper.get(state),
                want,
                oper,
            )

    model_accepted(irb, check)


FAMS = ("4", "6", "46")
MATRIX = list(itertools.product(FAMS, VERSIONS, VERSIONS))


@pytest.mark.parametrize("fam,version,v4", MATRIX, ids=["%s-%s-%s" % c for c in MATRIX])
def test_version_matrix(fam, version, v4):
    """version unset, 2, 3 against ipv4/version unset, 2, 3 for an IPv4
    only, an IPv6 only and a dual-stack set. Without IPv4 addresses a
    version 2 on the set or any ipv4/version is refused, everything else
    is taken and vrrp/ipv4-version reads ipv4/version, else version, else
    3 (absent without IPv4)."""
    model_case(fam, vrrp_of(version, v4, **{"advertisement-interval": 200}))


@pytest.mark.parametrize("fam,version,v4", MATRIX, ids=["%s-%s-%s" % c for c in MATRIX])
def test_interval_follows_ipv4_version(fam, version, v4):
    """An interval of 150 cs is refused exactly where the IPv4 version
    after inheritance is 2: under version 2 with ipv4/version 3 taken,
    under version 3 with ipv4/version 2 refused, under version 2 on an
    IPv6 only set refused for the version itself."""
    model_case(fam, vrrp_of(version, v4, **{"advertisement-interval": 150}))


@pytest.mark.parametrize("fam,version,v4", MATRIX, ids=["%s-%s-%s" % c for c in MATRIX])
def test_slowest_interval(fam, version, v4):
    """The 255 seconds that version 2 can carry are taken where nothing
    speaks version 3 beside it."""
    model_case(fam, vrrp_of(version, v4, **{"advertisement-interval": 25500}))


CHECKSUM = list(itertools.product(FAMS, VERSIONS, VERSIONS, AF))


@pytest.mark.parametrize(
    "fam,version,v4,af", CHECKSUM, ids=["%s-%s-%s-%s" % c for c in CHECKSUM]
)
def test_checksum_follows_ipv4_instance(fam, version, v4, af):
    """checksum-ipv4-pseudo-header false is taken only for an IPv4
    instance at version 3 after inheritance: refused without IPv4
    addresses, with IPv4 at version 2, and with ipv4/advertisement-family
    ipv6 (no IPv4 packet is sent)."""
    more = {"checksum-ipv4-pseudo-header": False, "advertisement-interval": 200}
    model_case(fam, vrrp_of(version, v4, af, **more))


@pytest.mark.parametrize(
    "fam,version,v4,af", CHECKSUM, ids=["%s-%s-%s-%s" % c for c in CHECKSUM]
)
def test_advertisement_family(fam, version, v4, af):
    """ipv4/advertisement-family ipv6 is refused without IPv4 addresses and
    with IPv4 at version 2 (its own or inherited), taken for an IPv4 only
    and a dual-stack set otherwise. Then the set has no IPv4 instance:
    vrrp/ipv4-version is absent, and both states read the IPv6
    instance's."""
    model_case(fam, vrrp_of(version, v4, af, **{"advertisement-interval": 200}))


def test_refuse_without_group_id():
    "vrrp-without-group-id: group-id is mandatory, also without the vrrp container."
    irb = model_irb([dict(model_set(None), vrrp={"priority": 200})])
    model_refused(irb, 'Mandatory node "group-id"')
    model_refused(model_irb([model_set(None)]), 'Mandatory node "group-id"')


@pytest.mark.parametrize("mode", [None, "all-active", "external-vrrp"])
def test_refuse_vrrp_settings_without_vrrp_mode(mode):
    "vrrp-settings-without-vrrp-mode: the vrrp container needs redundancy-mode vrrp."
    s = model_set({})
    if mode:
        s["redundancy-mode"] = mode
    else:
        del s["redundancy-mode"]
    s["ipv6"] = {"address": [V6], "link-local": LL}
    model_refused(model_irb([s]), "When condition")


def test_refuse_ipv6_without_link_local():
    """IPv6 addresses of a vrrp set need an explicit link-local: auto and
    none are refused, a set with only a link-local is taken, and an
    all-active set needs none."""
    msg = "VRRPv3 needs an IPv6 link-local for further IPv6 addresses."
    for ll in (None, "auto", "none"):
        s = model_set({}, "6")
        s["ipv6"] = {"address": [V6]}
        if ll:
            s["ipv6"]["link-local"] = ll
        model_refused(model_irb([s]), msg)
    s = model_set({}, "6")
    s["ipv6"] = {"link-local": LL}
    model_accepted(model_irb([s]))
    model_accepted(model_irb([{"name": "g", "ipv6": {"address": [V6]}}]))


MAC_M = "02:00:00:00:30:01"
MAC_N = "02:00:00:00:30:02"


@pytest.mark.parametrize("mode", ["vrrp", "all-active", "external-vrrp"])
def test_explicit_mac(mode):
    "An explicit mac is taken on a set of every redundancy-mode, for its family."
    s = model_set({} if mode == "vrrp" else None, "4", mac=MAC_M)
    s["redundancy-mode"] = mode

    def check(node):
        o = anycast_oper(node, MODEL_VNI, "g")
        assert o.get("oper-mac-ipv4") == MAC_M and "oper-mac-ipv6" not in o, o
        assert o.get("mac-origin") == "configured", o

    model_accepted(model_irb([s]), check)


def check_macs_of(node, mac4, mac6, origin):
    "The operational MACs of set g and where they come from, None for an absent one."
    o = anycast_oper(node, MODEL_VNI, "g")
    got = (o.get("oper-mac-ipv4"), o.get("oper-mac-ipv6"), o.get("mac-origin"))
    if got != (mac4, mac6, origin):
        return "%s, expected %s" % (got, (mac4, mac6, origin))
    return None


OVER6 = {"advertisement-family": "ipv6"}


@pytest.mark.parametrize("fam", ["46", "4"])
def test_virtual_mac_leaves(fam):
    """mac, vrrp/ipv4/mac and vrrp/ipv6/mac of a set with one master for both
    families, each unset, set, changed and removed: the operational MACs
    follow. An IPv4-only set shows the MAC of its IPv6 device too."""
    gw1 = _tgen().gears["gw1"]
    path = MODEL_BD + "/irb/anycast[name='g']"
    edit_ok(
        gw1, "merge", ROOT, model_merge(model_irb([model_set({"ipv4": OVER6}, fam)]))
    )

    def leaf(name, value):
        node = {"name": "g"}
        if name == "mac":
            node["mac"] = value
        else:
            node["vrrp"] = {name.split("/")[1]: {"mac": value}}
        irb = {"irb": {"anycast": [node]}}
        edit_ok(gw1, "merge", ROOT, vpls_merge(MODEL_VNI, irb))

    def unset(name):
        edit_ok(gw1, "remove", "%s/%s" % (path, name))

    def macs(mac4, mac6, origin="configured"):
        expect(check_macs_of, gw1, mac4, mac6, origin)

    try:
        macs(VRRP_MAC4, VRRP_MAC6, "auto")
        leaf("mac", MAC_M)
        macs(MAC_M, MAC_M)
        # a written auto is the default: mac holds
        leaf("vrrp/ipv4/mac", "auto")
        macs(MAC_M, MAC_M)
        leaf("mac", MAC_N)
        macs(MAC_N, MAC_N)
        unset("mac")
        macs(VRRP_MAC4, VRRP_MAC6, "auto")

        leaf("vrrp/ipv4/mac", MAC_M)
        macs(MAC_M, VRRP_MAC6)
        leaf("vrrp/ipv4/mac", MAC_N)
        macs(MAC_N, VRRP_MAC6)
        leaf("vrrp/ipv4/mac", "ipv6")
        macs(VRRP_MAC6, VRRP_MAC6)
        leaf("vrrp/ipv6/mac", MAC_M)
        macs(MAC_M, MAC_M)
        leaf("vrrp/ipv6/mac", MAC_N)
        macs(MAC_N, MAC_N)
        unset("vrrp/ipv4/mac")
        macs(VRRP_MAC4, MAC_N)
        unset("vrrp/ipv6/mac")
        macs(VRRP_MAC4, VRRP_MAC6, "auto")
    finally:
        edit_ok(gw1, "remove", MODEL_BD)


def with_unique(irb, mac):
    irb["unique"]["mac"] = mac
    return irb


def set_macs(mac4=None, mac6=None, over6=False, fam="46", **kw):
    "The set g with vrrp/ipv4/mac mac4 and vrrp/ipv6/mac mac6."
    vrrp = {"ipv4": dict(OVER6) if over6 else {}}
    if mac4:
        vrrp["ipv4"]["mac"] = mac4
    if mac6:
        vrrp["ipv6"] = {"mac": mac6}
    return model_set({k: v for k, v in vrrp.items() if v}, fam, **kw)


ONE_DEVICE = "Anycast set g of vpls %s has one MAC for both address families" % bd(
    MODEL_VNI
)
BOTH_FORMS = "mac is the MAC of every address family of the set"
IPV6_VALUE = "ipv4 mac ipv6 needs ipv4 advertisement-family ipv6."
NO_IPV4 = "ipv4 mac needs IPv4 addresses."
NO_IPV6 = "ipv6 mac needs IPv6 addresses or ipv4 advertisement-family ipv6."
UNIQUE_MAC = "Anycast set g of vpls %s uses the unique MAC %s" % (bd(MODEL_VNI), MAC_M)
# another set of the irb with MAC_M
OTHER = {"name": "a", "mac": MAC_M, "ipv4": ["10.0.30.2"]}
OTHER_MAC = "Anycast sets a and g of vpls %s both use MAC %s" % (bd(MODEL_VNI), MAC_M)


@pytest.mark.parametrize(
    "irb, message",
    [
        (lambda: [set_macs(MAC_N, fam="4", mac=MAC_M)], BOTH_FORMS),
        (lambda: [set_macs(None, MAC_N, fam="6", mac=MAC_M)], BOTH_FORMS),
        (lambda: [set_macs("ipv6")], IPV6_VALUE),
        (lambda: [set_macs(mac=MAC_M)], ONE_DEVICE),
        (lambda: [set_macs(MAC_M, MAC_M)], ONE_DEVICE),
        (lambda: [set_macs(VRRP_MAC6)], ONE_DEVICE),
        (lambda: [set_macs(MAC_M, fam="6")], NO_IPV4),
        (lambda: [set_macs(None, MAC_M, fam="4")], NO_IPV6),
        (lambda: [OTHER, set_macs(MAC_M, MAC_N)], OTHER_MAC),
        (lambda: [OTHER, set_macs(MAC_N, MAC_M)], OTHER_MAC),
        (lambda: [OTHER, set_macs(None, MAC_M, over6=True, fam="4")], OTHER_MAC),
    ],
    ids=[
        "mac-and-ipv4",
        "mac-and-ipv6",
        "ipv6-without-family-ipv6",
        "mac-for-two-masters",
        "one-mac-for-two-masters",
        "the-other-familys-automatic-mac",
        "ipv4-without-ipv4",
        "ipv6-without-ipv6",
        "ipv4-of-another-set",
        "ipv6-of-another-set",
        "carrier-of-another-set",
    ],
)
def test_refuse_virtual_macs(irb, message):
    "A MAC setting that names no device, or one device for two owners."
    model_refused(model_irb(irb()), message)


@pytest.mark.parametrize(
    "sets",
    [
        lambda: [set_macs(MAC_M, MAC_N)],
        lambda: [set_macs(MAC_M, MAC_M, over6=True)],
        lambda: [set_macs("ipv6", MAC_M, over6=True)],
        lambda: [set_macs(over6=True, mac=MAC_M)],
        lambda: [set_macs(None, MAC_M, over6=True, fam="4")],
        lambda: [set_macs("auto", "auto", over6=True, mac=MAC_M)],
        lambda: [OTHER, set_macs(MAC_N)],
    ],
    ids=[
        "family-macs",
        "one-mac-one-master",
        "ipv4-as-ipv6",
        "mac-one-master",
        "carrier",
        "mac-beside-written-auto",
        "beside-another-set",
    ],
)
def test_accept_virtual_macs(sets):
    "The neighbours of the refusals are taken."
    model_accepted(model_irb(sets()))


@pytest.mark.parametrize("who", ["ipv4", "ipv6", "carrier", "mac"])
def test_refuse_the_unique_mac(who):
    "A MAC of the set, its address-less device's too, is not the unique MAC."
    s = {
        "ipv4": lambda: set_macs(MAC_M),
        "ipv6": lambda: set_macs(None, MAC_M),
        "carrier": lambda: set_macs(None, MAC_M, over6=True, fam="4"),
        "mac": lambda: set_macs(fam="4", mac=MAC_M),
    }[who]()
    model_refused(with_unique(model_irb([s]), MAC_M), UNIQUE_MAC)
    model_accepted(with_unique(model_irb([s]), MAC_N))


NO_STATION = ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01")


@pytest.mark.parametrize("mac", NO_STATION)
@pytest.mark.parametrize("where", ["unique", "all-active", "vrrp", "ipv4", "ipv6"])
def test_refuse_a_mac_of_no_station(where, mac):
    "Zero, broadcast and multicast are refused wherever a MAC of the irb is set."
    irb = {
        "unique": lambda: with_unique(model_irb([set_macs()]), mac),
        "all-active": lambda: model_irb([{"name": "g", "mac": mac, "ipv4": [V4]}]),
        "vrrp": lambda: model_irb([set_macs(fam="4", mac=mac)]),
        "ipv4": lambda: model_irb([set_macs(mac)]),
        "ipv6": lambda: model_irb([set_macs(None, mac)]),
    }[where]()
    model_refused(irb, mac)


@pytest.mark.parametrize("mode", ["vrrp", "all-active"])
def test_unique_on_interface_macvlan(mode):
    """A vrrp set needs unique-on-interface svi. The same layout with an
    all-active set is taken."""
    s = model_set({} if mode == "vrrp" else None, "4")
    if mode != "vrrp":
        s["redundancy-mode"] = mode
        s["mac"] = "02:00:00:00:30:01"
    irb = model_irb([s], uoi="macvlan", **{"unsolicited-neighbor-learning": "enable"})
    irb["unique"]["mac"] = "02:00:00:00:30:11"
    if mode == "vrrp":
        model_refused(irb, "redundancy-mode vrrp needs 'unique-on-interface svi'.")
    else:
        model_accepted(irb)


def test_loadshare_two_auto_macs():
    """loadshare-two-auto-macs: two vrrp sets with group-ids 2 and 3 are
    taken, each with the MACs of its group-id, whatever auto-mac-id says."""
    a = model_set({}, "4", name="a", **{"auto-mac-id": 9})
    b = model_set({"group-id": 3}, "4", name="b", ipv4=["10.0.30.2"])

    def check(node):
        for name, gid in (("a", 2), ("b", 3)):
            o = anycast_oper(node, MODEL_VNI, name)
            assert o.get("oper-mac-ipv4") == "00:00:5e:00:01:%02x" % gid, o

    model_accepted(model_irb([a, b]), check)


def test_advertisement_family_ipv6_macs():
    """ipv4/advertisement-family ipv6 changes no MAC: the IPv4 addresses
    keep 00:00:5e:00:01:<group-id>, the IPv6 ones 00:00:5e:00:02:<group-id>."""
    s = model_set({"ipv4": {"advertisement-family": "ipv6"}})

    def check(node):
        o = anycast_oper(node, MODEL_VNI, "g")
        assert (
            o.get("oper-mac-ipv4") == VRRP_MAC4 and o.get("oper-mac-ipv6") == VRRP_MAC6
        ), o

    model_accepted(model_irb([s]), check)


UNIQUE_V4 = "IPv4 anycast addresses need a unique IPv4 address"


@pytest.mark.parametrize(
    "af, other, accepted",
    [
        (None, False, False),
        ("ipv4", False, False),
        ("ipv6", False, True),
        ("ipv6", True, False),
    ],
)
def test_unique_ipv4_against_advertisement_family(af, other, accepted):
    """With unique-on-interface svi and no unique IPv4 address, an IPv4
    vrrp set is taken only at ipv4/advertisement-family ipv6, whose IPv4
    addresses this node resolves from no SVI address: unset and ipv4 are
    refused, and so is ipv6 next to an all-active IPv4 set (other)."""
    vrrp = {"ipv4": {"advertisement-family": af}} if af else {}
    sets = [model_set(vrrp, "4")]
    if other:
        sets.append({"name": "aa", "auto-mac-id": 9, "ipv4": ["10.0.30.2"]})
    irb = model_irb(sets)
    del irb["unique"]["ipv4"]
    if accepted:
        model_accepted(irb)
    else:
        model_refused(irb, UNIQUE_V4)


@pytest.mark.parametrize("fams", [("46", "46"), ("4", "6"), ("6", "4")])
def test_refuse_group_id_twice(fams):
    """Two vrrp sets of one IRB with the same group-id are refused, also
    when their families differ and so their MACs do."""
    a = model_set({}, fams[0], name="a")
    b = model_set({}, fams[1], name="b")
    if "4" in fams[1]:
        b["ipv4"] = ["10.0.30.2"]
    if "6" in fams[1]:
        b["ipv6"] = {"link-local": "fe80::30:2", "address": ["2001:db8:30::2"]}
    model_refused(
        model_irb([a, b]),
        "Anycast sets a and b of vpls %s both use VRRP group-id %d"
        % (bd(MODEL_VNI), GROUP_ID),
    )


def test_group_id_twice_in_two_irbs():
    "The same group-id in two bridge domains is taken: vrrpd keys a router by its SVI."
    gw1 = _tgen().gears["gw1"]
    model_accepted(model_irb([model_set({})]), lambda n: expect(check_standby, gw1))


def test_group_id_against_auto_mac_id():
    """A vrrp set with group-id 2 next to an all-active set with
    auto-mac-id 2 shares its MAC: refused as any two sets with one MAC."""
    a = model_set({}, "4", name="a")
    b = {"name": "b", "auto-mac-id": GROUP_ID, "ipv4": ["10.0.30.2"]}
    model_refused(model_irb([a, b]), "both use MAC %s" % VRRP_MAC4)


def test_carrier_against_auto_mac_id():
    """An IPv4-only vrrp set with group-id 2 that advertises over IPv6 has
    the IPv6 MAC of group 2 on its carrier device. An external-vrrp IPv6
    set with auto-mac-id 2 next to it shares that MAC: refused."""
    a = model_set({"ipv4": {"advertisement-family": "ipv6"}}, "4", name="a")
    b = {
        "name": "b",
        "redundancy-mode": "external-vrrp",
        "auto-mac-id": GROUP_ID,
        "ipv6": {"link-local": "fe80::30:2", "address": ["2001:db8:30::2"]},
    }
    model_refused(
        model_irb([a, b]),
        "Anycast sets a and b of vpls %s both use MAC %s" % (bd(MODEL_VNI), VRRP_MAC6),
    )


def many_addresses(fam, n):
    "n addresses of bd300 of the family fam (4 or 6) besides V4 and V6."
    if fam == "4":
        return ["10.30.%d.%d" % (100 + i // 250, i % 250 + 1) for i in range(n)]
    return ["2001:db8:30:1::%x" % (i + 1) for i in range(n)]


@pytest.mark.parametrize("fam", ["4", "6"])
def test_refuse_more_than_255_addresses(fam):
    """An advertisement counts a family's addresses in 8 bits: a vrrp set
    with 256 addresses of a family is refused, IPv6 counting the virtual
    link-local, and 255 are taken. An all-active set takes 256."""
    msg = {
        "4": "A vrrp set has at most 255 IPv4 addresses: an advertisement counts them in 8 bits.",
        "6": "A vrrp set has at most 255 IPv6 addresses, the link-local included: "
        "an advertisement counts them in 8 bits.",
    }[fam]

    def vrrp_set_of(n):
        s = model_set({}, fam)
        if fam == "4":
            s["ipv4"] = many_addresses(fam, n)
        else:
            s["ipv6"]["address"] = many_addresses(fam, n - 1)
        return s

    model_refused(model_irb([vrrp_set_of(256)]), msg)
    model_accepted(model_irb([vrrp_set_of(255)]))
    s = {"name": "g"}
    if fam == "4":
        s["ipv4"] = many_addresses(fam, 256)
    else:
        s["ipv6"] = {"address": many_addresses(fam, 256)}
    model_accepted(model_irb([s]))


def test_refused_leaves_state():
    "After all refusals the gateways still hold the set and serve nothing of it."
    tgen = _tgen()
    for gw in GATEWAYS:
        expect(check_held, tgen.gears[gw])
        expect(check_standby, tgen.gears[gw])
    expect(check_std_all, tgen)
    assert not datastore(tgen.gears["gw1"], "running", MODEL_BD), "bd300 left behind"


#
# the MAC settings in the start file
#

CONF = "/etc/frr/frr.conf"


def restart_with_file(node):
    "mgmtd starts again and loads the file. bgpd in model mode ends with its mgmtd."
    node.net.config_loads = []
    node.net.killRouterDaemons(["mgmtd"])
    node.net.killRouterDaemons(["bgpd"])
    error = node.net.startRouterDaemons(["mgmtd", "bgpd"])
    assert error == "", error


@pytest.fixture(name="start_file")
def fixture_start_file():
    """gw1 with the MAC settings in its start file: the family MACs in set g,
    mac in set m. After the test the former file and configuration."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    gw1.cmd_raises("cp -p %s /tmp/frr.conf.before" % CONF)
    g = set_macs("ipv6", MAC_M, over6=True, mac="auto")
    m = model_set({"group-id": 3}, "4", name="m", ipv4=["10.0.30.3"], mac=MAC_N)
    edit_ok(gw1, "merge", ROOT, model_merge(model_irb([g, m])))
    out = gw1.vtysh_cmd("write memory")
    assert MAC_M in gw1.cmd_raises("cat %s" % CONF), out
    yield gw1
    gw1.cmd_raises("cp -p /tmp/frr.conf.before %s" % CONF)
    restart_with_file(gw1)
    config_loads_ok(gw1)
    edit_ok(gw1, "merge", ROOT, gateway_services("gw1"))
    expect(check_std_all, tgen, count=60)


def test_boot_with_the_mac_settings(start_file):
    "Every MAC leaf comes back from the start file, and so do the MACs in use."
    gw1 = start_file
    before = datastore(gw1, "running", MODEL_BD)
    restart_with_file(gw1)
    config_loads_ok(gw1)
    assert datastore(gw1, "running", MODEL_BD) == before
    expect(check_macs_of, gw1, MAC_M, MAC_M, "configured", count=60)
    m = anycast_oper(gw1, MODEL_VNI, "m")
    assert m.get("oper-mac-ipv4") == MAC_N, m


def test_boot_with_a_mac_of_no_station(start_file):
    """A start file with a multicast MAC is refused whole and the load names
    the MAC: no bridge domain runs."""
    gw1 = start_file
    group = "01:00:00:00:30:01"
    gw1.cmd_raises("sed -i s/%s/%s/ %s" % (MAC_M, group, CONF))
    restart_with_file(gw1)
    failed = [out for status, out in gw1.net.config_loads if status != 0]
    assert len(failed) == 1 and group in failed[0], gw1.net.config_loads
    assert not datastore(gw1, "running", ROOT), "services run"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
