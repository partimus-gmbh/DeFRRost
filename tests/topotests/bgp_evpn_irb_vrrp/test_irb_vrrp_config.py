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

Then the gateway pair with its vrrp set in VNI 100. vrrpd does not run on
gw1, and it runs on gw2 without being told about the set. Neither node
serves the set: its devices are protodown for VRRP, it reads standby with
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
    VRRP_DEV6,
    VRRP_MAC4,
    VRRP_MAC6,
    add_macvlan,
    addr,
    anycast_oper,
    bd,
    check_protodown,
    check_set_state,
    check_type2,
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
    type2,
    unique_ip,
    unique_ip6,
    unique_mac,
    vip,
    vpls,
    vpls_merge,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# gw2 runs a vrrpd that knows nothing of the set
VRRPD = ("gw2",)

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
# what the gateways advertise
#


def unique_routes(gw, vni=VNI):
    "The routes of gw's unique set in vni, without its auto link-local."
    if vni == VNI:
        return [
            (unique_mac(gw, vni), unique_ip(gw, vni)),
            (unique_mac(gw, vni), unique_ip6(gw, vni)),
        ]
    return [(unique_mac(gw, vni), unique_ip(gw, vni))]


def check_routes(spine, gw, vni_macs):
    """The spine has gw's unique routes in both VNIs, and of the VRRP and
    auto MACs (00:00:5e:00:...) exactly those of vni_macs ({vni: [MAC, ...]})."""
    for vni in (VNI, ROUTED_VNI):
        r = check_type2(spine, gw, vni, present=unique_routes(gw.name, vni))
        if r:
            return r
        # the VRRP and auto MACs, not the hosts the node learned
        got = {
            k[0]
            for k in (type2(spine, gw, vni) or {})
            if k[0].startswith("00:00:5e:00:")
        }
        want = set(vni_macs.get(vni, ()))
        if got != want:
            return "%s vni %d: anycast MACs %s, expected %s" % (
                gw.name,
                vni,
                sorted(got),
                sorted(want),
            )
    return None


# routes of the standard state: the vrrp set serves nowhere, the
# all-active set of the routed bridge domain everywhere
STD = {ROUTED_VNI: [VMAC4_200]}


def check_std(tgen, gw):
    return check_routes(tgen.gears["spine"], tgen.gears[gw], STD)


def check_std_all(tgen):
    for gw in GATEWAYS:
        r = check_std(tgen, gw)
        if r:
            return r
    return None


def vrrp_oper(node, vni=VNI, name="gw"):
    return anycast_oper(node, vni, name).get("vrrp", {})


def check_standby(
    node, vni=VNI, name="gw", families=("ipv4", "ipv6"), detail="vrrpd is not connected"
):
    """The vrrp set name stands by on node: advertise-state standby, every
    family of families in initialize, state-detail detail."""
    r = check_set_state(node, vni, "standby", "anycast", name)
    if r:
        return r
    oper = vrrp_oper(node, vni, name)
    for fam in ("ipv4", "ipv6"):
        want = "initialize" if fam in families else None
        if oper.get("%s-state" % fam) != want:
            return "%s %s %s: %s-state %s, expected %s" % (
                node.name,
                bd(vni),
                name,
                fam,
                oper.get("%s-state" % fam),
                want,
            )
    if oper.get("state-detail") != detail:
        return "%s %s %s: state-detail %r, expected %r" % (
            node.name,
            bd(vni),
            name,
            oper.get("state-detail"),
            detail,
        )
    return None


def check_held(node, devs=(VRRP_DEV4, VRRP_DEV6), down=True):
    for dev in devs:
        r = check_protodown(node, dev, down)
        if r:
            return r
    return None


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
    return vpls_merge(MODEL_VNI, {"domain": vpls(MODEL_VNI)["domain"], "irb": irb})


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
    for l3vpn in out.get(MODULE, {}).get("l3vpn", []):
        for v in l3vpn.get("vpls", []):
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
    "ipv4": {"advertisement-family": "ipv4"},
}


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_vrrpd_runs():
    "vrrpd answers on gw2, which has no classic virtual router, and runs nowhere else."
    tgen = _tgen()
    out = tgen.gears["gw2"].vtysh_cmd("show vrrp json", isjson=True)
    assert out == [], out
    assert "vrrpd" not in tgen.gears["gw1"].vtysh_cmd("show daemons"), "vrrpd on gw1"


def test_config():
    "Both gateways take the vrrp set and the routed bridge domain."
    tgen = _tgen()
    for gw in GATEWAYS:
        edit_ok(tgen.gears[gw], "merge", ROOT, gateway_services(gw))
    expect(check_std_all, tgen)


def test_no_vrrpd_serves_nothing():
    """No node serves the vrrp set: without vrrpd (gw1) and with a vrrpd
    that was told nothing (gw2). The set's macvlans are protodown for
    VRRP in the kernel and in zebra, the set reads standby with both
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


@pytest.mark.parametrize("mode", ["all-active", "external-vrrp"])
def test_mode_change(mode):
    """From vrrp to mode, the devices come out of protodown and the set
    serves both families as mode says (external-vrrp: the devices have the
    addresses). Back to vrrp, zebra holds them protodown again and the
    set's routes go."""
    tgen = _tgen()
    gw1, spine = tgen.gears["gw1"], tgen.gears["spine"]
    set_mode(gw1, mode)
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
    add_macvlan(gw1, VRRP_DEV4, "vlan%d" % VNI, VRRP_MAC4)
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


@pytest.mark.parametrize("mode", ["vrrp", "all-active", "external-vrrp"])
def test_explicit_mac(mode):
    "An explicit mac is refused on a vrrp set, taken on all-active and external-vrrp sets."
    s = model_set({} if mode == "vrrp" else None, mac="02:00:00:00:30:01")
    s["redundancy-mode"] = mode
    if mode != "vrrp":
        s.pop("vrrp", None)
    irb = model_irb([s])
    if mode == "vrrp":
        model_refused(
            irb,
            "redundancy-mode vrrp uses the VRRP MAC of its group-id: leave mac at auto.",
        )
    else:
        model_accepted(irb)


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
    """With ipv4/advertisement-family ipv6 the IPv4 addresses ride on the
    IPv6 instance's device: both MACs read 00:00:5e:00:02:<group-id>."""
    s = model_set({"ipv4": {"advertisement-family": "ipv6"}})

    def check(node):
        o = anycast_oper(node, MODEL_VNI, "g")
        assert (
            o.get("oper-mac-ipv4") == VRRP_MAC6 and o.get("oper-mac-ipv6") == VRRP_MAC6
        ), o

    model_accepted(model_irb([s]), check)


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
        "Anycast sets a and b of l3vpn T10 vpls %s both use VRRP group-id %d"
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


def test_refused_leaves_state():
    "After all refusals the gateways still hold the set and serve nothing of it."
    tgen = _tgen()
    for gw in GATEWAYS:
        expect(check_held, tgen.gears[gw])
        expect(check_standby, tgen.gears[gw])
    expect(check_std_all, tgen)
    assert not datastore(tgen.gears["gw1"], "running", MODEL_BD), "bd300 left behind"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
