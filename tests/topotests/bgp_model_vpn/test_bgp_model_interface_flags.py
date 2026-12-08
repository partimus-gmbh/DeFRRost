#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The BGP flags of an interface
(all-instances/interface: mpls-forwarding, l3vpn-multi-domain-switching,
classic `mpls bgp forwarding` and `mpls bgp l3vpn-multi-domain-switching`)
in a model bgpd. bgpd keeps them by interface name: an interface that does
not exist yet gets them when it appears, one that goes and comes back has
them again, one that moves to another VRF keeps them (lib holds one
interface per name in all VRFs, and the list is keyed by the name alone).

Topology ifflags/: r1 runs bgpd --model (AS 65001), r2 (AS 65002, on
r1-eth0) and r3 (AS 65003, on r1-eth1) run a classic bgpd with IPv4 VPN
sessions to r1. r3 announces the VPN route 10.3.1.0/24, RD 65003:1, label
3333. r1 sends it on to r2 with a next hop of its own (eBGP).

What shows where:
- bgpd's flags of an interface: the lines of the classic commands in
  `show bgp state-text`, written from the BGP data of the interfaces that
  exist (an interface that does not exist shows none).
- l3vpn-multi-domain-switching on r1-eth1, the interface of r3's next hop
  (inter-AS option B, RFC 4364 section 10b): r2 gets the route with a label
  of r1's own instead of r3's 3333, and where the kernel has MPLS, r1's
  zebra swaps r1's label to 3333. Off and unset: r2 gets 3333 again
  (bgpd sends the route again when the local binding goes, see
  bgp_mplsvpn_path_nh_label_bind_unlink(); r2 does not keep r1's label
  whose swap was gone).
- mpls-forwarding: bgpd's state only. It makes a labeled route of a
  directly connected eBGP peer usable in a VRF that imports it.
- the classic bgpd (r2): its flags live on the interface the `interface`
  command configured, which lib keeps through the deletion of the device:
  pinned here as the reason the store by name is the model's only.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.bgp_restart_peers import sessions_before, wait_sessions_back
from lib.mgmt_edit import config, config_loads_ok, edit_ok, edit_refused
from lib.topogen import Topogen
from tenant_lib import (
    BGP,
    TOP,
    backend,
    delete_vrf,
    established,
    make_vrf,
    restart_bgpd,
    wait_for,
    write_file,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "ifflags"
MODULE = "frr-bgp:bgp"
INTERFACES = TOP + "/all-instances/interface"

# r1 as r2's neighbor
R1 = "192.0.2.1"
R2 = "192.0.2.2"
R3 = "192.0.3.3"
RD = "65003:1"
PREFIX = "10.3.1.0/24"
R3_LABEL = 3333

# the leaves and the lines bgpd's state text has for them
LINES = {
    "mpls-forwarding": "mpls bgp forwarding",
    "l3vpn-multi-domain-switching": "mpls bgp l3vpn-multi-domain-switching",
}
BOTH = sorted(LINES.values())

# an interface r1 does not have until a test makes it
LATE = "r1-late"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model, r2 and r3 with a classic bgpd, from ifflags/."
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        conf = os.path.join(CWD, TOPOLOGY, name, "frr.conf")
        if name == "r1":
            router.load_frr_config(conf, extra_daemons=[("bgpd", "--model")])
        else:
            router.load_frr_config(conf, extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def vpn_neighbor(address, asn):
    "A neighbor of r1 in IPv4 VPN only."
    return {
        "address": address,
        "remote-as": asn,
        "address-family": {
            "ipv4-unicast": {"admin-state": "disable"},
            "ipv4-vpn": {"admin-state": "enable"},
        },
    }


INSTANCE = {
    "autonomous-system": 65001,
    "router-id": "10.255.0.1",
    "ebgp-requires-policy": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [vpn_neighbor(R2, 65002), vpn_neighbor(R3, 65003)],
}


def entry(name, **leaves):
    "The merge data of the interface entry name with leaves (by their YANG names)."
    data = {"name": name}
    for leaf, value in leaves.items():
        data[leaf.replace("_", "-")] = value
    return {MODULE: {"all-instances": {"interface": [data]}}}


def entry_path(name, leaf=None):
    "The path of the interface entry name, or of its leaf."
    path = "%s[name='%s']" % (INTERFACES, name)
    return path if leaf is None else "%s/%s" % (path, leaf)


def commit(r1, name, **leaves):
    edit_ok(r1, "merge", TOP, entry(name, **leaves))


def remove(r1, name, leaf=None):
    edit_ok(r1, "delete", entry_path(name, leaf))


def interface_flags(text):
    """The BGP flags of the interfaces in text (the lines of the classic
    commands, in bgpd's state text or a classic running configuration):
    interface name to its sorted flag lines, an interface with none left
    out."""
    found, current = {}, None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("interface "):
            current = line.split()[1]
            found[current] = []
        elif current is not None:
            if line in ("exit", "!"):
                current = None
            else:
                found[current].append(line)
    return {name: sorted(lines) for name, lines in found.items() if lines}


def bgpd_flags(router):
    "The flags of router's model bgpd as it runs with them."
    return interface_flags(router.vtysh_cmd("show bgp state-text"))


def flags_are(router, name, want):
    "A check: router's bgpd runs the interface name with the flag lines want."

    def check():
        got = bgpd_flags(router).get(name, [])
        if got == sorted(want):
            return None
        return "%s: bgpd runs %s with %s, not %s" % (router.name, name, got, want)

    return check


def r2_labels(r2):
    "The labels of each path of r3's route at r2, None where bgpd did not answer."
    route = r2.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (RD, PREFIX))
    if route is None:
        return None
    return [path.get("remoteLabels") for path in route.get(RD, {}).get("paths", [])]


def r2_label_is_r1s(r2, own):
    """A check: r2 has r3's route from r1 once, with a label of r1's own
    (own) or with r3's label."""

    def check():
        got = r2_labels(r2)
        if not got or len(got) != 1 or not got[0] or len(got[0]) != 1:
            return "r2 has %s %s with the labels %s" % (RD, PREFIX, got)
        if (got[0][0] != R3_LABEL) == own:
            return None
        return "r2 has %s %s with label %s, %s" % (
            RD,
            PREFIX,
            got[0][0],
            "r3's" if own else "not r3's %d" % R3_LABEL,
        )

    return check


def has_mpls(router):
    "The kernel of router has MPLS (zebra installs label swaps)."
    return (
        router.run("test -e /proc/sys/net/mpls/conf/lo/input && echo yes").strip()
        == "yes"
    )


def swap_in_zebra(r1, label, present=True):
    """A check: r1's zebra swaps label to r3's, installed (present), or has
    no BGP swap of it."""

    def check():
        out = r1.vtysh_json("show mpls table %d json" % label)
        if out is None:
            return "r1's zebra did not answer about %d" % label
        bgp = [hop for hop in out.get("nexthops", []) if hop.get("type") == "BGP"]
        if present:
            swaps = [
                hop
                for hop in bgp
                if hop.get("outLabel") == R3_LABEL and hop.get("installed")
            ]
            if swaps and out.get("installed"):
                return None
        elif not bgp:
            return None
        return "r1's zebra %s the swap of %d to %d: %s" % (
            "lacks" if present else "still has",
            label,
            R3_LABEL,
            out,
        )

    return check


def zebra_vrf_of(r1, name, vrf):
    "A check: r1's zebra has the interface name in the VRF vrf."

    def check():
        got = (r1.vtysh_json("show interface %s json" % name) or {}).get(name, {})
        if got.get("vrfName") == vrf:
            return None
        return "r1's zebra has %s in %s, not %s" % (name, got.get("vrfName"), vrf)

    return check


def make_late(r1):
    r1.cmd_raises("ip link add %s type dummy" % LATE)
    r1.cmd_raises("ip link set %s up" % LATE)


def delete_late(r1):
    r1.cmd_raises("ip link del %s" % LATE)


def kernel_has(router, device):
    return (
        router.run("ip link show dev %s >/dev/null 2>&1 && echo yes" % device).strip()
        == "yes"
    )


def cold_start(router, check, what, *, peers):
    """write memory, then a restart of all of router's daemons, which load
    the saved file: check passes after it. ifflags/r1/frr.conf goes back in
    place at the end, so that a later start of a daemon does not load the
    saved tree. peers: the (peer router, address of
    router) whose sessions must be new before check runs
    (lib/bgp_restart_peers.py)."""
    before = sessions_before(peers)
    try:
        assert "[OK]" in router.vtysh_cmd("write memory")
        router.stop()
        router.start()
        config_loads_ok(router)
        wait_for(backend(router), "bgpd did not come back")
        wait_sessions_back(peers, before)
        wait_for(check, what, count=90)
    finally:
        with open(os.path.join(CWD, TOPOLOGY, "r1", "frr.conf")) as conf:
            write_file(router, "/etc/frr/frr.conf", conf.read())


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = (tgen.gears[name] for name in ("r1", "r2", "r3"))
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    edit_ok(r1, "merge", BGP, {MODULE: INSTANCE})
    wait_for(established(r2, "192.0.2.1"), "r2 never reached r1")
    wait_for(established(r3, "192.0.3.1"), "r3 never reached r1")
    wait_for(r2_label_is_r1s(r2, False), "r3's route at r2 with r3's label")
    assert bgpd_flags(r1) == {}, bgpd_flags(r1)


@pytest.mark.parametrize("leaf", sorted(LINES))
def test_a_flag_is_on_off_and_unset(tgen, leaf):
    "On an interface that exists: true, false, true again, then not written."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, "r1-eth0", **{leaf: True})
    assert bgpd_flags(r1) == {"r1-eth0": [LINES[leaf]]}, bgpd_flags(r1)
    commit(r1, "r1-eth0", **{leaf: False})
    assert bgpd_flags(r1) == {}, bgpd_flags(r1)
    commit(r1, "r1-eth0", **{leaf: True})
    assert bgpd_flags(r1) == {"r1-eth0": [LINES[leaf]]}, bgpd_flags(r1)
    remove(r1, "r1-eth0", leaf)
    assert bgpd_flags(r1) == {}, bgpd_flags(r1)
    # an entry that writes no flag: none
    remove(r1, "r1-eth0")
    commit(r1, "r1-eth0")
    assert bgpd_flags(r1) == {}, bgpd_flags(r1)
    remove(r1, "r1-eth0")


def test_both_flags_of_one_interface(tgen):
    "Both flags of one entry, each taken back on its own."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, "r1-eth0", mpls_forwarding=True, l3vpn_multi_domain_switching=True)
    assert bgpd_flags(r1) == {"r1-eth0": BOTH}, bgpd_flags(r1)
    commit(r1, "r1-eth0", mpls_forwarding=False)
    assert bgpd_flags(r1) == {"r1-eth0": [LINES["l3vpn-multi-domain-switching"]]}
    remove(r1, "r1-eth0", "l3vpn-multi-domain-switching")
    commit(r1, "r1-eth0", mpls_forwarding=True)
    assert bgpd_flags(r1) == {"r1-eth0": [LINES["mpls-forwarding"]]}
    remove(r1, "r1-eth0")
    assert bgpd_flags(r1) == {}, bgpd_flags(r1)


def test_switching_gives_the_route_a_label_of_r1(tgen):
    """l3vpn-multi-domain-switching on r1-eth1, the interface toward r3:
    r2 gets the route with r1's own label, r1's zebra swaps it to r3's
    label. false, and not written: r3's label at r2, the swap gone.
    mpls-forwarding on the same interface does not change the label."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    # zebra's forwarding state is one of the places
    # the result shows: without MPLS in the kernel the test fails, a pass
    # would say nothing about it
    assert has_mpls(r1), "r1's kernel has no MPLS: zebra's swaps cannot be seen"

    def on():
        wait_for(r2_label_is_r1s(r2, True), "r2 with r1's label")
        label = r2_labels(r2)[0][0]
        wait_for(swap_in_zebra(r1, label), "r1's zebra swaps %d" % label)
        return label

    def off(label):
        wait_for(r2_label_is_r1s(r2, False), "r2 with r3's label")
        wait_for(swap_in_zebra(r1, label, False), "r1's zebra still swaps %d" % label)

    commit(r1, "r1-eth1", mpls_forwarding=True)
    assert bgpd_flags(r1) == {"r1-eth1": [LINES["mpls-forwarding"]]}
    wait_for(r2_label_is_r1s(r2, False), "mpls-forwarding gave r2 r1's label")

    commit(r1, "r1-eth1", l3vpn_multi_domain_switching=True)
    assert bgpd_flags(r1) == {"r1-eth1": BOTH}, bgpd_flags(r1)
    label = on()
    commit(r1, "r1-eth1", l3vpn_multi_domain_switching=False)
    off(label)
    commit(r1, "r1-eth1", l3vpn_multi_domain_switching=True)
    label = on()
    remove(r1, "r1-eth1", "l3vpn-multi-domain-switching")
    assert bgpd_flags(r1) == {"r1-eth1": [LINES["mpls-forwarding"]]}
    off(label)
    remove(r1, "r1-eth1")
    assert bgpd_flags(r1) == {}, bgpd_flags(r1)


def test_the_flags_of_an_interface_that_comes_and_goes(tgen):
    """An entry for r1-late before the device exists: no flags in bgpd until
    it appears, then the entry's. The device deleted and made again, moved
    into the VRF red, changed and removed while it is away."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert not kernel_has(r1, LATE)
    commit(r1, LATE, mpls_forwarding=True, l3vpn_multi_domain_switching=True)
    assert bgpd_flags(r1) == {}, bgpd_flags(r1)

    make_late(r1)
    wait_for(flags_are(r1, LATE, BOTH), "r1-late made after the commit")
    delete_late(r1)
    wait_for(flags_are(r1, LATE, []), "r1-late deleted")
    make_late(r1)
    wait_for(flags_are(r1, LATE, BOTH), "r1-late made again")

    # into the VRF red and back: the flags follow the name
    make_vrf(r1, "red", 10, "10.0.1.1")
    try:
        r1.cmd_raises("ip link set %s master red" % LATE)
        wait_for(zebra_vrf_of(r1, LATE, "red"), "r1-late into red")
        wait_for(flags_are(r1, LATE, BOTH), "r1-late in red")
        delete_late(r1)
        wait_for(flags_are(r1, LATE, []), "r1-late deleted in red")
        make_late(r1)
        wait_for(zebra_vrf_of(r1, LATE, "default"), "r1-late made in the default VRF")
        wait_for(flags_are(r1, LATE, BOTH), "r1-late made again after red")
    finally:
        delete_vrf(r1, "red")

    # changed while the device is away: the device comes back with the change
    delete_late(r1)
    wait_for(flags_are(r1, LATE, []), "r1-late deleted")
    commit(r1, LATE, l3vpn_multi_domain_switching=False)
    make_late(r1)
    wait_for(flags_are(r1, LATE, [LINES["mpls-forwarding"]]), "r1-late after a change")
    # removed while the device exists: its flags go
    remove(r1, LATE)
    assert bgpd_flags(r1) == {}, bgpd_flags(r1)
    # removed while the device is away: it comes back without them
    commit(r1, LATE, mpls_forwarding=True)
    wait_for(flags_are(r1, LATE, [LINES["mpls-forwarding"]]), "r1-late again")
    delete_late(r1)
    wait_for(flags_are(r1, LATE, []), "r1-late deleted")
    remove(r1, LATE)
    make_late(r1)
    wait_for(flags_are(r1, LATE, []), "r1-late made after its entry went")
    assert bgpd_flags(r1) == {}, bgpd_flags(r1)
    delete_late(r1)


def test_the_classic_bgpd_keeps_the_flags_of_a_configured_interface(tgen):
    """r2's classic bgpd: flags given to an interface before its device
    exists stay through the device's creation, deletion and creation
    again (lib keeps a configured interface)."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    late = "r2-late"

    def classic_flags_are(want):
        def check():
            got = interface_flags(r2.vtysh_cmd("show running-config bgpd")).get(
                late, []
            )
            if got == sorted(want):
                return None
            return "r2's bgpd has %s with %s, not %s" % (late, got, want)

        return check

    config(
        r2,
        "configure terminal\n"
        "interface %s\n"
        " mpls bgp forwarding\n"
        " mpls bgp l3vpn-multi-domain-switching\n" % late,
    )
    wait_for(classic_flags_are(BOTH), "r2-late configured before its device")
    r2.cmd_raises("ip link add %s type dummy" % late)
    r2.cmd_raises("ip link set %s up" % late)
    wait_for(classic_flags_are(BOTH), "r2-late made")
    r2.cmd_raises("ip link del %s" % late)
    wait_for(classic_flags_are(BOTH), "r2-late deleted")
    r2.cmd_raises("ip link add %s type dummy" % late)
    wait_for(classic_flags_are(BOTH), "r2-late made again")
    r2.cmd_raises("ip link del %s" % late)
    config(
        r2,
        "configure terminal\n"
        "interface %s\n"
        " no mpls bgp forwarding\n"
        " no mpls bgp l3vpn-multi-domain-switching\n" % late,
    )
    wait_for(classic_flags_are([]), "r2-late without flags")


def test_a_name_that_names_no_interface_is_refused(tgen):
    """A name of 16 characters names no interface: refused by the shared
    rules, also with bgpd stopped (mgmtd's validation). 15 are taken."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    long_name = "r1-sixteen-chars"
    assert len(long_name) == 16
    text = "an interface name has 1 to 15 characters"

    def unchanged():
        assert bgpd_flags(r1) == {}, bgpd_flags(r1)

    edit_refused(
        r1, "merge", TOP, entry(long_name, mpls_forwarding=True), text, TOP, unchanged
    )
    commit(r1, "r1-fifteen-char", mpls_forwarding=True)
    remove(r1, "r1-fifteen-char")

    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    try:
        edit_refused(
            r1, "merge", TOP, entry(long_name, mpls_forwarding=True), text, TOP
        )
    finally:
        r1.net.startRouterDaemons(["bgpd"])
        config_loads_ok(r1)
        wait_for(backend(r1), "bgpd did not come back")
    wait_for(established(r2, "192.0.2.1"), "r2 never reached r1 again")


def test_a_cold_start_and_a_bgpd_restart_keep_the_flags(tgen):
    """The tree with switching on r1-eth1 and mpls-forwarding on r1-late,
    whose device does not exist: after write memory and a restart of all
    daemons, and after a restart of bgpd alone, bgpd runs r1-eth1 with its
    flag (r2 gets r1's label), and r1-late gets its flag when it appears."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    switching = [LINES["l3vpn-multi-domain-switching"]]
    forwarding = [LINES["mpls-forwarding"]]
    assert not kernel_has(r1, LATE)
    commit(r1, "r1-eth1", l3vpn_multi_domain_switching=True)
    commit(r1, LATE, mpls_forwarding=True)
    wait_for(r2_label_is_r1s(r2, True), "r2 with r1's label")
    assert bgpd_flags(r1) == {"r1-eth1": switching}, bgpd_flags(r1)

    def as_before():
        got = bgpd_flags(r1)
        if got != {"r1-eth1": switching}:
            return "bgpd runs the interfaces with %s" % got
        return r2_label_is_r1s(r2, True)()

    # r2's label is read on a session after the restarts
    cold_start(r1, as_before, "the flags after a cold start", peers=((r2, R1),))
    make_late(r1)
    wait_for(flags_are(r1, LATE, forwarding), "r1-late made after a cold start")

    # bgpd alone, r1-late there: the flags of both at the commit of its start
    restart_bgpd(r1, peers=((r2, R1),))
    wait_for(flags_are(r1, LATE, forwarding), "r1-late after a restart of bgpd")
    wait_for(flags_are(r1, "r1-eth1", switching), "r1-eth1 after a restart of bgpd")
    wait_for(r2_label_is_r1s(r2, True), "r2 with r1's label after a restart of bgpd")

    delete_late(r1)
    remove(r1, LATE)
    remove(r1, "r1-eth1")
    assert bgpd_flags(r1) == {}, bgpd_flags(r1)
    wait_for(r2_label_is_r1s(r2, False), "r2 with r3's label at the end")
