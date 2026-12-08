#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The labels a bgpd --model exports per next hop, against what zebra
forwards: the label r2 holds for a route of RED is the one zebra has an
installed MPLS entry for, which pops it to the gateway the route resolves
through now.

Topology: r1 runs bgpd --model, l3vpn default AS 65001 with r2 (classic PE, AS 65002,
eBGP, leak/r2) as its VPN neighbor on r1-eth0. The tenant RED (VRF red,
r1-eth1) exports with export-label-allocation per-next-hop and export-label
101 (the label of a route that cannot have one of its own). Its CE r3
(nhlabel/r3) has 10.0.3.3 and 10.0.3.30 on the link and announces NET3 with
its own next hop and NETR with the next hop 192.0.2.50, which r1 reaches
through a kernel route in red (RED's session to r3 skips the connected
check for that). NET3 and NETR share the entry of the gateway 10.0.3.3.

- The gateway of a valid next hop changes (192.0.2.50 through 10.0.3.30):
  NETR has the label of the new gateway, zebra forwards it there, and
  NET3 keeps its label to 10.0.3.3. Back: NETR shares NET3's label again
  and zebra has no entry left to 10.0.3.30.
- The next hop resolves through both gateways (ECMP) and stays valid: NETR
  has the label 101, as a first export gives it; single again: NETR's label
  per next hop.
- bgpd's two sessions to zebra share fate: the end of its label manager
  session, or of its ordinary session, ends both, and both connect again.
  Right after, zebra has both sessions anew, has installed 101 into red
  and every label r2 holds, and holds no entry of an old label.
- zebra is away for longer than bgpd's fast reconnection (30 tries a
  second apart, then every 5 s, lib/zclient.c): once both sessions are
  back, zebra forwards every label r2 holds. bgpd follows what the new
  zebra resolves: NETR's next hop through 10.0.3.30 moves NETR to a label
  of its own there, and a route for RED's network 192.0.2.70/32 makes r2
  have that network.
"""

import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.mgmt_edit import config
from lib.topogen import Topogen
from tenant_lib import (
    BGP,
    SERVICES,
    TOP,
    backend,
    established,
    keeping_default,
    tenant_path,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R2 = "10.0.12.2"
R3 = "10.0.3.3"
G1 = "10.0.3.3"
G2 = "10.0.3.30"
NET3 = "203.0.113.3/32"
NETR = "198.51.100.0/24"
NETR_NH = "192.0.2.50/32"
RED_RD = "65001:1"
FALLBACK = 101
# longer than the fast reconnection of bgpd's sessions (30 s)
ZEBRA_AWAY_S = 45

INSTANCE = {
    "autonomous-system": 65001,
    "router-id": R1,
    "ebgp-requires-policy": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [
        {
            "address": R2,
            "remote-as": 65002,
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "ipv4-vpn": {"admin-state": "enable"},
            },
        }
    ],
}

RED = {
    "name": "RED",
    "vrf": "red",
    "frr-bgp:bgp": {
        "router-id": "10.0.3.1",
        "ebgp-requires-policy": False,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
        "neighbor": [{"address": R3, "remote-as": 65003, "connected-check": False}],
        "address-family": {
            "ipv4-unicast": {
                "vpn-leaking": {
                    "export-to-vpn": True,
                    "export-route-distinguisher": {
                        "as2": {"administrator": 65001, "assigned-number": 1}
                    },
                    "export-route-target": {
                        "as2": [{"global-admin": 65001, "local-admin": 101}]
                    },
                    "export-label": FALLBACK,
                    "export-label-allocation": "per-next-hop",
                }
            }
        },
    },
}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model, r2 from leak/, r3 from nhlabel/."
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        topology = "nhlabel" if name == "r3" else "leak"
        conf = os.path.join(CWD, topology, name, "frr.conf")
        if name == "r1":
            router.load_frr_config(conf, extra_daemons=[("bgpd", "--model")])
        else:
            router.load_frr_config(conf, extra_daemons=["bgpd"])
    tgen.start_router()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add red type vrf table 10")
    r1.cmd_raises("ip link set red up")
    r1.cmd_raises("ip link set r1-eth1 master red")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.cmd_raises("ip addr replace 10.0.3.1/24 dev r1-eth1")
    kernel_route(r1, G1)
    yield tgen
    tgen.stop_topology()


def kernel_route(r1, *gateways):
    "r1's kernel route in red to NETR's next hop, through the gateways."
    hops = " ".join("nexthop via %s dev r1-eth1" % gw for gw in gateways)
    r1.cmd_raises("ip route replace %s table 10 %s" % (NETR_NH, hops))


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tuple(tgen.gears[name] for name in ("r1", "r2", "r3"))


def vtysh_json(router, cmd):
    "The JSON of cmd at router; None where the daemon did not answer."
    try:
        out = json.loads(router.vtysh_cmd(cmd) or "null")
    except ValueError:
        return None
    return out if isinstance(out, (dict, list)) else None


def r2_label(r2, prefix):
    """r2's one label of RED's prefix, or the reason there is none: no
    answer, not exactly one path, not exactly one label."""
    out = vtysh_json(r2, "show bgp ipv4 vpn rd %s %s json" % (RED_RD, prefix))
    if out is None:
        return None, "r2 did not answer"
    paths = out.get(RED_RD, {}).get("paths", [])
    if len(paths) != 1:
        return None, "r2 has %d paths of %s" % (len(paths), prefix)
    labels = paths[0].get("remoteLabels") or []
    if len(labels) != 1:
        return None, "r2: %s has the labels %s" % (prefix, labels)
    return labels[0], None


# what a hop's outgoing label stack is when it pops: no stack, or implicit null
POP = "pop"


def hop_of(nh):
    """A next hop of zebra's MPLS entry as (gateway, interface, outgoing
    labels, installed): the labels POP where the hop pops, else their
    stack."""
    stack = nh.get("outLabelStack", [])
    out = POP if stack in ([], [3]) else tuple(stack)
    return (nh.get("nexthop"), nh.get("interface"), out, bool(nh.get("installed")))


def zebra_bgp_lsps(r1):
    """zebra's BGP MPLS entries at r1: in-label to (whether zebra has the
    entry installed, the list of its next hops, each as hop_of() gives
    it); None where zebra did not answer."""
    out = vtysh_json(r1, "show mpls table json")
    if not isinstance(out, dict):
        return None
    lsps = {}
    for entry in out.values():
        hops = [
            hop_of(nh)
            for nh in entry.get("nexthops", [])
            if nh.get("type", "").lower() == "bgp"
        ]
        if hops:
            lsps[entry.get("inLabel")] = (bool(entry.get("installed")), hops)
    return lsps


def lsp_is(lsps, label, gateway, interface):
    """None where zebra's entry of label is installed with one next hop,
    installed, to gateway on interface, popping the label; else what it
    is."""
    want = (True, [(gateway, interface, POP, True)])
    got = lsps.get(label)
    if got == want:
        return None
    return (
        "zebra's entry of %s is %s (installed, [(gateway, interface, "
        "out-labels, installed)]), not %s" % (label, got, want)
    )


def has_mpls(router):
    "The kernel of router has MPLS (zebra installs its entries)."
    return (
        router.run("test -e /proc/sys/net/mpls/conf/lo/input && echo yes").strip()
        == "yes"
    )


def forwarded(r1, r2, prefix, gateway):
    """A check: r2 has one label for prefix, and zebra's entry of that
    label is installed, pops it and goes to gateway on r1-eth1 only."""

    def check():
        label, why = r2_label(r2, prefix)
        if why:
            return why
        lsps = zebra_bgp_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        wrong = lsp_is(lsps, label, gateway, "r1-eth1")
        return "r2 holds %s for %s: %s" % (label, prefix, wrong) if wrong else None

    return check


def vrf_label(r1, label):
    """A check: zebra's entry of label is installed and pops it into red,
    and no other BGP label goes into red."""

    def check():
        lsps = zebra_bgp_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        into_red = sorted(
            lbl
            for lbl, (_, hops) in lsps.items()
            if any(h[:2] == (None, "red") for h in hops)
        )
        if into_red != [label]:
            return "zebra forwards %s into red, not [%s]" % (into_red, label)
        return lsp_is(lsps, label, None, "red")

    return check


def no_lsp_to(r1, gateway):
    "A check: zebra has no BGP entry to gateway."

    def check():
        lsps = zebra_bgp_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        to_it = sorted(
            lbl for lbl, (_, hops) in lsps.items() if any(h[0] == gateway for h in hops)
        )
        return "zebra forwards %s to %s" % (to_it, gateway) if to_it else None

    return check


def only_held_to(r1, r2, gateway, prefixes):
    """A check: every BGP entry of zebra to gateway is a label r2 holds for
    one of prefixes (no entry of a label that went)."""

    def check():
        held = set()
        for prefix in prefixes:
            label, why = r2_label(r2, prefix)
            if why:
                return why
            held.add(label)
        lsps = zebra_bgp_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        to_it = set(
            lbl for lbl, (_, hops) in lsps.items() if any(h[0] == gateway for h in hops)
        )
        if not to_it <= held:
            return "zebra forwards %s to %s, r2 holds %s" % (
                sorted(to_it),
                gateway,
                sorted(held),
            )
        return None

    return check


def same_label(r2, prefixes, same=True):
    "A check: r2 holds one label for all prefixes (same), or a label each."

    def check():
        labels = []
        for prefix in prefixes:
            label, why = r2_label(r2, prefix)
            if why:
                return why
            labels.append(label)
        if (len(set(labels)) == 1) == same:
            return None
        return "r2 holds the labels %s for %s" % (labels, prefixes)

    return check


def labels_at_r2(r2, prefix, want):
    "A check: r2 holds want for prefix."

    def check():
        label, why = r2_label(r2, prefix)
        if why:
            return why
        return None if label == want else "r2 holds %s for %s" % (label, prefix)

    return check


def all_of(*checks):
    def check():
        for one in checks:
            result = one()
            if result:
                return result
        return None

    return check


def steady(r1, r2):
    "Both routes of RED at r2, each with a label zebra forwards to 10.0.3.3."
    return all_of(
        forwarded(r1, r2, NET3, G1),
        forwarded(r1, r2, NETR, G1),
        same_label(r2, (NET3, NETR)),
        only_held_to(r1, r2, G1, (NET3, NETR)),
        no_lsp_to(r1, G2),
        vrf_label(r1, FALLBACK),
    )


def test_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_instances_come_up(tgen):
    r1, r2, r3 = routers(tgen)
    assert has_mpls(r1), "r1's kernel has no MPLS: zebra cannot install its entries"
    edit_ok(r1, "merge", BGP, {MODULE: INSTANCE})
    edit_ok(
        r1,
        "replace",
        SERVICES,
        keeping_default(r1, {"frr-services:services": {"l3vpn": [RED]}}),
    )
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(established(r3, "10.0.3.1"), "r3 never reached RED", count=90)
    wait_for(steady(r1, r2), "RED's routes at r2 and in zebra", count=90)


def test_gateway_change_rebinds(tgen):
    """NETR's next hop resolves through 10.0.3.30 now and stays valid: NETR
    has a label of its own that zebra forwards to 10.0.3.30, NET3 keeps its
    label to 10.0.3.3. Back through 10.0.3.3: as before."""
    r1, r2, _ = routers(tgen)
    net3, why = r2_label(r2, NET3)
    assert why is None, why
    kernel_route(r1, G2)
    wait_for(
        all_of(
            forwarded(r1, r2, NETR, G2),
            forwarded(r1, r2, NET3, G1),
            labels_at_r2(r2, NET3, net3),
            same_label(r2, (NET3, NETR), same=False),
            only_held_to(r1, r2, G1, (NET3,)),
        ),
        "NETR's label after the gateway changed",
    )
    kernel_route(r1, G1)
    wait_for(steady(r1, r2), "NETR's label after the gateway changed back")


def test_ecmp_change_falls_back(tgen):
    """NETR's next hop resolves through both gateways and stays valid: NETR
    has the label 101, zebra no entry to 10.0.3.30; single again: as
    before."""
    r1, r2, _ = routers(tgen)
    kernel_route(r1, G1, G2)
    wait_for(
        all_of(
            labels_at_r2(r2, NETR, FALLBACK),
            forwarded(r1, r2, NET3, G1),
            only_held_to(r1, r2, G1, (NET3,)),
            no_lsp_to(r1, G2),
            vrf_label(r1, FALLBACK),
        ),
        "NETR's label through two gateways",
    )
    kernel_route(r1, G1)
    wait_for(steady(r1, r2), "NETR's label through one gateway again")


def reconnects(r1):
    out = vtysh_json(r1, "show bgp labelpool summary json")
    return None if out is None else out.get("reconnects")


def connect_age(text):
    "Seconds since a session connected from zebra's HH:MM:SS, None past a day."
    try:
        hours, minutes, seconds = (int(part) for part in text.split(":"))
    except (AttributeError, ValueError):
        return None
    return hours * 3600 + minutes * 60 + seconds


def bgp_sessions(r1):
    """bgpd's sessions zebra has: a list of (session id, asynchronous,
    seconds since it connected), None where zebra did not answer with its
    clients."""
    out = vtysh_json(r1, "show zebra client json")
    if not isinstance(out, dict) or not isinstance(out.get("bgp", []), list):
        return None
    return sorted(
        (
            session.get("sessionId"),
            session.get("asynchronous"),
            connect_age(session.get("connectTime")),
        )
        for session in out.get("bgp", [])
        if isinstance(session, dict)
    )


def both_sessions(r1, since=None):
    """A check: zebra has bgpd's ordinary session (id 0) and its label
    manager session (id 1), one of each, both connected after the
    monotonic time since (when given)."""

    def check():
        sessions = bgp_sessions(r1)
        if sessions is None:
            return "zebra did not answer with its clients"
        if [(sid, asynchronous) for sid, asynchronous, _ in sessions] != [
            (0, True),
            (1, False),
        ]:
            return "zebra has the sessions of bgpd %s" % sessions
        if since is None:
            return None
        elapsed = time.monotonic() - since
        for sid, _, age in sessions:
            if age is None or age > elapsed:
                return (
                    "bgpd's session %s connected %s s ago, before the end %.1f s ago"
                    % (
                        sid,
                        age,
                        elapsed,
                    )
                )
        return None

    return check


def sessions_older_than(r1, seconds):
    "A check: both sessions of bgpd connected more than seconds ago."

    def check():
        sessions = bgp_sessions(r1)
        if sessions is None:
            return "zebra did not answer with its clients"
        if len(sessions) != 2 or any(
            age is None or age <= seconds for _, _, age in sessions
        ):
            return "bgpd's sessions %s" % sessions
        return None

    return check


def vrf_label_installed(r1, label):
    """A check: zebra has label installed into red, and no other BGP label
    into red."""

    def check():
        lsps = installed_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        into_red = sorted(
            lbl
            for lbl, (_, hops) in lsps.items()
            if any(h[0] is None and h[1] == "red" for h in hops)
        )
        if into_red != [label]:
            return "zebra forwards %s into red, not [%s]" % (into_red, label)
        installed, hops = lsps[label]
        if not installed or not all(h[3] for h in hops):
            return "zebra's entry of %s into red is not installed: %s" % (label, hops)
        return None

    return check


def installed_after(r1, r2, since):
    """Both sessions back after since, and right after it what zebra has
    installed is what r2 holds: NET3's and NETR's one label to 10.0.3.3,
    101 into red, no entry to 10.0.3.30."""
    return all_of(
        both_sessions(r1, since),
        forwarded_installed(r1, r2, NET3, G1),
        forwarded_installed(r1, r2, NETR, G1),
        same_label(r2, (NET3, NETR)),
        only_held_to(r1, r2, G1, (NET3, NETR)),
        no_lsp_to(r1, G2),
        vrf_label_installed(r1, FALLBACK),
    )


def end_one_session(tgen, which):
    """The end of one of bgpd's sessions to zebra (its socket shut down, as
    a peer that went would leave it) ends both; both connect again, and
    the labels are installed as before."""
    r1, r2, _ = routers(tgen)
    assert kernel_has_mpls(r1), "r1's kernel has no MPLS: zebra installs nothing"
    wait_for(installed_after(r1, r2, None), "RED's labels before the end")
    # an old session is then told from a new one by its age
    wait_for(sessions_older_than(r1, 2), "bgpd's sessions older than 2 s")
    before = reconnects(r1)
    assert before is not None, "bgpd did not answer"
    since = time.monotonic()
    r1.vtysh_cmd("test bgp zebra session-end %s" % which)

    def connected_again():
        got = reconnects(r1)
        return None if got is not None and got > before else "reconnects %s" % got

    wait_for(connected_again, "bgpd's sessions did not connect again")
    wait_for(
        installed_after(r1, r2, since),
        "RED's labels after the end of the %s session" % which,
    )


def test_label_manager_session_end(tgen):
    "The label manager session ends: the ordinary one ends with it."
    end_one_session(tgen, "label-manager")


def test_ordinary_session_end(tgen):
    "The ordinary session ends: the label manager session ends with it."
    end_one_session(tgen, "ordinary")


# a network of RED, advertised while the RIB has a route for it (the
# default of network-requires-rib-route)
NETI = "192.0.2.70/32"
NETI_PATH = (
    tenant_path("RED") + "/address-family/ipv4-unicast/network[prefix='%s']" % NETI
)


def red_has_at_r2(r2, prefix, has=True):
    "A check: r2 has RED's prefix (has), or has it not."

    def check():
        prefixes = red_prefixes_at_r2(r2)
        if prefixes is None:
            return "r2 did not answer with its VPN table"
        if (prefix in prefixes) == has:
            return None
        return "r2 has %s of RED" % prefixes

    return check


def test_zebra_away_long(tgen):
    """zebra stopped for longer than bgpd's fast reconnection, then
    started: both sessions come back, and zebra forwards every label r2
    holds, installed, 101 into red too. bgpd hears
    the new zebra's resolutions: NETR's next hop through 10.0.3.30 gives
    NETR a label zebra has installed there while NET3's stays to 10.0.3.3,
    and a kernel route for the network NETI, made after zebra came back,
    makes r2 have NETI."""
    r1, r2, _ = routers(tgen)
    assert kernel_has_mpls(r1), "r1's kernel has no MPLS: zebra installs nothing"
    edit_ok(
        r1,
        "merge",
        SERVICES,
        {
            "frr-services:services": {
                "l3vpn": [
                    {
                        "name": "RED",
                        "frr-bgp:bgp": {
                            "address-family": {
                                "ipv4-unicast": {"network": [{"prefix": NETI}]}
                            }
                        },
                    }
                ]
            }
        },
    )
    try:
        since = time.monotonic()
        r1.net.killRouterDaemons(["zebra"])
        # the length of the outage is the case: both sessions fall back to
        # the slow reconnection
        time.sleep(ZEBRA_AWAY_S)
        error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
        assert error == "", "r1: starting zebra: %s" % error
        kernel_route(r1, G1)
        wait_for(
            all_of(installed_after(r1, r2, since), red_has_at_r2(r2, NETI, has=False)),
            "RED's labels after zebra came back",
            count=120,
        )
        kernel_route(r1, G2)
        r1.cmd_raises("ip route replace %s table 10 via %s dev r1-eth1" % (NETI, G1))
        wait_for(
            all_of(
                forwarded_installed(r1, r2, NETR, G2),
                forwarded_installed(r1, r2, NET3, G1),
                red_has_at_r2(r2, NETI),
            ),
            "RED's routes as the new zebra resolves them",
        )
    finally:
        edit_ok(r1, "remove", NETI_PATH)
        r1.run("ip route del %s table 10" % NETI)
        kernel_route(r1, G1)
    wait_for(
        all_of(red_has_at_r2(r2, NETI, has=False), steady(r1, r2)),
        "RED's routes without %s" % NETI,
    )


# NETR's next hop without its /32
NETR_NH_ADDR = "192.0.2.50"
ETH1_FLAGS = "%s/all-instances/interface[name='r1-eth1']" % TOP


def kernel_has_mpls(router):
    "The kernel of router has MPLS: zebra can install its entries."
    out = router.run("test -e /proc/sys/net/mpls/platform_labels && echo yes")
    return out.strip() == "yes"


def installed_lsps(r1):
    """zebra's BGP MPLS entries at r1: in-label to (whether zebra has the
    entry installed, its BGP next hops), each next hop (gateway,
    interface, out-label stack, installed). None where zebra did not answer
    or answered something that is no MPLS table."""
    out = vtysh_json(r1, "show mpls table json")
    if not isinstance(out, dict):
        return None
    lsps = {}
    for entry in out.values():
        if not isinstance(entry, dict) or not isinstance(entry.get("inLabel"), int):
            return None
        hops = [
            (
                hop.get("nexthop"),
                hop.get("interface"),
                tuple(hop.get("outLabelStack", [])),
                hop.get("installed") is True,
            )
            for hop in entry.get("nexthops", [])
            if hop.get("type", "").lower() == "bgp"
        ]
        if hops:
            lsps[entry["inLabel"]] = (entry.get("installed") is True, hops)
    return lsps


def lsp_wrong(lsps, label, gateway, interface, out=()):
    """Why zebra's entry of label is not the one installed entry to gateway
    on interface with the out-label stack out, or None."""
    if label not in lsps:
        return "zebra has no BGP entry of %s" % label
    installed, hops = lsps[label]
    want = [(gateway, interface, tuple(out), True)]
    if installed and hops == want:
        return None
    return "zebra's entry of %s: installed %s, %s, not %s" % (
        label,
        installed,
        hops,
        want,
    )


def lsps_to(lsps, gateway):
    "The labels of zebra's BGP entries with a next hop to gateway."
    return sorted(
        label for label, (_, hops) in lsps.items() if any(h[0] == gateway for h in hops)
    )


def held_label(r2, prefix):
    """r2's label of RED's prefix from one valid path with one label, or
    (None, the reason there is none)."""
    out = vtysh_json(r2, "show bgp ipv4 vpn rd %s %s json" % (RED_RD, prefix))
    if out is None:
        return None, "r2 did not answer"
    paths = out.get(RED_RD, {}).get("paths", [])
    if len(paths) != 1:
        return None, "r2 has %d paths of %s" % (len(paths), prefix)
    if paths[0].get("valid") is not True:
        return None, "r2's path of %s is not valid" % prefix
    labels = paths[0].get("remoteLabels") or []
    if len(labels) != 1:
        return None, "r2: %s has the labels %s" % (prefix, labels)
    return labels[0], None


def red_prefixes_at_r2(r2):
    """The prefixes r2 holds under RED's RD, None where r2 did not answer
    with its VPN table (r2 originates VPN routes: it is never empty)."""
    out = vtysh_json(r2, "show bgp ipv4 vpn json")
    routes = out.get("routes") if isinstance(out, dict) else None
    rds = routes.get("routeDistinguishers") if isinstance(routes, dict) else None
    if not isinstance(rds, dict) or not rds:
        return None
    return sorted(rds.get(RED_RD, {}))


def forwarded_installed(r1, r2, prefix, gateway, interface="r1-eth1"):
    """A check: r2 holds one label for prefix from a valid path, and zebra
    has that label installed to gateway on interface, its label taken off."""

    def check():
        label, why = held_label(r2, prefix)
        if why:
            return why
        lsps = installed_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        return lsp_wrong(lsps, label, gateway, interface)

    return check


def bgpd_resolution(r1, vrf, address):
    """bgpd's resolution of its next hop address in vrf: a list of
    (gateway, interface), None where bgpd has no valid entry of it."""
    out = vtysh_json(r1, "show bgp vrf %s nexthop %s json" % (vrf, address))
    entry = out.get("ipv4", {}).get(address) if isinstance(out, dict) else None
    if not isinstance(entry, dict) or entry.get("valid") is not True:
        return None
    return [
        (hop.get("ip"), hop.get("interfaceName")) for hop in entry.get("nexthops", [])
    ]


def bgpd_interface_flags(r1, name):
    """The lines of bgpd's flags of the interface name in its state text,
    None where bgpd did not answer with its configuration."""
    text = r1.vtysh_cmd("show bgp state-text")
    if "router bgp " not in text:
        return None
    lines, current = [], False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("interface "):
            current = line.split()[1] == name
        elif line in ("exit", "!"):
            current = False
        elif current:
            lines.append(line)
    return sorted(lines)


def mpls_forwarding_on_eth1(r1, value):
    "mpls-forwarding of r1-eth1: True, False, or None for no entry of r1-eth1."
    if value is None:
        edit_ok(r1, "remove", ETH1_FLAGS)
        return
    edit_ok(
        r1,
        "merge",
        TOP,
        {
            MODULE: {
                "all-instances": {
                    "interface": [{"name": "r1-eth1", "mpls-forwarding": value}]
                }
            }
        },
    )


def test_mpls_forwarding_keeps_a_recursive_gateway(tgen):
    """mpls-forwarding written true, false and removed on r1-eth1, the
    interface NETR's next hop 192.0.2.50 resolves through recursively (via
    10.0.3.3): bgpd keeps the resolution zebra gave, NETR keeps its label
    and zebra forwards it to 10.0.3.3, with no entry to 192.0.2.50 on the
    link."""
    r1, r2, _ = routers(tgen)
    assert kernel_has_mpls(r1), "r1's kernel has no MPLS: zebra installs nothing"
    wait_for(forwarded_installed(r1, r2, NETR, G1), "NETR's label to 10.0.3.3")
    label, why = held_label(r2, NETR)
    assert why is None, why

    def kept():
        got = bgpd_resolution(r1, "red", NETR_NH_ADDR)
        if got != [(G1, "r1-eth1")]:
            return "bgpd resolves %s through %s" % (NETR_NH_ADDR, got)
        now, why = held_label(r2, NETR)
        if why:
            return why
        if now != label:
            return "r2 holds %s for NETR, not %s" % (now, label)
        lsps = installed_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        wrong = lsp_wrong(lsps, label, G1, "r1-eth1")
        if wrong:
            return wrong
        on_link = lsps_to(lsps, NETR_NH_ADDR)
        return "zebra forwards %s to %s" % (on_link, NETR_NH_ADDR) if on_link else None

    try:
        for value in (True, False, None):
            mpls_forwarding_on_eth1(r1, value)
            want = ["mpls bgp forwarding"] if value else []

            def flags_written():
                got = bgpd_interface_flags(r1, "r1-eth1")
                return None if got == want else "bgpd runs r1-eth1 with %s" % got

            # the flag and the walk of the next hops over r1-eth1 are one
            # event of bgpd: once the flag shows, the walk has run
            wait_for(flags_written, "mpls-forwarding %s on r1-eth1" % value)
            wait_for(kept, "NETR after mpls-forwarding %s on r1-eth1" % value)
    finally:
        edit_ok(r1, "remove", ETH1_FLAGS)


# r2's VPN route of RED's import RT, its label, and the next hop r2 sends
# it with when a test makes r1 reach r2's routes recursively
R2_RD = "65002:1"
R2_NET = "10.2.2.0/24"
R2_LABEL = 2222
FAR = "192.0.2.60"
R2_GW1 = "10.0.12.2"
R2_GW2 = "10.0.12.20"
ETH0_FLAGS = "%s/all-instances/interface[name='r1-eth0']" % BGP
R2_CONNECTED_CHECK = "%s/neighbor[address='%s']/connected-check" % (BGP, R2)


def far_route(r1, gateway):
    "r1's kernel route to FAR in the default table, through gateway on r1-eth0."
    r1.cmd_raises("ip route replace %s/32 via %s dev r1-eth0" % (FAR, gateway))


def r2_route_at_r1_through(r1, nexthop):
    "A check: r1 has r2's route R2_NET once, with the BGP next hop nexthop."

    def check():
        out = vtysh_json(r1, "show bgp ipv4 vpn rd %s %s json" % (R2_RD, R2_NET))
        if out is None:
            return "r1 did not answer"
        paths = out.get(R2_RD, {}).get("paths", [])
        if len(paths) != 1:
            return "r1 has %d paths of %s" % (len(paths), R2_NET)
        hops = [hop.get("ip") for hop in paths[0].get("nexthops", [])]
        return None if hops == [nexthop] else "r1 has %s through %s" % (R2_NET, hops)

    return check


def swap_through(r1, gateway):
    """A check: bgpd resolves FAR through gateway on r1-eth0, and zebra has
    one BGP entry that swaps to r2's label R2_LABEL, installed to gateway
    on r1-eth0."""

    def check():
        got = bgpd_resolution(r1, "default", FAR)
        if got != [(gateway, "r1-eth0")]:
            return "bgpd resolves %s through %s" % (FAR, got)
        lsps = installed_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        swaps = sorted(
            label
            for label, (_, hops) in lsps.items()
            if any(hop[2] == (R2_LABEL,) for hop in hops)
        )
        if len(swaps) != 1:
            return "zebra swaps %s to %d" % (swaps, R2_LABEL)
        return lsp_wrong(lsps, swaps[0], gateway, "r1-eth0", (R2_LABEL,))

    return check


def test_swap_follows_a_gateway_change(tgen):
    """l3vpn-multi-domain-switching on r1-eth0 and r2's routes sent with the
    next hop 192.0.2.60, which r1 reaches through a kernel route via
    10.0.12.2: zebra swaps r1's label of 10.2.2.0/24 to 2222 via 10.0.12.2.
    The kernel route goes via 10.0.12.20 with path, next hop and label
    unchanged: the swap goes via 10.0.12.20."""
    r1, r2, _ = routers(tgen)
    assert kernel_has_mpls(r1), "r1's kernel has no MPLS: zebra installs nothing"
    try:
        far_route(r1, R2_GW1)
        config(
            r2,
            "configure terminal\n"
            "route-map nh-far permit 10\n"
            " set ipv4 vpn next-hop %s\n"
            "exit\n"
            "router bgp 65002\n"
            " address-family ipv4 vpn\n"
            "  neighbor %s route-map nh-far out\n"
            " exit-address-family\n"
            "exit\n" % (FAR, R1),
        )
        edit_ok(
            r1,
            "merge",
            BGP,
            {MODULE: {"neighbor": [{"address": R2, "connected-check": False}]}},
        )
        edit_ok(
            r1,
            "merge",
            BGP,
            {
                MODULE: {
                    "all-instances": {
                        "interface": [
                            {"name": "r1-eth0", "l3vpn-multi-domain-switching": True}
                        ]
                    }
                }
            },
        )
        wait_for(established(r2, R1), "r2's session to r1", count=90)
        wait_for(r2_route_at_r1_through(r1, FAR), "r2's route through %s" % FAR)
        wait_for(swap_through(r1, R2_GW1), "the swap via %s" % R2_GW1)
        far_route(r1, R2_GW2)
        wait_for(swap_through(r1, R2_GW2), "the swap via %s" % R2_GW2)
    finally:
        edit_ok(r1, "remove", ETH0_FLAGS)
        edit_ok(r1, "remove", R2_CONNECTED_CHECK)
        r2.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65002\n"
            " address-family ipv4 vpn\n"
            "  no neighbor %s route-map nh-far out\n"
            " exit-address-family\n"
            "exit\n"
            "no route-map nh-far\n" % R1
        )
        r1.run("ip route del %s/32" % FAR)
    wait_for(established(r2, R1), "r2's session to r1 again", count=90)
    wait_for(r2_route_at_r1_through(r1, R2), "r2's route through r2 again")
    wait_for(steady(r1, r2), "RED's routes after the swap test", count=90)


def test_unreachable_next_hop_releases_its_label(tgen):
    """NETR on a label of its own to 10.0.3.30, then its next hop
    192.0.2.50 unreachable (the kernel route gone, the session and NETR at
    r1 stay): r2 has NETR no more, zebra has no entry of NETR's label and
    none to 10.0.3.30, NET3's label stays to 10.0.3.3."""
    r1, r2, _ = routers(tgen)
    assert kernel_has_mpls(r1), "r1's kernel has no MPLS: zebra installs nothing"
    try:
        kernel_route(r1, G2)
        wait_for(
            all_of(
                forwarded_installed(r1, r2, NETR, G2),
                forwarded_installed(r1, r2, NET3, G1),
            ),
            "NETR's own label to %s" % G2,
        )
        label, why = held_label(r2, NETR)
        assert why is None, why
        r1.cmd_raises("ip route del %s table 10" % NETR_NH)

        def released():
            prefixes = red_prefixes_at_r2(r2)
            if prefixes is None:
                return "r2 did not answer with its VPN table"
            if prefixes != [NET3]:
                return "r2 has %s of RED, not only %s" % (prefixes, NET3)
            stays = forwarded_installed(r1, r2, NET3, G1)()
            if stays:
                return stays
            lsps = installed_lsps(r1)
            if lsps is None:
                return "zebra did not answer"
            if label in lsps:
                return "zebra keeps NETR's label %s: %s" % (label, lsps[label])
            to_g2 = lsps_to(lsps, G2)
            return "zebra forwards %s to %s" % (to_g2, G2) if to_g2 else None

        wait_for(released, "NETR's label after its next hop went")
    finally:
        kernel_route(r1, G1)
    wait_for(steady(r1, r2), "RED's routes with NETR's next hop back")


# a second route of r3 and its next hop, both next hops resolved by r1
# through one link-local gateway, each on an interface of its own
NETR2 = "198.51.101.0/24"
NETR2_NH = "192.0.2.51/32"
LL_GW = "fe80::1"
LL_DEV = "r1-ll"


def ll_route(r1, nexthop, dev):
    "r1's kernel route in red to nexthop, through LL_GW on dev."
    r1.cmd_raises(
        "ip route replace %s table 10 via inet6 %s dev %s" % (nexthop, LL_GW, dev)
    )


def zebra_kernel_hops(r1, prefix):
    """zebra's next hops of its kernel route of prefix in red, each
    (gateway, its family, interface), a directly connected one with no
    gateway and no family. None where zebra has no kernel route of prefix."""
    out = vtysh_json(r1, "show ip route vrf red %s json" % prefix)
    routes = out.get(prefix) if isinstance(out, dict) else None
    if not isinstance(routes, list):
        return None
    for route in routes:
        if route.get("protocol") == "kernel":
            return [
                (hop.get("ip"), hop.get("afi"), hop.get("interfaceName"))
                for hop in route.get("nexthops", [])
            ]
    return None


def test_ipv4_next_hop_through_an_ipv6_gateway(tgen):
    """NETR's next hop 192.0.2.50 through fe80::1 on r1-eth1 alone, a kernel
    route as RFC 8950 has them: zebra reads the IPv6 gateway, bgpd resolves
    the next hop through it, and zebra forwards NETR's label to fe80::1 on
    r1-eth1, with no entry to 192.0.2.50 on the link."""
    r1, r2, _ = routers(tgen)
    assert kernel_has_mpls(r1), "r1's kernel has no MPLS: zebra installs nothing"
    try:
        ll_route(r1, NETR_NH, "r1-eth1")

        def through_ll():
            hops = zebra_kernel_hops(r1, NETR_NH)
            want = [(LL_GW, "ipv6", "r1-eth1")]
            if hops != want:
                return "zebra reads %s through %s, not %s" % (NETR_NH, hops, want)
            got = bgpd_resolution(r1, "red", NETR_NH_ADDR)
            if got != [(LL_GW, "r1-eth1")]:
                return "bgpd resolves %s through %s" % (NETR_NH_ADDR, got)
            wrong = forwarded_installed(r1, r2, NETR, LL_GW)()
            if wrong:
                return wrong
            lsps = installed_lsps(r1)
            if lsps is None:
                return "zebra did not answer"
            on_link = lsps_to(lsps, NETR_NH_ADDR)
            if on_link:
                return "zebra forwards %s to %s" % (on_link, NETR_NH_ADDR)
            return None

        wait_for(through_ll, "NETR's label to %s on r1-eth1" % LL_GW)
    finally:
        kernel_route(r1, G1)
    wait_for(steady(r1, r2), "RED's routes through %s again" % G1)


def label_nexthop_keys(r1, family):
    """The entries of bgpd's per-next-hop label cache of RED for the next
    hops of family ("IPv4", "IPv6"): (gateway, interface of the key or
    None), each as often as bgpd lists it. None where bgpd did not list
    the cache."""
    text = r1.vtysh_cmd("show bgp vrf red label-nexthop")
    header = "Current BGP label nexthop cache for %s" % family
    if header not in text:
        return None
    keys, inside = [], False
    for line in text.splitlines():
        if line.startswith("Current BGP label nexthop cache for "):
            inside = line.startswith(header)
        elif inside and line.startswith(" ") and not line.startswith("  "):
            key = line.split(",")[0].split()
            keys.append((key[0], key[2] if len(key) == 3 else None))
    return sorted(keys)


def test_link_local_gateway_per_interface(tgen):
    """NETR's next hop through fe80::1 on r1-eth1 and NETR2's through
    fe80::1 on r1-ll (r3 sends NETR2 with the next hop 192.0.2.51): one
    gateway address, two adjacencies. Each route has a label of its own,
    zebra forwards each to fe80::1 on its interface, and bgpd's cache has
    an entry of fe80::1 per interface."""
    r1, r2, r3 = routers(tgen)
    assert kernel_has_mpls(r1), "r1's kernel has no MPLS: zebra installs nothing"
    try:
        r1.cmd_raises("ip link add %s type dummy" % LL_DEV)
        r1.cmd_raises("ip link set %s master red" % LL_DEV)
        r1.cmd_raises("ip link set %s up" % LL_DEV)
        ll_route(r1, NETR_NH, "r1-eth1")
        ll_route(r1, NETR2_NH, LL_DEV)
        config(
            r3,
            "configure terminal\n"
            "ip prefix-list netr2 seq 5 permit %s\n"
            "route-map nh-netr permit 15\n"
            " match ip address prefix-list netr2\n"
            " set ip next-hop %s\n"
            "exit\n"
            "router bgp 65003\n"
            " address-family ipv4 unicast\n"
            "  network %s\n"
            " exit-address-family\n"
            "exit\n" % (NETR2, NETR2_NH.split("/")[0], NETR2),
        )

        def apart():
            labels = []
            for prefix, dev in ((NETR, "r1-eth1"), (NETR2, LL_DEV)):
                label, why = held_label(r2, prefix)
                if why:
                    return why
                labels.append(label)
                lsps = installed_lsps(r1)
                if lsps is None:
                    return "zebra did not answer"
                wrong = lsp_wrong(lsps, label, LL_GW, dev)
                if wrong:
                    return "%s: %s" % (prefix, wrong)
            if labels[0] == labels[1]:
                return "r2 holds one label %s for %s and %s" % (labels[0], NETR, NETR2)
            keys = label_nexthop_keys(r1, "IPv6")
            want = sorted([(LL_GW, "r1-eth1"), (LL_GW, LL_DEV)])
            if keys != want:
                return "bgpd's label cache of RED has %s, not %s" % (keys, want)
            return None

        wait_for(apart, "the labels of %s on two interfaces" % LL_GW)
    finally:
        r3.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65003\n"
            " address-family ipv4 unicast\n"
            "  no network %s\n"
            " exit-address-family\n"
            "exit\n"
            "no route-map nh-netr permit 15\n"
            "no ip prefix-list netr2\n" % NETR2
        )
        r1.run("ip route del %s table 10" % NETR2_NH)
        r1.run("ip link del %s" % LL_DEV)
        kernel_route(r1, G1)

    def gone():
        prefixes = red_prefixes_at_r2(r2)
        if prefixes is None:
            return "r2 did not answer with its VPN table"
        if NETR2 in prefixes:
            return "r2 still has %s" % NETR2
        lsps = installed_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        to_ll = lsps_to(lsps, LL_GW)
        return "zebra forwards %s to %s" % (to_ll, LL_GW) if to_ll else None

    wait_for(all_of(gone, steady(r1, r2)), "RED's routes without %s" % NETR2)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
