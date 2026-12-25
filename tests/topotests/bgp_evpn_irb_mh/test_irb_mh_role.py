#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What zebra makes of a segment's role and of its other nodes when its inputs
come late or go, on the topology of irb_mh_common.py. leaf1 is the designated
forwarder by its preference, leaf2 is not.

- The show says why a leaf has its role, and that no filter is in force.
- zebra starts again under a bgpd that stays, and its configuration comes
  after bgpd has connected.
- The node has no VTEP address left, and has one again.
- EVPN moves to another VRF while a message about the other node is on its way.
- A segment is configured to bypass before its bond exists.
- A segment is configured on an interface that is no bond, before and after
  the kernel has it.
"""

import json
import os
import re
import signal
import subprocess
import sys
from datetime import datetime

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons
from lib.evpn import evpn_zebra_es
from lib.held_zebra import SlowDataplane
from lib.mgmt_edit import edits_ok
from lib.topogen import get_topogen
from lib.topolog import logger

from irb_mh_common import (
    ESI,
    HM_IP,
    LEAF_LO,
    ROOT,
    case_config_loads,
    case_convergence,
    check_es,
    config,
    configure,
    edit_ok,
    expect,
    hm_announce,
    mode1_dataplane,
    ping,
    set_active,
    start,
    stop,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, mode1_dataplane)
    case_config_loads(tgen)
    configure(tgen, 1)
    case_convergence(tgen)


def teardown_module(_mod):
    stop(get_topogen())


def start_zebra(leaf):
    "leaf's zebra as the harness starts it, without waiting for mgmtd."
    leaf.cmd_raises(
        "cd %s && /usr/lib/frr/zebra --command-log-always --log file:zebra.log"
        " --log-level debug -d </dev/null >/dev/null 2>&1" % leaf.gearlogdir
    )


def load_classic(leaf):
    "What tools/frrcommon.sh does after it started one daemon."
    leaf.cmd_raises("vtysh -b -d zebra")


def restart_zebra(leaf, late):
    """leaf's zebra starts again. With late its configuration comes when bgpd
    has been its client for a while."""
    kill_router_daemons(leaf.tgen, leaf.name, ["zebra"], save_config=False)
    if not late:
        start_zebra(leaf)
        load_classic(leaf)
        return
    mgmtd = leaf.claim_locked_pidfile("/var/run/frr/mgmtd.pid")
    assert mgmtd is not None, "mgmtd does not run on %s" % leaf.name
    assert mgmtd.signal(signal.SIGSTOP), "mgmtd on %s exited" % leaf.name
    try:
        start_zebra(leaf)

        def connected():
            out = leaf.cmd("vtysh -d zebra -c 'show zebra client summary'")
            return None if "bgp" in out else "bgpd is no client of zebra: %s" % out

        expect(connected, count=60)
        # EVPN is off: what bgpd sends at the connect finds it so
        topotest.run_and_expect(lambda: connected() is None, False, count=5, wait=1)
    finally:
        continued = mgmtd.signal(signal.SIGCONT)
        mgmtd.close()
    assert continued, "mgmtd on %s exited while it was stopped" % leaf.name
    load_classic(leaf)


def marked_indexes(leaf):
    """The index of each node, as the kernel's peer markers have it: handle
    0x60010000 + index, by the node's address."""
    raw = leaf.cmd_raises("tc -j filter show dev vxlan0 ingress").strip()
    found = {}
    for entry in json.loads(raw) if raw else []:
        options = entry.get("options", {})
        vtep = options.get("keys", {}).get("enc_src_ip")
        if vtep:
            handle = options["handle"]
            handle = handle if isinstance(handle, int) else int(handle, 0)
            found[vtep] = handle - 0x60010000
    return found


def filters_shown(leaf, reason, vteps, state=("enforced", None)):
    """The state of the segment's broadcast filters beside the role's reason and
    the nodes to filter, each with the index that its marker has in the kernel.
    Which one that is depends on what the kernel held when zebra started."""
    es = evpn_zebra_es(leaf, ESI)
    marked = marked_indexes(leaf)
    missing = [vtep for vtep in vteps if vtep not in marked]
    if missing:
        return "%s: no marker of %s in the kernel: %s" % (leaf.name, missing, marked)
    want = {
        "state": state[0],
        "reason": state[1],
        "dfReason": reason,
        "splitHorizonVteps": [{"vtep": vtep, "index": marked[vtep]} for vtep in vteps],
    }
    found = es.get("bumFilter", {})
    got = {key: found.get(key) for key in want}
    if got != want:
        return "%s: bumFilter %s, expected %s" % (leaf.name, got, want)
    if es.get("redirect") != "not enforced":
        return "%s: redirect %s" % (leaf.name, es.get("redirect"))
    return None


def start_over(leaf):
    "zebra takes out the filters nobody wants, also those of an earlier run."
    found = leaf.vtysh_cmd("show evpn es-filter json", isjson=True).get("start")
    return None if found == "over" else "%s: the start %s" % (leaf.name, found)


def test_filters_shown():
    """The show says why a leaf has its role, and that the filters for it are in
    the kernel."""
    tgen = get_topogen()
    leaf1, leaf2 = (tgen.gears[n] for n in ("leaf1", "leaf2"))
    lo1, lo2 = [LEAF_LO["leaf1"]], [LEAF_LO["leaf2"]]
    expect(filters_shown, leaf1, "elected", lo2, count=60)
    expect(filters_shown, leaf2, "elected", lo1, count=60)
    leaf2.cmd_raises("ip link set hostbond1 down")
    try:
        expect(filters_shown, leaf2, "down", lo1, count=30)
        expect(filters_shown, leaf1, "elected", [], count=30)
    finally:
        leaf2.cmd_raises("ip link set hostbond1 up")
        expect(check_es, leaf1, True, True, True, count=60)
        expect(check_es, leaf2, True, True, False, count=60)


@pytest.mark.parametrize("restart", ["none", "none-again", "at-once", "late"])
def test_host_behind_the_other_node_after_restart(restart):
    """leaf2 loses its port of the segment: leaf2's own host reaches the
    segment's host through leaf1, also when leaf2's zebra has started again."""
    tgen = get_topogen()
    leaf1, leaf2, h2 = (tgen.gears[n] for n in ("leaf1", "leaf2", "h2"))

    def reaches():
        hm_announce(tgen)
        return ping(h2, HM_IP)

    set_active(tgen, "leaf1")
    expect(reaches, count=60)
    if restart in ("at-once", "late"):
        restart_zebra(leaf2, restart == "late")
        expect(local_again, leaf2, count=60)
        expect(reaches, count=60)
    leaf2.cmd_raises("ip link set hostbond1 down")
    try:
        expect(check_es, leaf1, True, False, True, count=60)
        expect(reaches, count=40)
    finally:
        leaf2.cmd_raises("ip link set hostbond1 up")
        expect(check_es, leaf1, True, True, True, count=60)
        # leaf1's route comes anew, so the next case starts whole
        for state in ("down", "up"):
            leaf1.cmd_raises("ip link set hostbond1 " + state)
            expect(check_es, leaf1, state == "up", True, count=60)
        expect(check_es, leaf2, True, True, False, count=60)


def local_again(leaf):
    "The new zebra has its port of the segment, whatever it knows of others."
    flags = evpn_zebra_es(leaf, ESI).get("flags", [])
    missing = {"local", "operUp", "bridgePort", "readyForBgp"} - set(flags)
    return "%s: segment without %s" % (leaf.name, missing) if missing else None


@pytest.mark.parametrize("late", [False, True], ids=["at-once", "late"])
@pytest.mark.parametrize("name", ["leaf1", "leaf2"])
def test_other_node_after_restart(name, late):
    """The new zebra knows the segment's other node, and with it which of the
    two is the designated forwarder."""
    tgen = get_topogen()
    leaf = tgen.gears[name]
    restart_zebra(leaf, late)
    try:
        expect(check_es, leaf, True, True, name == "leaf1", count=60)
    finally:
        # the other node's route comes anew, so the next case starts whole
        other = tgen.gears["leaf2" if name == "leaf1" else "leaf1"]
        other.cmd_raises("ip link set hostbond1 down")
        expect(check_es, other, False, True, count=30)
        other.cmd_raises("ip link set hostbond1 up")
        expect(check_es, leaf, True, True, name == "leaf1", count=60)


def test_no_vtep_address():
    """leaf2 loses its only VXLAN device's link: it has no VTEP address for the
    segment, takes no part in the election and is not held back by it. With the
    link again it is not the designated forwarder. The other node goes from the
    segment with the address, and that is what runs the election."""
    leaf = get_topogen().gears["leaf2"]
    expect(check_es, leaf, True, True, False)
    # a start keeps the filters nobody wants yet, and the address is one it waits for
    expect(start_over, leaf, count=90)
    leaf.cmd_raises("ip link set vxlan0 down")
    try:

        def no_address():
            out = leaf.vtysh_cmd("show evpn json", isjson=True)
            got = out.get("esOriginatorIp")
            return None if got == "0.0.0.0" else "originator %s" % got

        expect(no_address, count=30)

        def not_held():
            es = evpn_zebra_es(leaf, ESI)
            flags = es.get("flags", [])
            logger.info("without an address: %s", es)
            return "leaf2 is held back: %s" % flags if "nonDF" in flags else None

        expect(not_held, count=20)
        why = ("not enforced", "no originator address")
        expect(filters_shown, leaf, "not ready", [], why, count=20)
    finally:
        leaf.cmd_raises("ip link set vxlan0 up")
        expect(check_es, leaf, True, True, False, count=60)


NEIGHBOR = "/frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor[address='10.20.20.20']"


def underlay(leaf, vrf):
    """leaf's EVPN domain is over vrf, which has a BGP instance. The neighbor
    of the default VRF has EVPN while that is the one."""
    session = {
        "address": "10.20.20.20",
        "address-family": {"l2vpn-evpn": {"admin-state": "enable"}},
    }
    if vrf == "default":
        evpn = ("merge", NEIGHBOR, {"frr-bgp:neighbor": [session]})
    else:
        evpn = ("remove", NEIGHBOR + "/address-family/l2vpn-evpn", None)
    edits_ok(
        leaf,
        [
            (
                "merge",
                ROOT,
                {
                    "frr-services:services": {
                        "domain": [{"name": "dc", "underlay-vrf": vrf}]
                    }
                },
            ),
            evpn,
        ],
    )


def add_moved(leaf):
    "The underlay VRF moved, with a BGP instance. It stays."
    edit_ok(
        leaf,
        "merge",
        "/frr-vrf:vrf[name='moved']",
        {
            "frr-vrf:vrf": [
                {
                    "name": "moved",
                    "type": "underlay",
                    "frr-bgp:bgp": {
                        "autonomous-system": 65000,
                        "router-id": LEAF_LO[leaf.name],
                    },
                }
            ]
        },
    )
    if "moved" not in leaf.cmd_raises("ip -br link show type vrf"):
        leaf.cmd_raises("ip link add moved type vrf table 1077")
        leaf.cmd_raises("ip link set moved up")


def bgpd_has_peer(leaf, there):
    "bgpd counts leaf1 as a node of the segment that is active, or not."
    out = leaf.vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI, isjson=True) or {}
    active = [
        v.get("vtep_ip") for v in out.get("vteps", []) if "active" in v.get("flags", [])
    ]
    if there == (LEAF_LO["leaf1"] in active):
        return None
    return "bgpd's segment on %s: %s" % (leaf.name, out.get("vteps"))


def test_peer_on_its_way_while_evpn_moves():
    """bgpd tells leaf2's zebra the segment's other node while zebra is slowed
    down, and EVPN moves to another VRF before zebra had time for the message.
    No peer of the old one is left there, and with EVPN back the segment is
    whole again. Which of the two zebra takes first is not fixed."""
    tgen = get_topogen()
    leaf1, leaf2 = (tgen.gears[n] for n in ("leaf1", "leaf2"))
    expect(check_es, leaf2, True, True, False, count=60)
    add_moved(leaf2)
    try:
        leaf1.cmd_raises("ip link set hostbond1 down")
        expect(bgpd_has_peer, leaf2, False, count=60)
        expect(check_es, leaf2, True, False, count=60)
        held = SlowDataplane(leaf2, 2, syscall="ppoll", thread="zebra")
        try:
            leaf1.cmd_raises("ip link set hostbond1 up")
            expect(bgpd_has_peer, leaf2, True, count=60)
            underlay(leaf2, "moved")
        finally:
            held.stop()
        expect(check_es, leaf2, True, False, count=60)
        # and it stays so
        topotest.run_and_expect(
            lambda: check_es(leaf2, True, False) is None, False, count=5, wait=1
        )
        assert check_es(leaf2, True, False) is None
    finally:
        leaf1.cmd_raises("ip link set hostbond1 up")
        underlay(leaf2, "default")
    expect(check_es, leaf2, True, True, False, count=90)
    expect(check_es, leaf1, True, True, True, count=60)


def _first_opened(told):
    """Seconds between the first drop of a node that is not the forwarder at
    hostbond1 and its first delete, from what tc monitor told. None: no delete."""
    put = None
    for line in told.splitlines():
        if "dev hostbond1 egress" not in line or " pref 21 " not in line:
            continue
        at = datetime.fromisoformat(re.search(r"\[([^]]+)\]", line).group(1))
        if "deleted" not in line:
            put = put or at
        elif put:
            return (at - put).total_seconds()
    return None


def test_evpn_moves_in_the_first_election():
    """The segment has just come to leaf2 and waits for the routes of the others
    when EVPN moves to another VRF, and with it the address its routes are sent
    from goes and comes. The port stays closed to the overlay's broadcast until
    the wait is over: leaf2 does not take itself for the only node."""
    tgen = get_topogen()
    leaf2 = tgen.gears["leaf2"]
    expect(check_es, leaf2, True, True, False, count=60)
    add_moved(leaf2)
    text = "configure terminal\ninterface hostbond1\n%s evpn mh es-id%s\n"
    config(leaf2, text % (" no", ""))
    expect(
        lambda: "still there" if evpn_zebra_es(leaf2, ESI).get("bumFilter") else None
    )
    monitor = leaf2.popen(
        ["stdbuf", "-oL", "tc", "-ts", "monitor"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        config(leaf2, text % ("", " 1"))
        underlay(leaf2, "moved")
        # with no other node in the new VRF it is the forwarder at the end
        expect(check_es, leaf2, True, False, True, count=30)
        expect(filters_shown, leaf2, "elected", [], count=30)
    finally:
        monitor.terminate()
        told, _ = monitor.communicate(timeout=30)
        underlay(leaf2, "default")
    expect(check_es, leaf2, True, True, False, count=90)
    expect(filters_shown, leaf2, "elected", [LEAF_LO["leaf1"]], count=60)
    opened = _first_opened(told)
    assert opened is not None and opened > 2, "the port opened after %s s: %s" % (
        opened,
        told,
    )


def test_bypass_configured_first():
    """A segment and its bypass are configured before the kernel has the bond:
    the bond comes with both, and bypass ends when the configuration does."""
    leaf = get_topogen().gears["leaf1"]
    esi = "03:44:38:39:ff:ff:23:00:00:17"

    def reason(want):
        es = evpn_zebra_es(leaf, esi)
        got = es.get("bumFilter", {}).get("dfReason")
        flags = es.get("flags", [])
        if got == want and ("bypass" in flags) == (want == "bypass"):
            return None
        return "segment of bond23: %s, flags %s, expected %s" % (got, flags, want)

    try:
        config(
            leaf,
            "configure terminal\ninterface bond23\n evpn mh es-id 23\n"
            " evpn mh es-sys-mac 44:38:39:ff:ff:23\n evpn mh bypass\n",
        )
        leaf.cmd_raises("ip link add bond23 type bond mode 802.3ad")
        expect(lambda: reason("bypass"))
        config(leaf, "configure terminal\ninterface bond23\n no evpn mh bypass\n")
        expect(lambda: reason("down"))
    finally:
        config(
            leaf,
            "configure terminal\ninterface bond23\n no evpn mh bypass\n"
            " no evpn mh es-id\n no evpn mh es-sys-mac\n",
        )
        leaf.cmd("ip link del bond23")


def test_segment_on_no_bond():
    """The same configuration on an interface that is no bond gives the same
    answer, whether the kernel or the configuration was first."""
    leaf = get_topogen().gears["leaf1"]
    text = (
        "configure terminal\ninterface %s\n evpn mh es-id %d\n"
        " evpn mh es-sys-mac 44:38:39:ff:ff:%02d\n"
    )
    seen = {}
    for n, dev, first in ((21, "nb1", True), (22, "nb2", False)):
        if first:
            leaf.cmd_raises("ip link add %s type dummy" % dev)
            expect(lambda d=dev: None if known(leaf, d) else "no %s" % d)
        config(leaf, text % (dev, n, n))
        if not first:
            leaf.cmd_raises("ip link add %s type dummy" % dev)
            expect(lambda d=dev: None if known(leaf, d) else "no %s" % d)
        esi = "03:44:38:39:ff:ff:%02d:00:00:%02x" % (n, n)
        topotest.run_and_expect(
            lambda e=esi: bool(evpn_zebra_es(leaf, e)), True, count=5, wait=1
        )
        seen[dev] = evpn_zebra_es(leaf, esi).get("flags")
    try:
        assert (
            seen["nb1"] == seen["nb2"]
        ), "segment on a dummy, kernel first: %s, configuration first: %s" % (
            seen["nb1"],
            seen["nb2"],
        )
    finally:
        for dev in seen:
            config(
                leaf,
                "configure terminal\ninterface %s\n no evpn mh es-id\n"
                " no evpn mh es-sys-mac\n" % dev,
            )
            leaf.cmd_raises("ip link del %s" % dev)


def known(leaf, dev):
    "zebra has dev from the kernel."
    out = leaf.vtysh_cmd("show interface %s json" % dev, isjson=True)
    return (out or {}).get(dev, {}).get("index", 0) > 0


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
