# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
hm of the segment says nothing by itself: what the leaves say of it meanwhile.

hm answers when it is asked, and its answers go to the leaf of its active member. The
spine sees which leaf announces it. A look every half second, so a gap of a second in
which no leaf announces hm is found.
"""

import json
import os
import sys
import time

from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.evpn_segment import unanswered_hold_ok
from lib.mgmt_edit import config, edit_ok
from lib.topolog import logger

from irb_mh_common import (
    CWD,
    HM_BOND,
    HM_IP,
    HM_IP6,
    HM_MAC,
    HM_MEMBER,
    LEAF_LO,
    LEAVES,
    case_config,
    check_claimed,
    ecomm,
    expect,
    hm_announce,
    paths,
    ping,
    set_active,
    type2,
    vip,
    vip6,
)

ADDRESSES = (HM_IP, HM_IP6)
INSTANCES = "/frr-bgp:bgp/all-instances"

# The longest time for which the kernel calls a neighbor REACHABLE
AGE = 45
# three questions of the kernel, a second apart, and the way to the spine
ANSWER = 8


def hold_time(leaf, seconds):
    "None: the default, 18 minutes."
    if seconds is None:
        config(leaf, "configure terminal\nno evpn mh neigh-holdtime 1\n")
    else:
        config(leaf, "configure terminal\nevpn mh neigh-holdtime %d\n" % seconds)


def configure_silent(tgen, seconds):
    "seconds: how long hm is held without an answer, with the other leaf and without it"
    case_config(tgen, 1, 2)
    for name in LEAVES:
        leaf = tgen.gears[name]
        # the kernel's collection takes no row of a silent host
        topotest.neigh_gc_stale_time(leaf)
        hold_time(leaf, seconds)
        if seconds is not None:
            unanswered_hold_ok(leaf, seconds)


def words(tgen, ip):
    """What each leaf says of ip by the routes of the spine: None, proxy or active. A leaf
    whose bgpd is away is not asked for its route distinguisher."""
    said = {}
    for leaf in LEAVES:
        rd = "%s:100" % LEAF_LO[leaf]
        routes = type2(tgen.gears["spine"], tgen.gears[leaf], 100, rd=rd) or {}
        ps = paths(routes.get((HM_MAC, ip), {}))
        said[leaf] = None
        if ps:
            proxy = all("Proxy" in ecomm(p) for p in ps)
            said[leaf] = "proxy" if proxy else "active"
    return said


def heard_by(tgen, leaf, addresses=ADDRESSES):
    "leaf alone says that hm answers there, the other one announces it for that"
    other = "leaf2" if leaf == "leaf1" else "leaf1"
    for ip in addresses:
        said = words(tgen, ip)
        if said != {leaf: "active", other: "proxy"}:
            return "%s: %s, expected that %s hears it" % (ip, said, leaf)
    return None


def speaks_once(tgen, leaf):
    "hm speaks to its gateways through its member to leaf, and not again by itself."
    set_active(tgen, leaf)
    hm_announce(tgen)
    expect(ping, tgen.gears["hm"], vip6(100))
    expect(heard_by, tgen, leaf, count=120)


def watch(tgen, seconds, until=None, addresses=ADDRESSES):
    """Look for seconds, or until until() is None. Returns what each leaf said with the
    time of each change, and the longest time without anybody, by address."""
    begin = time.monotonic()
    said = {ip: None for ip in addresses}
    gone_since = {ip: None for ip in addresses}
    longest = {ip: 0.0 for ip in addresses}
    log = []

    while time.monotonic() - begin < seconds:
        for ip in addresses:
            now = words(tgen, ip)
            at = time.monotonic() - begin
            if now != said[ip]:
                log.append("%5.1f s %s: %s" % (at, ip, now))
                said[ip] = now
            if any(now.values()):
                gone_since[ip] = None
                continue
            if gone_since[ip] is None:
                gone_since[ip] = at
            longest[ip] = max(longest[ip], at - gone_since[ip] + 0.1)
        if until and until() is None:
            break
        topotest.sleep(0.5, "hm says nothing")
    logger.info("what the leaves said:\n%s", "\n".join(log))
    return log, longest


def stays_announced(tgen, seconds, what, until=None, addresses=ADDRESSES):
    log, longest = watch(tgen, seconds, until, addresses)
    assert not any(longest.values()), "%s: nobody announced hm for %s s:\n%s" % (
        what,
        longest,
        "\n".join(log),
    )
    return log


def answers(tgen, on):
    "hm goes away without a word, or is back without one."
    hm = tgen.gears["hm"]
    hm.cmd_raises(
        "ip link set dev %s arp %s && sysctl -qw net.ipv6.conf.%s.disable_ipv6=%d"
        % (HM_BOND, "on" if on else "off", HM_BOND, 0 if on else 1)
    )
    if on:
        hm.run("ip -6 addr add %s/64 dev %s nodad" % (HM_IP6, HM_BOND))
        hm.run("ip -6 route add default via %s" % vip6(100))


def asks_no_more(leaf):
    """The kernel of leaf has no MAC for hm: the last question to it is over. A host that
    is back in the last second of that one, behind the last request, is heard by nobody:
    its frames say nothing new to a row that has its MAC, and then the row fails."""
    rows = json.loads(leaf.cmd_raises("ip -j neigh show dev vlan100"))
    left = [r for r in rows if r["dst"] in ADDRESSES and "lladdr" in r]
    return str(left) if left else None


def back_behind(tgen, leaf, ip, pause, count, delay):
    """hm has just stopped to answer. It is back delay seconds behind the question with
    number count that leaf asks for ip, counted from the first one behind pause seconds
    without any, and pings its gateway once. Returns what silent_host_back.py prints."""
    gateway = vip(100) if ip == HM_IP else vip6(100)
    script = os.path.join(CWD, "silent_host_back.py")
    args = (HM_BOND, HM_MEMBER[leaf], ip, gateway, pause, count, delay, 4)
    out = tgen.gears["hm"].cmd_raises(
        "%s %s %s" % (sys.executable, script, " ".join(str(arg) for arg in args))
    )
    logger.info("hm is back: %s", out)
    return json.loads(out)


def restarts_gracefully(leaf):
    spine = LEAF_LO["spine"]
    shown = leaf.vtysh_cmd("show bgp neighbors %s json" % spine, isjson=True)
    peer = shown.get(spine, {})
    able = peer.get("neighborCapabilities", {}).get("gracefulRestart")
    got = (peer.get("bgpState"), able)
    return None if got == ("Established", "advertisedAndReceived") else str(got)


def graceful(leaf, on):
    "bgpd's routes stay at the spine while it restarts, or they do not."
    if on:
        restart = {"mode": "restarter", "preserve-forwarding-state": True}
        tree = {"frr-bgp:bgp": {"all-instances": {"graceful-restart": restart}}}
        edit_ok(leaf, "merge", "/frr-bgp:bgp", tree)
        # the change starts the session anew
        expect(restarts_gracefully, leaf, count=60)
        return
    for name in ("mode", "preserve-forwarding-state"):
        edit_ok(leaf, "remove", "%s/graceful-restart/%s" % (INSTANCES, name))


def restart(tgen, name, daemons, away, seconds, kept=False, meanwhile=None):
    """The daemons of the leaf are away for away seconds, behind what meanwhile() does. The
    hold time is not stored. kept: the spine keeps the routes of the leaf meanwhile."""
    kill_router_daemons(tgen, name, daemons, save_config=False)
    try:
        if meanwhile:
            meanwhile()
        log = stays_announced(tgen, away, "%s of %s are away" % (daemons, name))
        gone = [line for line in log if "'%s': None" % name in line]
        assert bool(gone) != kept, "what the spine has of %s: %s" % (name, log)
    finally:
        start_router_daemons(tgen, name, daemons)
        if "zebra" in daemons:
            hold_time(tgen.gears[name], seconds)
    return log
