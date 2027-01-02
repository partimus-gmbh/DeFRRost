# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
One owner of labeled unicast in bgpd: the receive RIB, the configuration
slot of a setting, the outbound record of a prefix toward a receiver and the
target of a replay come from one mapping (bgpd.h, bgp_rib_safi() and its
siblings). The cases run against r1 in each mode:
test_bgp_lu_owner_classic.py configures r1 through vtysh,
test_bgp_lu_owner_model.py runs r1 with bgpd --model and puts its whole tree
with each step. Both import the cases of this module.

r1 (AS 65001) shares s1 with r2 (AS 65002), r4 (AS 65004) and r5
(AS 65005), and s2 with r3 (AS 65003). All of them run bgpd --model,
their BGP the YANG section of their frr.conf.

- r2 at 192.0.2.2: IPv4 labeled unicast and IPv4 multicast, dynamic
  capability on both ends; a family that goes or comes resets the
  session all the same. It sends LEARNED (r2 alone) and SHARED in
  labeled unicast.
- r2 at 2001:db8:1::2: IPv6 labeled unicast; it sends V6 with a global
  and a link-local next hop (a shared subnet).
- r4 and r5: IPv4 labeled unicast, each sends SHARED: r1 has three paths
  of SHARED.
- r3: receives IPv4 labeled unicast from r1, without ADD-PATH until a case
  sets it.

A promise is observed where it shows, each separately: r1's selected path
(its BGP table), r1's zebra (the route it installs) and r3 (the route r1
sends).
"""

import os

from lib import topotest
from lib.bgp_restart_peers import sessions_before, wait_sessions_back
from lib.mgmt_edit import config, config_loads_ok, edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

R2 = "192.0.2.2"
R2_V6 = "2001:db8:1::2"
R3 = "198.51.100.3"
R4 = "192.0.2.4"
R5 = "192.0.2.5"
R1_TO_R3 = "198.51.100.1"

LEARNED = "172.16.2.0/24"
SHARED = "172.16.1.0/24"
V6 = "2001:db8:f::/64"

BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"

# What a case changes of r1, the same in both modes: the step functions
# below keep it and push it whole (model) or as the lines that changed
# (classic).
DEFAULTS = {
    # r2's IPv4 labeled unicast (192.0.2.2) enabled
    "lu": True,
    # keep-pre-policy-routes / soft-reconfiguration inbound of r2 there
    "keep": False,
    # weight of r2 there, None: unset
    "weight": None,
    # network LEARNED in r1's IPv4 labeled unicast
    "network": False,
    # prefer-global next hop of r1's IPv6 unicast, None: not written
    "prefer_global": None,
    # addpath best-selected count toward r3 in labeled unicast, None: no addpath
    "addpath": None,
}
STATE = dict(DEFAULTS)


def start(request, model):
    """r1 with bgpd --model (model) or a classic bgpd, the others with
    bgpd --model, each with its frr.conf."""
    links = {"s1": ("r1", "r2", "r4", "r5"), "s2": ("r1", "r3")}
    tgen = Topogen(links, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2", "r3", "r4", "r5"):
        if name == "r1" and not model:
            tgen.gears[name].load_frr_config(extra_daemons=["bgpd"])
        else:
            tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    STATE.clear()
    STATE.update(DEFAULTS)
    return tgen


def wait_for(check, what, count=60, wait=1):
    """Run check until it answers None (topotest.run_and_expect()); fail
    with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


# What an observer gives for a show that did not answer
NO_ANSWER = "no answer"


def vtysh_json(router, command):
    """router's JSON object answer to command, None where it printed none
    or a warning object (TopoRouter.vtysh_json())."""
    return router.vtysh_json(command)


def count_of(items):
    "len(items), NO_ANSWER where the observer got no answer."
    return NO_ANSWER if items in (None, NO_ANSWER) else len(items)


def backend(router, present=True):
    "A check: bgpd is (present) or is not a backend of router's mgmtd."

    def check():
        out = router.vtysh_cmd("show mgmt backend-adapter all")
        if ("bgpd" in out) == present:
            return None
        return "bgpd %s a backend of mgmtd" % ("is not" if present else "is still")

    return check


def neighbor(router, address):
    "bgpd's answer about one neighbor, None where it did not show it."
    reply = vtysh_json(router, "show bgp neighbors %s json" % address)
    if reply is None:
        return None
    return reply.get(address)


def established(router, address):
    "A check: router's session to address is Established."

    def check():
        got = (neighbor(router, address) or {}).get("bgpState")
        return (
            None
            if got == "Established"
            else "%s: %s is %s"
            % (
                router.name,
                address,
                got,
            )
        )

    return check


def drops(router, address):
    """How often router's Established session to address went down, None
    where router did not show address. A reset is counted once: the Cease
    of a connection collision on the connection that comes up after it is
    a NOTIFICATION too, but no Established session goes down with it."""
    peer = neighbor(router, address)
    if peer is None:
        return None
    return peer.get("connectionsDropped")


def counter(router, address, key):
    """One message counter of router toward address (messageStats), None
    where router did not show address."""
    peer = neighbor(router, address)
    if peer is None:
        return None
    return peer.get("messageStats", {}).get(key)


# ---- r1's configuration in the two modes ----


def model_tree(state):
    "r1's tree for state."
    lu = {"admin-state": "enable" if state["lu"] else "disable"}
    if state["keep"]:
        lu["keep-pre-policy-routes"] = True
    if state["weight"] is not None:
        lu["weight"] = state["weight"]
    to_r3 = {"admin-state": "enable"}
    if state["addpath"] is not None:
        to_r3["addpath"] = {
            "send": "best-selected",
            "best-selected-count": state["addpath"],
        }
    families = {}
    if state["network"]:
        families["ipv4-labeled-unicast"] = {"network": [{"prefix": LEARNED}]}
    if state["prefer_global"] is not None:
        families["ipv6-unicast"] = {"prefer-global-next-hop": state["prefer_global"]}
    off = {"admin-state": "disable"}

    def lu_only(address, remote_as, family="ipv4-labeled-unicast"):
        return {
            "address": address,
            "remote-as": remote_as,
            "address-family": {"ipv4-unicast": off, family: {"admin-state": "enable"}},
        }

    tree = {
        "autonomous-system": 65001,
        "ebgp-requires-policy": False,
        "network-requires-rib-route": False,
        "send-hard-reset-on-administrative-reset": False,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
        "neighbor": [
            {
                "address": R2,
                "remote-as": 65002,
                "capability": {"dynamic": True},
                "address-family": {
                    "ipv4-unicast": off,
                    "ipv4-multicast": {"admin-state": "enable"},
                    "ipv4-labeled-unicast": lu,
                },
            },
            lu_only(R2_V6, 65002, "ipv6-labeled-unicast"),
            lu_only(R4, 65004),
            lu_only(R5, 65005),
            {
                "address": R3,
                "remote-as": 65003,
                "address-family": {"ipv4-unicast": off, "ipv4-labeled-unicast": to_r3},
            },
        ],
    }
    if families:
        tree["address-family"] = families
    return tree


CLASSIC_BASE = (
    "router bgp 65001\n"
    " no bgp ebgp-requires-policy\n"
    " no bgp network import-check\n"
    " no bgp default ipv4-unicast\n"
    " neighbor {r2} remote-as 65002\n"
    " neighbor {r2} timers connect 1\n"
    " neighbor {r2} capability dynamic\n"
    " neighbor {r2v6} remote-as 65002\n"
    " neighbor {r2v6} timers connect 1\n"
    " neighbor {r4} remote-as 65004\n"
    " neighbor {r4} timers connect 1\n"
    " neighbor {r5} remote-as 65005\n"
    " neighbor {r5} timers connect 1\n"
    " neighbor {r3} remote-as 65003\n"
    " neighbor {r3} timers connect 1\n"
    " address-family ipv4 multicast\n"
    "  neighbor {r2} activate\n"
    " exit-address-family\n"
    " address-family ipv4 labeled-unicast\n"
    "  neighbor {r2} activate\n"
    "  neighbor {r4} activate\n"
    "  neighbor {r5} activate\n"
    "  neighbor {r3} activate\n"
    " exit-address-family\n"
    " address-family ipv6 labeled-unicast\n"
    "  neighbor {r2v6} activate\n"
    " exit-address-family\n"
).format(r2=R2, r2v6=R2_V6, r4=R4, r5=R5, r3=R3)


def classic_lines(old, new):
    "The vtysh lines that take a classic r1 from state old to new."
    lu = []
    if new["lu"] and not old["lu"]:
        lu.append("neighbor %s activate" % R2)
    if new["lu"] and (new["keep"] != old["keep"] or not old["lu"]):
        lu.append(
            "%sneighbor %s soft-reconfiguration inbound"
            % ("" if new["keep"] else "no ", R2)
        )
    if new["lu"] and (new["weight"] != old["weight"] or not old["lu"]):
        if new["weight"] is None:
            lu.append("no neighbor %s weight" % R2)
        else:
            lu.append("neighbor %s weight %d" % (R2, new["weight"]))
    if old["lu"] and not new["lu"]:
        lu.append("no neighbor %s activate" % R2)
    if new["network"] != old["network"]:
        lu.append("%snetwork %s" % ("" if new["network"] else "no ", LEARNED))
    if new["addpath"] != old["addpath"]:
        if new["addpath"] is None:
            lu.append("no neighbor %s addpath-tx-best-selected" % R3)
        else:
            lu.append("neighbor %s addpath-tx-best-selected %d" % (R3, new["addpath"]))
    text = "router bgp 65001\n"
    if lu:
        text += " address-family ipv4 labeled-unicast\n"
        text += "".join("  %s\n" % line for line in lu)
        text += " exit-address-family\n"
    if new["prefer_global"] != old["prefer_global"]:
        text += " address-family ipv6 unicast\n"
        text += "  %snexthop prefer-global\n" % ("" if new["prefer_global"] else "no ")
        text += " exit-address-family\n"
    return text


def configure_base(tgen, model):
    "r1's first configuration: every session, STATE as DEFAULTS."
    r1 = tgen.gears["r1"]
    if model:
        wait_for(backend(r1), "bgpd is no backend of mgmtd")
        edit_ok(r1, "replace", BGP, {MODULE: model_tree(STATE)})
    else:
        config(r1, "configure terminal\n" + CLASSIC_BASE)


def step(tgen, model, **changes):
    "Change STATE by changes and give r1 the result, in one commit for the model."
    old = dict(STATE)
    STATE.update(changes)
    r1 = tgen.gears["r1"]
    if model:
        edit_ok(r1, "replace", BGP, {MODULE: model_tree(STATE)})
    else:
        config(r1, "configure terminal\n" + classic_lines(old, STATE))


# ---- observations ----


def r1_paths(r1, prefix, afi="ipv4"):
    """r1's paths of prefix in the unicast RIB, which holds labeled unicast
    too; None where bgpd did not answer."""
    reply = vtysh_json(r1, "show bgp %s unicast %s json" % (afi, prefix))
    if reply is None:
        return None
    return reply.get("paths", [])


def r1_selected(r1, prefix):
    "r1's selected path of prefix as (peer, weight), None without one."
    paths = r1_paths(r1, prefix)
    if paths is None:
        return NO_ANSWER
    for path in paths:
        if path.get("bestpath", {}).get("overall"):
            return (path.get("peer", {}).get("peerId"), path.get("weight", 0))
    return None


def r1_path_from(r1, prefix, address):
    "r1's path of prefix from address, None without one."
    paths = r1_paths(r1, prefix)
    if paths is None:
        return NO_ANSWER
    for path in paths:
        if path.get("peer", {}).get("peerId") == address:
            return path
    return None


# What zebra_next_hop() gives for a BGP route without a next hop
NO_HOP = "a BGP route without a next hop"


def zebra_next_hop(r1, prefix, afi="ip"):
    """The next hop of the BGP route of prefix in r1's zebra, None without
    a BGP route, NO_HOP for a BGP route without a next hop."""
    reply = vtysh_json(r1, "show %s route %s json" % (afi, prefix))
    if reply is None:
        return NO_ANSWER
    for route in reply.get(prefix, []):
        if route.get("protocol") != "bgp":
            continue
        hops = route.get("nexthops", [])
        return hops[0].get("ip") if hops else NO_HOP
    return None


def r3_aspaths(r3, prefix):
    "The AS paths of r3's paths of prefix, sorted; NO_ANSWER where bgpd did not answer."
    route = vtysh_json(r3, "show bgp ipv4 unicast %s json" % prefix)
    if route is None:
        return NO_ANSWER
    return sorted(
        path.get("aspath", {}).get("string", "") for path in route.get("paths", [])
    )


def is_now(observe, want, what):
    "A check: observe() answers want."

    def check():
        got = observe()
        return None if got == want else "%s: %s, not %s" % (what, got, want)

    return check


def v6_used(r1):
    "Which next hop r1 uses of V6 from r2: 'global', 'link-local' or None."
    paths = r1_paths(r1, V6, "ipv6")
    if paths is None:
        return NO_ANSWER
    for path in paths:
        for hop in path.get("nexthops", []):
            if hop.get("used"):
                return hop.get("scope")
    return None


def zebra_v6_kind(r1):
    "Of which kind the next hop of V6 in r1's zebra is: 'global', 'link-local' or None."
    hop = zebra_next_hop(r1, V6, "ipv6")
    if hop in (None, NO_ANSWER, NO_HOP):
        return hop
    return "link-local" if hop.lower().startswith("fe80") else "global"


def observation(tgen):
    """What the cases promise, each where it shows: r1's selected path of
    LEARNED, its zebra's next hop, r3's AS paths of LEARNED and of SHARED,
    and the next hop r1 uses of V6 and installs."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    return {
        "selected": r1_selected(r1, LEARNED),
        "zebra": zebra_next_hop(r1, LEARNED),
        "r3": r3_aspaths(r3, LEARNED),
        "r3 shared": count_of(r3_aspaths(r3, SHARED)),
        "v6": v6_used(r1),
        "zebra v6": zebra_v6_kind(r1),
    }


def write_file(router, path, content):
    "Write a file in router that the daemons can read: mgmtd runs as frr."
    fname = topotest.get_file(content)
    try:
        router.cmd_raises("cp %s %s" % (fname, path))
        router.cmd_raises("chown frr:frr %s && chmod 0644 %s" % (path, path))
    finally:
        os.unlink(fname)


def cold_start(tgen, model):
    """observation() after r1 comes back to its configuration from a cold
    start is the live one: for the model after a restart of bgpd alone
    (mgmtd's running) too, then for both after write memory and a restart
    of the whole router (the saved file). r1's topology frr.conf goes back
    in place at the end."""
    r1 = tgen.gears["r1"]
    live = observation(tgen)
    assert NO_ANSWER not in live.values(), "a show did not answer: %s" % live
    # r3's routes are read on sessions after each restart
    peers = [(tgen.gears[name], "192.0.2.1") for name in ("r2", "r4", "r5")]
    peers.append((tgen.gears["r3"], R1_TO_R3))

    def same(when):
        def check():
            got = observation(tgen)
            return None if got == live else "%s: %s, live %s" % (when, got, live)

        return check

    if model:
        before = sessions_before(peers)
        r1.net.killRouterDaemons(["bgpd"])
        wait_for(backend(r1, present=False), "bgpd did not stop")
        r1.net.startRouterDaemons(["bgpd"])
        wait_for(backend(r1), "bgpd did not come back")
        wait_sessions_back(peers, before)
        wait_for(same("after a restart of bgpd"), "restart of bgpd", count=90)
    try:
        before = sessions_before(peers)
        assert "[OK]" in r1.vtysh_cmd("write memory")
        r1.stop()
        r1.start()
        config_loads_ok(r1)
        if model:
            wait_for(backend(r1), "bgpd did not come back")
        wait_sessions_back(peers, before)
        wait_for(same("after a cold start"), "cold start", count=90)
    finally:
        with open(os.path.join(CWD, "r1", "frr.conf")) as conf:
            write_file(r1, "/etc/frr/frr.conf", conf.read())


# ---- the cases, run by both modules ----


def converged(tgen, model):
    """Every session up; r1 selects LEARNED from r2, installs it via r2 and
    sends it to r3 (AS path 65001 65002); r1 has the three paths of
    SHARED; r3 gets one of them."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    for router in tgen.routers().values():
        config_loads_ok(router)
    configure_base(tgen, model)
    for address in (R2, R2_V6, R3, R4, R5):
        wait_for(established(r1, address), "r1's session with %s" % address)
    wait_for(is_now(lambda: r1_selected(r1, LEARNED), (R2, 0), "r1"), "learned")
    wait_for(is_now(lambda: zebra_next_hop(r1, LEARNED), R2, "zebra"), "installed")
    wait_for(
        is_now(lambda: r3_aspaths(r3, LEARNED), ["65001 65002"], "r3"), "sent to r3"
    )
    wait_for(is_now(lambda: count_of(r1_paths(r1, SHARED)), 3, "r1"), "three paths")
    wait_for(is_now(lambda: count_of(r3_aspaths(r3, SHARED)), 1, "r3"), "one at r3")


def policy_edit(tgen, model):
    """With keep-pre-policy-routes on r2 in labeled unicast, a
    changed weight reaches the path r1 has (the stored replay walks the
    unicast RIB, where the routes are). r3 and zebra keep their route."""
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    updates = counter(r1, R2, "updatesRecv")
    assert updates is not None, "r1 did not show r2"
    step(tgen, model, keep=True)

    # the routes stored: r2 answered the refill with its routes again
    def refilled():
        got = counter(r1, R2, "updatesRecv")
        return None if got and got > updates else "r1 got no UPDATE again from r2"

    wait_for(refilled, "keep-pre-policy-routes")
    downs = drops(r2, "192.0.2.1")
    assert downs is not None, "r2 did not show r1"
    for weight in (100, 200):
        step(tgen, model, weight=weight)
        wait_for(
            is_now(lambda: r1_selected(r1, LEARNED), (R2, weight), "r1"),
            "weight %d on the path r1 has" % weight,
        )
    assert drops(r2, "192.0.2.1") == downs, "r2's session was reset"
    assert zebra_next_hop(r1, LEARNED) == R2, "zebra lost the route"
    assert r3_aspaths(r3, LEARNED) == ["65001 65002"], "r3 lost the route"


def origination(tgen, model):
    """r1 originates LEARNED in labeled unicast too. r3 gets one
    record of the prefix: the origination (AS path 65001) while it is
    there. r1 still selects r2's path in its unicast RIB and installs it."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    step(tgen, model, network=True)
    wait_for(
        is_now(lambda: r3_aspaths(r3, LEARNED), ["65001"], "r3"), "the origination"
    )
    wait_for(is_now(lambda: r1_selected(r1, LEARNED), (R2, 200), "r1"), "r1's path")
    assert zebra_next_hop(r1, LEARNED) == R2, "zebra lost r2's route"


def origination_withdrawn(tgen, model):
    """The origination goes; r3 gets r2's path back. The origination's
    withdrawal does not take the prefix from r3 (the unicast RIB's record
    would still say it was sent, and r3 would lose the prefix until a
    refresh)."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    step(tgen, model, network=False)
    wait_for(
        is_now(lambda: r3_aspaths(r3, LEARNED), ["65001 65002"], "r3"),
        "r2's path back at r3",
    )
    assert r1_selected(r1, LEARNED) == (R2, 200), "r1's path"


def reset_once_more(r2, downs):
    """A check: r2's session to r1 went down once more than downs and is
    Established again."""

    def check():
        got = drops(r2, "192.0.2.1")
        if got != downs + 1:
            return "r2's session went down %s times, not %s" % (got, downs + 1)
        state = (neighbor(r2, "192.0.2.1") or {}).get("bgpState")
        if state != "Established":
            return "r2's session is %s" % state
        return None

    return check


def deactivation(tgen, model):
    """r2's IPv4 labeled unicast disabled while IPv4 multicast stays: the
    session is reset once (the families are the OPEN's, the dynamic
    capability notwithstanding), and the routes r2 taught in labeled
    unicast go from r1's RIB, its zebra and r3. Enabled again, the session
    is reset once more and they come back."""
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    downs = drops(r2, "192.0.2.1")
    assert downs is not None, "r2 did not show r1"
    step(tgen, model, lu=False)
    wait_for(reset_once_more(r2, downs), "one reset at the deactivation")
    wait_for(
        is_now(lambda: r1_path_from(r1, LEARNED, R2), None, "r1"), "r1's path gone"
    )
    wait_for(is_now(lambda: zebra_next_hop(r1, LEARNED), None, "zebra"), "route gone")
    wait_for(is_now(lambda: r3_aspaths(r3, LEARNED), [], "r3"), "gone at r3")
    wait_for(
        is_now(lambda: count_of(r1_paths(r1, SHARED)), 2, "r1"), "r2's SHARED gone"
    )
    downs = drops(r2, "192.0.2.1")
    step(tgen, model, lu=True)
    wait_for(reset_once_more(r2, downs), "one reset at the activation")
    wait_for(is_now(lambda: r1_selected(r1, LEARNED), (R2, 200), "r1"), "back at r1")
    wait_for(is_now(lambda: zebra_next_hop(r1, LEARNED), R2, "zebra"), "back in zebra")
    wait_for(
        is_now(lambda: r3_aspaths(r3, LEARNED), ["65001 65002"], "r3"), "back at r3"
    )
    wait_for(
        is_now(lambda: count_of(r1_paths(r1, SHARED)), 3, "r1"), "three paths again"
    )


def prefer_global(tgen, model):
    """Prefer-global-next-hop of IPv6 unicast reaches the path
    r2 sends in IPv6 labeled unicast (its slot is unicast's): on, the
    global next hop is used and installed; off, the link-local one; on
    again. Every peer takes its routes again, not only those in IPv6
    unicast."""
    r1 = tgen.gears["r1"]
    wait_for(is_now(lambda: v6_used(r1) is not None, True, "r1"), "V6 at r1")
    for value, kind in ((True, "global"), (False, "link-local"), (True, "global")):
        step(tgen, model, prefer_global=value)
        wait_for(is_now(lambda: v6_used(r1), kind, "r1"), "prefer-global %s" % value)
        wait_for(
            is_now(lambda: zebra_v6_kind(r1), kind, "zebra"),
            "prefer-global %s in zebra" % value,
        )


def addpath_count(tgen, model):
    """Addpath best-selected toward r3 in labeled unicast sends
    the best path and count more of SHARED's three: 1 gives r3 two paths,
    2 three, 1 two again, none one. An update group of labeled unicast that
    read its own slot, which the setter never writes, would send all paths
    whatever the count."""
    r3 = tgen.gears["r3"]
    for count, paths in ((1, 2), (2, 3), (1, 2), (None, 1)):
        step(tgen, model, addpath=count)
        wait_for(
            is_now(lambda: count_of(r3_aspaths(r3, SHARED)), paths, "r3"),
            "best-selected %s: paths at r3" % count,
        )
