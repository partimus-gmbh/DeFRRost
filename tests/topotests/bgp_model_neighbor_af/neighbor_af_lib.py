# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the modules of bgp_model_neighbor_af share (the settings of a
neighbor in its families, policy side).

r1 runs mgmtd and bgpd in model mode (bgpd --model, AS 65001), r2 and r3
run a model bgpd as well. r1 and r2 share the switch s1 (192.0.2.1 and .2), r1
and r3 the switch s2 (198.51.100.1 and .3), so that a next hop of r3 is
not on r2's subnet and r1 sends r2 its own address unless it keeps the
next hop. r2 and r3 log their neighbor events (debug bgp neighbor-events
in their frr.conf). Each module configures BGP itself.

A promise is observed where it shows: at r2 (the routes and next hops r1
sends, its session, NOTIFICATIONs and ROUTE-REFRESHes), in r1's BGP table
(the routes r1 takes), or, where neither shows it, in what r1's bgpd runs
with (show bgp state-text), never in the configured JSON of r1 alone.
r1's tree is put whole (edit replace) with each commit, so that one commit
can add and remove at once.
"""

import copy
import json
import os
import sys

from lib import topotest
from lib.mgmt_edit import config_loads_ok, edits_ok, vrf_entry, VRF_LIST, vrf_xpath
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

# one check behind every cold-start comparison
sys.path.append(os.path.join(CWD, "../bgp_model_af"))
from lib.vrf_types import typed

# pylint: disable=C0413
from scalars_lib import settled

R1 = "192.0.2.1"
R2 = "192.0.2.2"
R1_S2 = "198.51.100.1"
R3 = "198.51.100.3"

# the BGP of vrf default, the instance of the default VRF
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"
# the nodes of a tree of put() that are TOP's, not the instance's
TOP_NODES = ("view", "all-instances")

# r1's instance: no policy needed for eBGP, an administrative shutdown that
# stays one at the other end, every neighbor tried every second.
INSTANCE = {
    "autonomous-system": 65001,
    "ebgp-requires-policy": False,
    "send-hard-reset-on-administrative-reset": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
}


def start(request, names=("r1", "r2")):
    """r1 and the others with bgpd --model: r2 on s1 with r1, r3 on s2 with
    r1."""
    links = {"s1": ("r1", "r2")}
    if "r3" in names:
        links["s2"] = ("r1", "r3")
    tgen = Topogen(links, request.module.__name__)
    tgen.start_topology()
    for name in names:
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    return tgen


def loads_ok(tgen):
    "Every router's frr.conf loaded with exit 0 (lib.mgmt_edit.config_loads_ok)."
    for router in tgen.routers().values():
        config_loads_ok(router)


def wait_for(check, what, count=60, wait=1):
    """Run check until it answers None, at most count times wait seconds
    apart (topotest.run_and_expect()). Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def backend(router, present=True):
    "A check: bgpd is (present) or is not a backend of router's mgmtd."

    def check():
        out = router.vtysh_cmd("show mgmt backend-adapter all")
        if ("bgpd" in out) == present:
            return None
        return "bgpd %s a backend of mgmtd: %s" % (
            "is not" if present else "is still",
            out,
        )

    return check


def bgp_edit(router, bgp, vrf="default"):
    """The merge of bgp (the content of frr-bgp:bgp) into router's vrf
    entry vrf, with the type its families and leaks ask joined to the one
    the entry has."""
    entry = {"name": vrf, "frr-bgp:bgp": bgp}
    kind = vrf_entry(router, vrf).get("type")
    if kind:
        entry["type"] = kind
    return ("merge", vrf_xpath(vrf), typed({VRF_LIST: [entry]}))


def type_edits(bgp):
    """The merge of the type vrf default's BGP bgp ({"frr-bgp:bgp": ...})
    asks, [] where it asks none."""
    entry = typed({VRF_LIST: [dict({"name": "default"}, **bgp)]})[VRF_LIST][0]
    if "type" not in entry:
        return []
    kind = {"name": "default", "type": entry["type"]}
    return [("merge", vrf_xpath("default"), {VRF_LIST: [kind]})]


def put(r1, tree):
    """Replace r1's BGP by tree in one commit: it must succeed. The views
    and all-instances of tree replace those of TOP (none in tree: TOP
    goes), the rest is the BGP of vrf default."""
    base = {key: value for key, value in tree.items() if key not in TOP_NODES}
    top = {key: value for key, value in tree.items() if key in TOP_NODES}
    edits = [("replace", BGP, {MODULE: base})] + type_edits({MODULE: base})
    if top:
        edits.append(("replace", TOP, {MODULE: top}))
    else:
        edits.append(("remove", TOP, None))
    edits_ok(r1, edits)


def tree_of(neighbors, groups=None):
    "r1's instance with the neighbor and group entries given (copied)."
    tree = copy.deepcopy(INSTANCE)
    if groups:
        tree["group"] = copy.deepcopy(groups)
    tree["neighbor"] = copy.deepcopy(neighbors)
    return tree


def merge(router, data):
    """Merge data, a tree of the BGP of vrf default, into router's and
    commit it: it must succeed."""
    edits_ok(router, [bgp_edit(router, data)])


def merged(data, more):
    """data with more merged into it, containers key by key (a copy, the
    lists of more replace those of data)."""
    out = dict(data)
    for key, value in more.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = merged(out[key], value)
        else:
            out[key] = value
    return out


def families(**states):
    """The address-family container of a neighbor with the families of
    states (ipv6_unicast=True: enabled, False: disabled)."""
    return {
        "address-family": {
            name.replace("_", "-"): {"admin-state": "enable" if on else "disable"}
            for name, on in states.items()
        }
    }


def announced(networks):
    "The address-family container of an instance that announces networks."
    return {
        "address-family": {
            "ipv4-unicast": {"network": [{"prefix": net} for net in networks]}
        }
    }


PASSIVE = {"transport": {"passive-mode": True}}
# passive, with the dynamic capability
DYNAMIC = {"transport": {"passive-mode": True}, "capability": {"dynamic": True}}
# the instance's neighbors without IPv4 unicast unless they enable it
NO_DEFAULT_FAMILY = {
    "neighbor-defaults": {
        "address-family": {"ipv4-unicast": {"admin-state": "disable"}}
    }
}


def bgp_set(action, leaf, value):
    "A set-action of bgpd's route-map clauses (frr-bgp-route-map)."
    return {
        "action": "frr-bgp-route-map:" + action,
        "rmap-set-action": {"frr-bgp-route-map:" + leaf: value},
    }


def policy(router, route_maps, prefix_lists=()):
    """Merge route_maps and prefix_lists (entries of frr-route-map's and
    frr-filter's lists) into router's mgmtd in one commit. Every daemon of
    router takes its policy from there."""
    edits = []
    if prefix_lists:
        filters = {"frr-filter:lib": {"prefix-list": list(prefix_lists)}}
        edits.append(("merge", "/frr-filter:lib", filters))
    maps = {"frr-route-map:lib": {"route-map": list(route_maps)}}
    edits.append(("merge", "/frr-route-map:lib", maps))
    edits_ok(router, edits)


def peer(router, local_as, r1_address, neighbor=None, networks=(), tree=None):
    """router's instance with r1 (at r1_address) as neighbor, tried every
    second, with the leaves of neighbor, announcing networks in IPv4
    unicast, with the leaves of tree; committed in one commit."""
    entry = merged(
        {
            "address": r1_address,
            "remote-as": 65001,
            "timers": {"connect-retry": 1},
        },
        neighbor or {},
    )
    data = {
        "autonomous-system": local_as,
        "ebgp-requires-policy": False,
        "network-requires-rib-route": False,
        "neighbor": [entry],
    }
    if networks:
        data.update(announced(networks))
    merge(router, merged(data, tree or {}))


def neighbor(router, address):
    "bgpd's answer about one neighbor (show bgp neighbors X json), {} if none."
    reply = json.loads(router.vtysh_cmd("show bgp neighbors %s json" % address))
    return reply.get(address, {})


def stat(router, address, key):
    "One counter of the messages router exchanged with address (messageStats)."
    return neighbor(router, address).get("messageStats", {}).get(key, 0)


def established(router, address):
    "A check: router's session to address is Established."

    def check():
        got = neighbor(router, address).get("bgpState")
        if got == "Established":
            return None
        return "%s: the session to %s is %s" % (router.name, address, got)

    return check


def session(router, address):
    """What tells one session from the next at router: its NOTIFICATIONs
    received, its count of established sessions and its uptime."""
    got = neighbor(router, address)
    return {
        "notes": got.get("messageStats", {}).get("notificationsRecv", 0),
        "connections": got.get("connectionsEstablished", 0),
        "up": got.get("bgpTimerUpMsec", 0),
    }


def stays_up(router, address, before, by_ms=2000):
    """A check: the session of before (session()) is still the one at
    router, Established, with no NOTIFICATION more, and its uptime grew by
    by_ms at least."""

    def check():
        now = session(router, address)
        state = neighbor(router, address).get("bgpState")
        if state != "Established":
            return "%s: the session to %s is %s" % (router.name, address, state)
        if (
            now["notes"] != before["notes"]
            or now["connections"] != before["connections"]
        ):
            return "%s: the session to %s was replaced: %s -> %s" % (
                router.name,
                address,
                before,
                now,
            )
        if now["up"] < before["up"] + by_ms:
            return "%s: uptime to %s %s ms, waiting for %s" % (
                router.name,
                address,
                now["up"],
                before["up"] + by_ms,
            )
        return None

    return check


def reset_once(router, address, before):
    """A check: router's session to address is Established again after
    exactly one NOTIFICATION and one establishment more than before
    (session()): a reset and a reconnect without NOTIFICATION after it show
    as two establishments."""

    def check():
        now = session(router, address)
        if now["notes"] != before["notes"] + 1:
            return "%s received %s NOTIFICATIONs from %s, not %s" % (
                router.name,
                now["notes"],
                address,
                before["notes"] + 1,
            )
        if now["connections"] != before["connections"] + 1:
            return "%s: %s sessions with %s established, not %s" % (
                router.name,
                now["connections"],
                address,
                before["connections"] + 1,
            )
        state = neighbor(router, address).get("bgpState")
        if state != "Established":
            return "%s: the session to %s is %s" % (router.name, address, state)
        return None

    return check


def after_change(router, address, before, reset):
    """Wait for what a commit does to router's session to address: one
    reset (one NOTIFICATION more, then Established, and no second one
    after), or none (the same session, its uptime grows). before:
    session() before the commit."""
    if reset:
        wait_for(
            reset_once(router, address, before),
            "%s: no single reset" % router.name,
        )
        before = session(router, address)
    wait_for(
        stays_up(router, address, before),
        "%s: the session changed" % router.name,
    )


def state_text(router):
    "What bgpd runs with, as the classic writer prints it (show bgp state-text)."
    return router.vtysh_cmd("show bgp state-text")


def family_lines(router, family_header, instance_header="router bgp 65001"):
    """The lines of one address-family block of an instance in what bgpd
    runs with, stripped; [] where bgpd prints no such block.
    family_header: "address-family ipv4 unicast"."""
    lines = state_text(router).splitlines()
    if instance_header not in lines:
        return []
    block = []
    inside = False
    for line in lines[lines.index(instance_header) + 1 :]:
        if line == "exit":
            break
        if line.strip() == family_header:
            inside = True
        elif line.strip() == "exit-address-family":
            inside = False
        elif inside:
            block.append(line.strip())
    return block


def lines_are(router, family_header, want, prefix):
    """A check: of the lines of a family block (family_lines()) that start
    with prefix, bgpd prints exactly want (a list)."""

    def check():
        got = [
            line
            for line in family_lines(router, family_header)
            if line.startswith(prefix)
        ]
        if got == want:
            return None
        return "%s (%s): %s, not %s" % (family_header, prefix, got, want)

    return check


def paths(router, prefix, safi="unicast"):
    "The paths of prefix in router's BGP table (show bgp ipv4 SAFI PREFIX json)."
    out = router.vtysh_cmd("show bgp ipv4 %s %s json" % (safi, prefix))
    return json.loads(out).get("paths", [])


def path_from(router, prefix, address):
    "router's path of prefix from the peer at address, None without one."
    for path in paths(router, prefix):
        if path.get("peer", {}).get("peerId") == address:
            return path
    return None


def next_hop_is(router, prefix, address, want):
    """A check: router has prefix from address with the next hop want, or
    no path from address where want is None."""

    def check():
        path = path_from(router, prefix, address)
        if path is None:
            return (
                None
                if want is None
                else "%s has no %s from %s"
                % (
                    router.name,
                    prefix,
                    address,
                )
            )
        got = path.get("nexthops", [{}])[0].get("ip")
        if got == want:
            return None
        return "%s: %s from %s has the next hop %s, not %s" % (
            router.name,
            prefix,
            address,
            got,
            want,
        )

    return check


def log_length(router, daemon="bgpd"):
    "The length of daemon's log of router, to read what comes after."
    return len(router.run("cat %s/%s.log" % (router.gearlogdir, daemon)))


def log_since(router, at, daemon="bgpd"):
    "The lines of daemon's log of router from the length at on."
    return router.run("cat %s/%s.log" % (router.gearlogdir, daemon))[at:].splitlines()


def no_reset_beyond_the_plan(r1):
    """Assert: r1's bgpd logged no reset a setter asked for beyond the plan
    of its commit (bgp_session_hold.c). The log must be bgpd's and written:
    it holds the line each start of bgpd logs (lib/libfrr.c), else a log
    that is missing or empty would pass as one without such a reset."""
    lines = log_since(r1, 0)
    starts = [line for line in lines if "bgpd " in line and " starting: " in line]
    assert starts, "r1's bgpd log holds no start of bgpd (%d lines)" % len(lines)
    beyond = [line for line in lines if "beyond the plan's" in line]
    assert beyond == [], beyond


def write_file(router, path, content):
    "Write a file in router that the daemons can read: mgmtd runs as frr."
    fname = topotest.get_file(content)
    try:
        router.cmd_raises("cp %s %s" % (fname, path))
        router.cmd_raises("chown frr:frr %s && chmod 0644 %s" % (path, path))
    finally:
        os.unlink(fname)


def restart_bgpd(router):
    "Stop and start router's bgpd; a model one takes mgmtd's running at its start."
    router.net.killRouterDaemons(["bgpd"])
    wait_for(backend(router, present=False), "bgpd did not stop")
    router.net.startRouterDaemons(["bgpd"])
    config_loads_ok(router)
    wait_for(backend(router), "bgpd did not come back")


def same_tree(tgen, observe, what, peers):
    """The tree the live edits reached gives what observe() gives now (the
    caller waited for it), also when r1 comes to it from a cold start:
    after a restart of bgpd alone, which takes mgmtd's running, and after
    write memory and a restart of the whole router, which loads the saved
    file. observe() reads r2 or r1's BGP table or bgpd's state, never r1's
    configured JSON. The topology's frr.conf of r1 goes back in place at the
    end, so that a later start does not load the tree saved here.

    Each side is read settled (scalars_lib.settled()) on the sessions of
    peers, each (peer router, r1's address there) as the module
    configured it, never the sessions a read finds: every one Established
    and no other. The live one, then after each restart one that equals it, on sessions
    newer than those of the read before. A single read that equals the
    live one is not enough: it could be a read right after a restart that
    still comes from the session before it, or from a state that changed
    again."""
    r1 = tgen.gears["r1"]
    expected = {"%s %s" % peer for peer in peers}
    assert expected, "%s: no session is expected" % what
    check, live = settled(tgen, observe, expected)
    wait_for(check, what, count=60)

    restart_bgpd(r1)
    check, restarted = settled(
        tgen,
        observe,
        expected,
        live["got"],
        live["sessions"],
        "%s after a restart of bgpd" % what,
    )
    wait_for(check, what, count=90)
    try:
        assert "[OK]" in r1.vtysh_cmd("write memory")
        r1.stop()
        r1.start()
        config_loads_ok(r1)
        wait_for(backend(r1), "bgpd did not come back")
        check, _ = settled(
            tgen,
            observe,
            expected,
            live["got"],
            restarted["sessions"],
            "%s after a cold start" % what,
        )
        wait_for(check, what, count=90)
    finally:
        with open(os.path.join(CWD, "r1", "frr.conf")) as conf:
            write_file(r1, "/etc/frr/frr.conf", conf.read())


def set_leaf(entry, path, value):
    """Write value at the leaf path ("address-family/ipv4-unicast/weight")
    of entry (a dict of r1's tree), or remove the leaf where value is None."""
    parts = path.split("/")
    node = entry
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    if value is None:
        node.pop(parts[-1], None)
    else:
        node[parts[-1]] = value


def entry_of(tree, layer):
    "The entry of layer in tree: the group G ('group') or the neighbor r2."
    if layer == "group":
        return tree["group"][0]
    return tree["neighbor"][0]


def steps(on, off):
    """The steps of a leaf with the values on and off: (layer, value
    written, None: removed; the value r2 resolves to, None: unset at both
    layers). Each layer has on, off and unset, r2 has each value under G's
    other one, and r2's removal gives G's value back."""
    return [
        ("group", on, on),
        ("neighbor", off, off),
        ("neighbor", None, on),
        ("group", off, off),
        ("neighbor", on, on),
        ("neighbor", None, off),
        ("group", None, None),
        ("neighbor", on, on),
        ("neighbor", off, off),
        ("neighbor", None, None),
    ]
