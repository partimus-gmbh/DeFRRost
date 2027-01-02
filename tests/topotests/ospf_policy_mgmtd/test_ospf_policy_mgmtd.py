#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ospfd gets its route-maps, access-lists and prefix-lists from mgmtd.

r1 (integrated configuration) redistributes static routes through the
route-map RS and the distribute-list DL, and connected routes through RC. r2 observes the AS-external
LSAs of r1 and of r3. r3 keeps its policy in zebra.conf and its OSPF
configuration in ospfd.conf, which ospfd reads itself.

    r1 --- s1 --- r2 --- s2 --- r3
"""

import json
import os
import subprocess

import pytest
from lib import topotest
from lib.mgmt_edit import backend_init_held, config, config_loads_ok, native_edit_ok
from lib.topogen import Topogen, TopoRouter
from munet.testing.util import retry

pytestmark = [pytest.mark.ospfd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

# r1's OSPF section, for an ospfd started without the replay of frr.conf:
# the interface timers of frr.conf as well, r2 has them
OSPF_R1 = """interface r1-eth0
 ip ospf hello-interval 1
 ip ospf dead-interval 4
exit
router ospf
 ospf router-id 1.1.1.1
 network 192.168.1.0/24 area 0
 redistribute static route-map RS
 redistribute connected route-map RC
 distribute-list DL out static
"""

RC = {
    "name": "RC",
    "entry": [
        {"sequence": 10, "action": "permit", "exit-policy": "goto", "goto-value": 20},
        {
            "sequence": 20,
            "action": "deny",
            "match-condition": [
                {
                    "condition": "frr-route-map:ipv4-prefix-list",
                    "rmap-match-condition": {"list-name": "LO2"},
                }
            ],
        },
        {"sequence": 30, "action": "permit"},
    ],
}
RC_XPATH = "/frr-route-map:lib/route-map[name='RC']"
DIVIDER = "yang-config json"

A, B, C, Z = "10.0.1.0", "10.0.2.0", "10.0.3.0", "10.0.5.0"
# permitted by RS, denied by DL
E = "10.0.6.0"
LO1, LO2 = "10.9.1.1", "10.9.2.1"
LOCAL = "127.0.0.1/32"
WARN = (
    "route-map RS sequence 5: frr-zebra-route-map:src-address is not applied by OSPF,"
)


def list_xpath(kind, name):
    "The xpath of the IPv4 list kind (prefix-list, access-list) name."
    return "/frr-filter:lib/%s[type='ipv4'][name='%s']" % (kind, name)


def list_entry(kind, name, sequence, prefix, action="permit"):
    """Entry sequence of the IPv4 list kind name as model data: prefix
    "any" for an access-list entry that matches every prefix."""
    entry = {"sequence": sequence, "action": action}
    if prefix == "any":
        entry["any"] = [None]
    else:
        entry["ipv4-prefix"] = prefix
    return {
        "frr-filter:lib": {kind: [{"type": "ipv4", "name": name, "entry": [entry]}]}
    }


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r2", "r3")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "r2/frr.conf"))
    r3 = tgen.gears["r3"]
    r3.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "r3/zebra.conf"))
    r3.load_config(TopoRouter.RD_MGMTD, None)
    r3.load_config(TopoRouter.RD_STATIC, None)
    r3.load_config(TopoRouter.RD_OSPF, os.path.join(CWD, "r3/ospfd.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


ROUTER_IDS = {"r1": "1.1.1.1", "r2": "2.2.2.2", "r3": "3.3.3.3"}


def externals(router, router_id):
    """The live AS-external LSAs of router_id in router's database: link
    state ID to sequence number. Fails on a show that is not router's
    database."""
    out = router.vtysh_cmd("show ip ospf database external json", isjson=True)
    assert out.get("routerId") == ROUTER_IDS[router.name], "no database of %s: %s" % (
        router.name,
        out,
    )
    return {
        lsa["linkStateId"]: lsa["lsaSeqNumber"]
        for lsa in out.get("asExternalLinkStates", [])
        if lsa.get("advertisingRouter") == router_id and lsa.get("lsaAge", 0) < 3600
    }


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_externals(r2, router_id, present, absent, origin=None):
    """r2 holds the live LSAs of router_id for present and none for absent.
    origin: the router of router_id, restarted. Its own database holds
    present and not absent, and r2 has the same instance of each: the new
    process originated it, or refreshed the copy of the old one it got
    back. A restart does not have to raise the sequence number: an LSA
    the new process originates with the same content is the same instance
    (RFC 2328 13.1), and r2 keeps its copy."""
    got = externals(r2, router_id)
    missing = [p for p in present if p not in got]
    there = [p for p in absent if p in got]
    stale = []
    if origin:
        own = externals(origin, router_id)
        stale = [p for p in present if own.get(p) != got.get(p)]
        stale += [p for p in absent if p in own]
    if missing or there or stale:
        return "r2 has %s: missing %s, unwanted %s, not as originated %s" % (
            got,
            missing,
            there,
            stale,
        )
    return None


def ospfd_maps(r1, name):
    """ospfd's answer to show route-map name: vtysh collates it under the
    process name. None when ospfd did not answer."""
    out = r1.vtysh_cmd("show route-map %s json" % name, isjson=True, daemon="ospfd")
    if not isinstance(out, dict) or "ospfd" not in out:
        return None
    return out["ospfd"]


def ospfd_rule(r1, name, sequence):
    "The entry sequence of route-map name in ospfd, None when ospfd has no such map."
    maps = ospfd_maps(r1, name)
    assert maps is not None, "ospfd did not answer"
    if name not in maps:
        return None
    for rule in maps[name]["rules"]:
        if rule["sequenceNumber"] == sequence:
            return rule
    return None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_ospfd_map(r1, name, present):
    maps = ospfd_maps(r1, name)
    if maps is None:
        return "ospfd did not answer"
    return None if (name in maps) == present else "ospfd shows %s" % maps


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_no_instance(router):
    """ospfd answers and has no OSPF instance: it applied none of its
    configuration yet."""
    out = router.vtysh_cmd("show ip ospf json", isjson=True, daemon="ospfd")
    return None if out == {} else "ospfd shows %s" % out


def daemon(router, name):
    for found, proc in router.net.listDaemons():
        if found == name:
            return proc
    return None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_daemon(router, name):
    return None if daemon(router, name) else "%s does not run" % name


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_exited(popen):
    return None if popen.poll() is not None else "pid %d still runs" % popen.pid


def start(router, names, replay_config=True):
    error = router.net.startRouterDaemons(names, replay_config=replay_config)
    assert error == "", "%s: starting %s: %s" % (router.name, names, error)
    if replay_config:
        config_loads_ok(router)


def feed_ospfd(router, text):
    """vtysh -f with text for ospfd alone, started and not waited for."""
    fname = topotest.get_file(text)
    router.cmd_raises("cp %s /tmp/ospfd-section.conf" % fname)
    os.unlink(fname)
    return router.net.popen(
        ["vtysh", "-d", "ospfd", "-f", "/tmp/ospfd-section.conf"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def warnings_logged(router):
    with open(router.net.file_logs["ospfd"]) as log:
        return sum(1 for line in log if WARN in line)


def test_converged(tgen):
    r2 = tgen.gears["r2"]
    assert wait_externals(r2, "1.1.1.1", [A, C, LO1], [B, Z, E, LO2]) is None
    assert wait_externals(r2, "3.3.3.3", ["10.3.1.0"], ["10.3.2.0"]) is None


def test_list_entry_replaced_in_one_commit(tgen):
    "permit A to permit B: r2 loses A and gains B, no other LSA of r1 changes."
    r2 = tgen.gears["r2"]
    before = externals(r2, "1.1.1.1")
    native_edit_ok(
        tgen.gears["r1"], "merge", "/", list_entry("prefix-list", "PL", 5, B + "/24")
    )
    assert wait_externals(r2, "1.1.1.1", [B, C, LO1], [A, Z, E, LO2]) is None
    after = externals(r2, "1.1.1.1")
    del before[A]
    del after[B]
    assert after == before, "other LSAs of r1 changed: %s to %s" % (before, after)


def test_goto_value_edit(tgen):
    "on-match goto 20 to 30 skips the deny entry 20: LO2 appears at r2."
    r2 = tgen.gears["r2"]
    assert wait_externals(r2, "1.1.1.1", [LO1], [LO2]) is None
    goto = {"sequence": 10, "action": "permit", "exit-policy": "goto", "goto-value": 30}
    native_edit_ok(
        tgen.gears["r1"],
        "merge",
        "/",
        {"frr-route-map:lib": {"route-map": [{"name": "RC", "entry": [goto]}]}},
    )
    assert wait_externals(r2, "1.1.1.1", [LO1, LO2], []) is None


def test_foreign_clause_never_matches(tgen):
    """The entry with zebra's set src never matches in ospfd: Z is not
    redistributed, ospfd logged it once and shows it."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert wait_externals(r2, "1.1.1.1", [B, C], [Z]) is None
    assert warnings_logged(r1) == 1
    rule = ospfd_rule(r1, "RS", 5)
    assert rule is not None, "ospfd has no entry 5 of RS"
    assert rule.get("inactiveClauses") == [
        {
            "clause": "frr-zebra-route-map:src-address",
            "reason": "not applied by this daemon",
        }
    ], rule
    assert ospfd_rule(r1, "RS", 10).get("inactiveClauses") is None


def test_cold_start_matches_live(tgen):
    "write, restart every daemon of r1: r2 sees the same LSAs, new ones."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    live = externals(r2, "1.1.1.1")
    assert "[OK]" in r1.vtysh_cmd("write memory")
    names = [name for name, _ in r1.net.listDaemons()]
    r1.net.killRouterDaemons(names)
    start(r1, names)
    absent = [p for p in (A, B, C, Z, E, LO1, LO2) if p not in live]
    assert wait_externals(r2, "1.1.1.1", list(live), absent, origin=r1) is None


def test_ospfd_restart_integrated(tgen):
    """ospfd restarted while mgmtd holds back its configuration: the OSPF
    section that arrives first waits for the snapshot, then r2 gets the
    live set again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    live = externals(r2, "1.1.1.1")
    r1.net.killRouterDaemons(["ospfd"])
    with backend_init_held(r1):
        start(r1, ["ospfd"], replay_config=False)
        assert wait_daemon(r1, "ospfd") is None
        loader = feed_ospfd(r1, OSPF_R1)
        assert wait_no_instance(r1) is None
        assert loader.poll() is None, "the OSPF section did not wait for the snapshot"
    assert wait_exited(loader) is None
    assert loader.returncode == 0, loader.stdout.read()
    absent = [p for p in (A, B, C, Z, E, LO1, LO2) if p not in live]
    assert wait_externals(r2, "1.1.1.1", list(live), absent, origin=r1) is None


def test_ospfd_restart_own_file(tgen):
    """r3's ospfd reads ospfd.conf only once mgmtd's snapshot is applied:
    while it is held back, ospfd has no instance."""
    r2, r3 = tgen.gears["r2"], tgen.gears["r3"]
    r3.net.killRouterDaemons(["ospfd"])
    with backend_init_held(r3):
        start(r3, ["ospfd"], replay_config=False)
        assert wait_daemon(r3, "ospfd") is None
        assert wait_no_instance(r3) is None
    assert wait_externals(r2, "3.3.3.3", ["10.3.1.0"], ["10.3.2.0"], origin=r3) is None


def test_policy_deleted_while_ospfd_stopped(tgen):
    "RC deleted while ospfd does not run: ospfd starts without it."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.net.killRouterDaemons(["ospfd"])
    native_edit_ok(r1, "remove", RC_XPATH)
    start(r1, ["ospfd"], replay_config=False)
    loader = feed_ospfd(r1, OSPF_R1)
    assert wait_exited(loader) is None
    assert loader.returncode == 0, loader.stdout.read()
    assert wait_ospfd_map(r1, "RS", True) is None
    assert wait_ospfd_map(r1, "RC", False) is None
    assert wait_externals(r2, "1.1.1.1", [B, C], [LO1, LO2], origin=r1) is None
    native_edit_ok(r1, "merge", "/", {"frr-route-map:lib": {"route-map": [RC]}})
    assert wait_externals(r2, "1.1.1.1", [B, C, LO1], [LO2]) is None


def test_policy_deleted_while_mgmtd_down(tgen):
    """mgmtd killed and started again without RC while ospfd runs: after
    the reconnect ospfd no longer has RC and r2 follows."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    ospfd = daemon(r1, "ospfd")
    assert ospfd is not None
    assert "[OK]" in r1.vtysh_cmd("write memory")
    saved = r1.cmd_raises("cat /etc/frr/frr.conf")
    put_config(r1, without_policy(saved, ["RC"]))
    try:
        r1.net.killRouterDaemons(["mgmtd"])
        start_missing(r1)
        assert wait_ospfd_map(r1, "RC", False) is None
        assert wait_ospfd_map(r1, "RS", True) is None
        assert daemon(r1, "ospfd").pid == ospfd.pid, "ospfd was restarted"
        assert wait_externals(r2, "1.1.1.1", [B, C], [LO1, LO2]) is None
    finally:
        put_config(r1, saved)
    native_edit_ok(r1, "merge", "/", {"frr-route-map:lib": {"route-map": [RC]}})
    assert wait_externals(r2, "1.1.1.1", [B, C, LO1], [LO2]) is None


def without_policy(text, maps=None):
    """text, a saved frr.conf, without the route-maps of its YANG section
    (those of maps, or all), and without its access- and prefix-lists when
    maps is None. A section left empty is left out."""
    lines = text.splitlines(True)
    at = [i for i, line in enumerate(lines) if line.strip() == DIVIDER]
    assert at, "no YANG section in %s" % text
    head = "".join(lines[: at[0]])
    doc = json.loads("".join(lines[at[0] + 1 :]))
    if maps is None:
        doc.pop("frr-route-map:lib", None)
        doc.pop("frr-filter:lib", None)
    else:
        rmaps = doc.get("frr-route-map:lib", {}).get("route-map", [])
        kept = [rmap for rmap in rmaps if rmap["name"] not in maps]
        assert len(kept) < len(rmaps), "no route-map of %s in %s" % (maps, text)
        doc["frr-route-map:lib"]["route-map"] = kept
    if not doc:
        return head
    return head + DIVIDER + "\n" + json.dumps(doc, indent=2) + "\n"


def put_config(router, text):
    fname = topotest.get_file(text)
    router.cmd_raises("cp %s /etc/frr/frr.conf" % fname)
    os.unlink(fname)


def start_missing(router, replay_config=True):
    enabled = [name for name in router.net.daemons if router.net.daemons[name]]
    running = [name for name, _ in router.net.listDaemons()]
    start(
        router,
        [name for name in enabled if name not in running],
        replay_config=replay_config,
    )


def test_last_policy_deleted_while_mgmtd_down(tgen):
    """mgmtd killed and started again without any route-map or list while
    ospfd runs: mgmtd sends ospfd no transaction, ospfd drops what it holds
    in one of its own, and r2 loses every redistributed route of r1."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    ospfd = daemon(r1, "ospfd")
    assert ospfd is not None
    assert "[OK]" in r1.vtysh_cmd("write memory")
    saved = r1.cmd_raises("cat /etc/frr/frr.conf")
    put_config(r1, without_policy(saved))
    try:
        r1.net.killRouterDaemons(["mgmtd"])
        start_missing(r1)
        assert wait_ospfd_map(r1, "RS", False) is None
        assert wait_ospfd_map(r1, "RC", False) is None
        assert daemon(r1, "ospfd").pid == ospfd.pid, "ospfd was restarted"
        assert wait_externals(r2, "1.1.1.1", [], [A, B, C, Z, E, LO1, LO2]) is None
    finally:
        put_config(r1, saved)


def test_replacement_interrupted_then_commit(tgen):
    """mgmtd started empty and killed again before or while ospfd replaces
    its policy, then started with the file: ospfd ends with mgmtd's policy.
    A commit right after that reaches ospfd."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    ospfd = daemon(r1, "ospfd")
    r1.net.killRouterDaemons(["mgmtd"])
    start_missing(r1, replay_config=False)
    r1.net.killRouterDaemons(["mgmtd"])
    start_missing(r1)
    assert daemon(r1, "ospfd").pid == ospfd.pid, "ospfd was restarted"
    # the file holds PL as test_cold_start_matches_live wrote it: B, not A
    native_edit_ok(r1, "merge", "/", list_entry("prefix-list", "PL", 20, A + "/24"))
    assert wait_ospfd_map(r1, "RS", True) is None
    assert wait_ospfd_map(r1, "RC", True) is None
    assert wait_externals(r2, "1.1.1.1", [A, B, C, LO1], [Z, E, LO2]) is None
    native_edit_ok(
        r1, "remove", list_xpath("prefix-list", "PL") + "/entry[sequence='20']"
    )
    assert wait_externals(r2, "1.1.1.1", [B, C, LO1], [A, Z, E, LO2]) is None


def vty_answers(router, port):
    """A TCP connection to the vty at port: what the daemon wrote before
    it closed or within 2 s. Empty when it refused the connection."""
    cmd = "exec 3<>/dev/tcp/127.0.0.1/%d && timeout 2 cat <&3" % port
    return router.cmd("timeout 5 bash -c '%s'" % cmd)


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_vty(router, port, admitted):
    out = vty_answers(router, port)
    return None if bool(out.strip()) == admitted else "vty answered %r" % out


def test_access_class_follows_list(tgen):
    "access-class VTY on ospfd's TCP vty follows edits of VTY in mgmtd."
    r1 = tgen.gears["r1"]
    native_edit_ok(r1, "merge", "/", list_entry("access-list", "VTY", 5, LOCAL))
    config(r1, "configure terminal\nline vty\n access-class VTY\n")
    assert wait_vty(r1, 2604, True) is None
    native_edit_ok(r1, "merge", "/", list_entry("access-list", "VTY", 5, LOCAL, "deny"))
    assert wait_vty(r1, 2604, False) is None
    native_edit_ok(r1, "merge", "/", list_entry("access-list", "VTY", 5, LOCAL))
    assert wait_vty(r1, 2604, True) is None


def test_access_class_absent_refuses(tgen):
    """access-class names a list mgmtd does not hold: ospfd's TCP vty
    refuses every connection. Once the list is made, the next connection
    follows it."""
    r1 = tgen.gears["r1"]
    config(r1, "configure terminal\nline vty\n access-class VTYX\n")
    assert wait_vty(r1, 2604, False) is None
    native_edit_ok(r1, "merge", "/", list_entry("access-list", "VTYX", 5, LOCAL))
    assert wait_vty(r1, 2604, True) is None
    native_edit_ok(r1, "remove", list_xpath("access-list", "VTYX"))
    assert wait_vty(r1, 2604, False) is None
    config(r1, "configure terminal\nline vty\n access-class VTY\n")
    assert wait_vty(r1, 2604, True) is None


def test_ospfd_alone_while_others_run(tgen):
    """ospfd started alone while mgmtd holds the policy, with the load of
    frr.conf the start runs: r2 gets the live set from the new process."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    live = externals(r2, "1.1.1.1")
    r1.net.killRouterDaemons(["ospfd"])
    start(r1, ["ospfd"])
    absent = [p for p in (A, B, C, Z, E, LO1, LO2) if p not in live]
    assert wait_externals(r2, "1.1.1.1", list(live), absent, origin=r1) is None


def test_ospfd_alone_targeted_load(tgen):
    """vtysh -b -d ospfd loads ospfd's part of frr.conf and no part of
    mgmtd's: ospfd binds to the policy mgmtd already holds and sends it,
    and r2 gets the live set."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    live = externals(r2, "1.1.1.1")
    r1.net.killRouterDaemons(["ospfd"])
    start(r1, ["ospfd"], replay_config=False)
    assert wait_daemon(r1, "ospfd") is None
    status, out, _ = r1.net.cmd_status("vtysh -b -d ospfd", stderr=subprocess.STDOUT)
    assert status == 0, out
    assert wait_ospfd_map(r1, "RS", True) is None
    assert wait_ospfd_map(r1, "RC", True) is None
    absent = [p for p in (A, B, C, Z, E, LO1, LO2) if p not in live]
    assert wait_externals(r2, "1.1.1.1", list(live), absent, origin=r1) is None


def test_absent_distribute_list_denies(tgen):
    """ospfd's distribute-list names a list mgmtd does not hold: no static
    route of r1 reaches r2. The commit that makes the list tells ospfd,
    and r2 gets them."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    config(r1, "configure terminal\nrouter ospf\n distribute-list DLX out static\n")
    assert wait_externals(r2, "1.1.1.1", [LO1], [A, B, C, Z, E, LO2]) is None
    # PL permits B, C and E since test_list_entry_replaced_in_one_commit
    native_edit_ok(r1, "merge", "/", list_entry("access-list", "DLX", 5, "any"))
    assert wait_externals(r2, "1.1.1.1", [B, C, E, LO1], [A, Z, LO2]) is None
    native_edit_ok(r1, "remove", list_xpath("access-list", "DLX"))
    assert wait_externals(r2, "1.1.1.1", [LO1], [A, B, C, Z, E, LO2]) is None
    config(r1, "configure terminal\nrouter ospf\n distribute-list DL out static\n")
    assert wait_externals(r2, "1.1.1.1", [B, C, LO1], [A, Z, E, LO2]) is None


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_full(router, rid, full):
    "router has rid as a neighbor in state Full, or not."
    out = router.vtysh_cmd("show ip ospf neighbor json", isjson=True)
    if not isinstance(out, dict) or "neighbors" not in out:
        return "no neighbor table: %s" % out
    states = [n.get("nbrState", "") for n in out["neighbors"].get(rid, [])]
    is_full = any(state.startswith("Full") for state in states)
    return None if is_full == full else "%s: %s" % (rid, states)


def test_absent_neighbor_filter_denies(tgen):
    """r3's neighbor filter names a list mgmtd does not hold: r3 takes no
    neighbor on r3-eth0. The commit that makes the list tells ospfd, and
    the adjacency with r2 comes back."""
    r3 = tgen.gears["r3"]
    assert wait_full(r3, "2.2.2.2", True) is None
    config(r3, "configure terminal\ninterface r3-eth0\n ip ospf neighbor-filter NF3\n")
    assert wait_full(r3, "2.2.2.2", False) is None
    native_edit_ok(
        r3, "merge", "/", list_entry("prefix-list", "NF3", 5, "192.168.2.2/32")
    )
    assert wait_full(r3, "2.2.2.2", True) is None
    native_edit_ok(r3, "remove", list_xpath("prefix-list", "NF3"))
    assert wait_full(r3, "2.2.2.2", False) is None
    config(r3, "configure terminal\ninterface r3-eth0\n no ip ospf neighbor-filter\n")
    assert wait_full(r3, "2.2.2.2", True) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("memory leak test disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
