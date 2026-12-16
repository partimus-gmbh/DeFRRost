#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
isisd as a backend of mgmtd: mgmtd holds isisd's configuration (the IS-IS
instances, the IS-IS part of the interfaces, the key chains and the affinity
maps they use) and gives it to isisd whenever isisd connects. isisd gives
mgmtd its operational state and its notifications.

r1 and r2 share one link and form a level-2 adjacency over it, authenticated
with the key chain hello. Each has a flex-algo whose definition names the
affinity map blue. r1 sets the overload bit
and runs vrrpd with one VRRP group on the link.

- With nothing changing isisd's LSP stays: a flex-algo isisd does not take
  part in is not a reason to generate it again and again, neither in its
  SPF nor in the protection calculation of TI-LFA.
- isisd's own vty takes no line of that configuration, `mpls-te inter-as`
  is gone.
- isisd restarted alone, with no load of frr.conf, gets its configuration
  back from mgmtd and generates its LSP from all of it: the first LSP it
  makes carries the overload bit.
- mgmtd restarted with the same configuration does not take the adjacency
  down and makes isisd generate nothing.
- A change of a key chain made in mgmtd alone reaches isisd.
- A notification of isisd reaches a frontend of mgmtd.
- isisd's dynamic hostname follows the hostname mgmtd holds. A change of
  the domain name alone generates nothing.
- A load of configuration on isisd's vty holds back the regeneration of an
  existing LSP until its end.
- A query below isisd's augment of the interface state is answered by
  isisd alone and without an error.
- A query below vrrpd's augment of the interface is answered by vrrpd
  alone and without an error.
- A query of the interface list takes the interfaces and their state from
  zebra, only the IS-IS subtree from isisd and only the VRRP groups from
  vrrpd: with zebra gone the list holds nothing else.
- What isisd cannot refuse once mgmtd committed it is taken: an interface
  moves to another area, a point-to-point line on a loopback stays a
  loopback with the reason shown, also when set while the loopback waits
  for its area.
- An interface moved into another area advertises the metric and the TE
  sub-TLVs that area gives it, nothing of the area it left.
- mgmtd refuses what isisd refuses from the configuration alone, also while
  isisd is down.
- An affinity map a flex-algo names cannot be deleted, with isisd up or
  down. The name and the map deleted in one load are taken.
"""
import json
import os
import re
import subprocess
import threading
import time

import pytest
from lib import key_chain_config, system_config, vty_recorder
from lib.mgmt_edit import config, config_loads_ok
from lib.topogen import Topogen
from lib.vty_recorder import CMD_SUCCESS
from munet.testing.util import retry

pytestmark = [pytest.mark.isisd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

IFACE = "/frr-interface:lib/interface"
# the state leaves of lib's interface (frr-interface.yang, container state)
LIB_STATE = {"if-index", "mtu", "mtu6", "speed", "metric", "phy-address"}
# what mgmtd's XML says when a provider failed to answer
PARTIAL = "some errors occurred gathering results"
VRRP = "frr-vrrpd:vrrp"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        extra = ["isisd", "vrrpd"] if router.name == "r1" else ["isisd"]
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % router.name), extra_daemons=extra
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def get_data(router, xpath, fmt="json"):
    "mgmtd's answer to an operational query at xpath, as text."
    return router.vtysh_cmd("show mgmt get-data %s %s" % (xpath, fmt))


def neighbors(router):
    "isisd's adjacencies: {neighbor host name: state}."
    out = json.loads(router.vtysh_cmd("show isis neighbor json") or "{}")
    have = {}
    for area in out.get("areas", []):
        for circuit in area.get("circuits", []):
            adj = circuit.get("adj")
            if adj:
                have[adj] = circuit.get("state")
    return have


@retry(retry_timeout=60, retry_sleep=1)
def wait_adjacency(router, neighbor, state="Up"):
    have = neighbors(router)
    if have.get(neighbor) != state:
        return "%s: adjacency to %s is %s, want %s (all: %s)" % (
            router.name,
            neighbor,
            have.get(neighbor),
            state,
            have,
        )
    return None


@retry(retry_timeout=60, retry_sleep=1)
def wait_not_up(router, neighbor):
    have = neighbors(router).get(neighbor)
    if have == "Up":
        return "%s: adjacency to %s is still up" % (router.name, neighbor)
    return None


@retry(retry_timeout=30, retry_sleep=1)
def wait_backend(router, daemon):
    "daemon is connected to mgmtd and has its first configuration."
    out = router.vtysh_cmd("show mgmt backend-adapter all json", isjson=True)
    states = {a["name"]: a["initialConfig"] for a in out.get("adapters", [])}
    if states.get(daemon) != "sent":
        return "%s: %s has no first configuration: %s" % (router.name, daemon, states)
    return None


def restart_isisd(router):
    "isisd restarted alone, frr.conf is not loaded: what it holds is mgmtd's."
    router.net.killRouterDaemons(["isisd"])
    error = router.net.startRouterDaemons(["isisd"], replay_config=False)
    assert error == "", error


def restart_mgmtd(router):
    "mgmtd restarted alone, it loads frr.conf as the service script does."
    router.net.killRouterDaemons(["mgmtd"])
    error = router.net.startRouterDaemons(["mgmtd"])
    assert error == "", error
    config_loads_ok(router)
    assert wait_backend(router, "isisd") is None


def own_lsp(router):
    """The router's own level-2 LSP (fragment 0) in its database:
    (sequence number, the att/p/ol flags), None when it has none."""
    try:
        out = json.loads(router.vtysh_cmd("show isis database json") or "{}")
    except ValueError:
        # isisd is not up yet
        return None
    found = []

    def walk(node):
        if isinstance(node, dict):
            lsp = node.get("lsp")
            if (
                isinstance(lsp, dict)
                and lsp.get("ownLSP")
                and lsp.get("id", "").endswith(".00-00")
            ):
                found.append((int(node["seqNumber"], 16), node.get("attPOl")))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(out)
    return found[0] if found else None


def steady_own_lsp(router):
    """router's own LSP once it stayed the same over six samples one second
    apart, within 40 s: (that LSP, None), or (None, the sequence numbers
    seen) when it never did."""
    seen = []
    for _ in range(40):
        have = own_lsp(router)
        seen.append(have)
        if have and len(seen) >= 6 and len(set(seen[-6:])) == 1:
            return have, None
        time.sleep(1)
    return None, [lsp[0] if lsp else None for lsp in seen]


def dynamic_hostname(router, sysid):
    "The dynamic hostname router knows for the system id sysid."
    for line in router.vtysh_cmd("show isis hostname").splitlines():
        fields = line.replace("*", " ").split()
        if len(fields) >= 2 and fields[-2] == sysid:
            return fields[-1]
    return None


def isis_adjacencies(iface):
    "The system ids of the adjacencies in an interface entry of mgmtd's answer."
    isis = iface.get("state", {}).get("frr-isisd:isis", {})
    return {
        a.get("neighbor-sysid")
        for a in isis.get("adjacencies", {}).get("adjacency", [])
    }


def vrrp_groups(iface):
    "The virtual router ids of the VRRP groups in an interface entry."
    return {
        g.get("virtual-router-id") for g in iface.get(VRRP, {}).get("vrrp-group", [])
    }


def interface_area(router, ifname):
    "The area tag of the circuit on ifname, None when it has none."
    area = None
    for line in router.vtysh_cmd("show isis interface").splitlines():
        found = re.match(r"Area (\S+):", line)
        if found:
            area = found.group(1)
            continue
        fields = line.split()
        if fields and fields[0] == ifname:
            return area
    return None


def interface_running(router, ifname):
    "The lines of ifname's section in the running configuration."
    lines, inside = [], False
    for line in router.vtysh_cmd("show running-config").splitlines():
        if line == "interface %s" % ifname:
            inside = True
        elif inside and line.startswith("exit"):
            break
        elif inside:
            lines.append(line.strip())
    return lines


def test_started(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
        assert wait_backend(router, "isisd") is None
    r1 = tgen.gears["r1"]
    assert wait_adjacency(r1, "r2") is None


def test_own_lsp_stays_while_nothing_changes(tgen):
    """With nothing changing r1 generates its LSP no more: its sequence
    number stays over several generation intervals. r1's flex-algo asks for
    the SR-MPLS data plane while segment routing is off, so r1 does not take
    part in it, and that is settled by one generation, not by one per
    interval."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_adjacency(r1, "r2") is None
    steady, seen = steady_own_lsp(r1)
    assert steady, "r1 generates its LSP with nothing changing: %s" % seen


def test_own_lsp_stays_with_ti_lfa_on_its_link(tgen):
    """TI-LFA protects r1's link while segment routing is off: the
    protection calculation of flex-algo 129, in which r1 takes no part,
    makes r1 generate its LSP no more either. r1 shows that it takes no
    part in 129."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    lfa = "configure terminal\ninterface r1-eth0\n %sisis fast-reroute ti-lfa level-2\n"
    config(r1, lfa % "")
    try:
        assert wait_adjacency(r1, "r2") is None
        steady, seen = steady_own_lsp(r1)
        assert steady, "r1 generates its LSP with TI-LFA on its link: %s" % seen
        algos = r1.vtysh_cmd("show isis flex-algo 129")
        assert "Local state: disabled" in algos, algos
    finally:
        config(r1, lfa % "no ")
    assert wait_adjacency(r1, "r2") is None


def test_isisd_vty_refuses_isis_lines(tgen):
    """isisd's own vty takes no line of an IS-IS instance, an interface, a
    key chain or an affinity map: they are mgmtd's."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    recorder = vty_recorder.Recorder(r1, daemon="isisd")
    for line in (
        "router isis 9",
        "interface r1-eth0",
        "key chain kc9",
        "affinity-map red bit-position 3",
    ):
        replies = recorder.run(["enable", "configure terminal", line])
        codes = [reply.code for reply in replies]
        assert codes[:2] == [CMD_SUCCESS, CMD_SUCCESS], replies
        assert codes[2] != CMD_SUCCESS, "isisd's vty took %r: %s" % (line, replies)
    running = r1.vtysh_cmd("show running-config")
    for name in ("router isis 9", "kc9", "affinity-map red"):
        assert name not in running, "%r in the running configuration" % name
    assert wait_adjacency(r1, "r2") is None


def test_mpls_te_inter_as_is_gone(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    out = r1.vtysh_cmd("configure terminal\nrouter isis 1\nmpls-te inter-as")
    assert "Unknown command" in out, "mpls-te inter-as answered: %r" % out


def test_isisd_restart_alone_generates_its_lsp_from_all_of_it(tgen):
    """isisd restarted alone gets its instance, its interfaces, the key
    chain and the affinity map back from mgmtd. Its first LSP is made from
    all of that configuration: it carries the overload bit, which mgmtd
    gives in the same transaction after the area's address.

    r1's link is down meanwhile: r2's copy of r1's earlier LSP would make
    r1 raise the sequence number of its first one."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link set r1-eth0 down")
    try:
        restart_isisd(r1)
        first = None
        deadline = time.time() + 60
        while first is None and time.time() < deadline:
            first = own_lsp(r1)
            if first is None:
                time.sleep(0.1)
        assert first is not None, "r1 generated no LSP after its restart"
        seq, flags = first
        assert seq == 1, "r1's first LSP after the restart has sequence %#x" % seq
        assert flags and flags.endswith("/1"), (
            "r1's first LSP after the restart lacks the overload bit (att/p/ol %s): "
            "made before its configuration was complete" % flags
        )
        assert wait_backend(r1, "isisd") is None
    finally:
        r1.cmd_raises("ip link set r1-eth0 up")
    assert wait_adjacency(r1, "r2") is None
    # blue is bit position 0: the local definition names it through the
    # affinity map mgmtd gave
    algos = r1.vtysh_cmd("show isis flex-algo")
    assert re.search(r"Algorithm 129", algos), algos
    assert "Equal to local: yes" in algos, algos
    assert re.search(r"Include-any admin-group: 0x0*1\b", algos), algos


def test_mgmtd_restart_with_the_same_tree_keeps_the_adjacency(tgen):
    """mgmtd restarted with the same configuration: the adjacency stays up
    on both sides and isisd generates no LSP for it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert wait_adjacency(r1, "r2") is None
    # the adjacency of the test before may still regenerate it
    before, seen = steady_own_lsp(r1)
    assert before, "r1's LSP does not settle: %s" % seen

    restart_mgmtd(r1)

    for _ in range(6):
        assert neighbors(r1).get("r2") == "Up", neighbors(r1)
        assert neighbors(r2).get("r1") == "Up", neighbors(r2)
        r1.cmd_raises("sleep 0.5")
    assert own_lsp(r1) == before, "r1's LSP %s, before %s: generated again" % (
        own_lsp(r1),
        before,
    )


def test_key_chain_change_in_mgmtd_reaches_isisd(tgen):
    """r1's key of the key chain hello changed in mgmtd alone: the
    adjacency goes down. Back to r2's key: it comes up again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_adjacency(r1, "r2") is None
    key_chain_config.commit(
        r1, key_chain_config.key("hello", 1, string="another-key-1")
    )
    assert wait_not_up(r1, "r2") is None
    key_chain_config.commit(r1, key_chain_config.key("hello", 1, string="hello-key-1"))
    assert wait_adjacency(r1, "r2") is None


def test_isisd_notification_reaches_a_frontend(tgen):
    """A frontend of mgmtd that listens for isisd's adjacency changes gets
    one when the adjacency goes down with its link."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    rc, _, _ = r1.net.cmd_status(CWD + "/../lib/fe_client.py --help")
    if rc:
        pytest.skip("no fe_client.py")
    assert wait_adjacency(r1, "r2") is None
    out = []
    listener = threading.Thread(
        target=lambda: out.append(
            r1.net.cmd_status(
                "timeout 60 "
                + CWD
                + "/../lib/fe_client.py --notify-count 1 --listen "
                + "/frr-isisd:adjacency-state-change",
                warn=False,
            )
        )
    )
    listener.start()
    try:
        for _ in range(20):
            if listener.is_alive():
                r1.cmd_raises("ip link set r1-eth0 down")
                assert wait_not_up(r1, "r2") is None
                r1.cmd_raises("ip link set r1-eth0 up")
                assert wait_adjacency(r1, "r2") is None
            listener.join(timeout=2)
            if not listener.is_alive():
                break
    finally:
        listener.join()
    rc, stdout, stderr = out[0]
    assert (
        rc == 0 and "adjacency-state-change" in stdout
    ), "no adjacency change of isisd reached the frontend: rc %s %s %s" % (
        rc,
        stdout,
        stderr,
    )


def test_dynamic_hostname_follows_mgmtd(tgen):
    """The hostname is mgmtd's and isisd gets it: a change of it alone makes
    r1 advertise the new dynamic hostname, back again after."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    def advertised(want):
        @retry(retry_timeout=30, retry_sleep=1)
        def check():
            have = dynamic_hostname(r2, "0000.0000.0001")
            if have != want:
                return "r2 knows r1 as %r, want %r" % (have, want)
            return None

        return check()

    assert advertised("r1") is None
    system_config.commit(r1, [system_config.name("r1-configured")])
    try:
        assert advertised("r1-configured") is None
    finally:
        system_config.commit(r1, [system_config.delete("name")])
    assert advertised("r1") is None


LOAD_SESSION = """
import sys
sys.path.insert(0, sys.argv[1])
from vty_recorder import Session
session = Session.connect("isisd")
for line in ("enable", "configure terminal", "XFRR_start_configuration"):
    session.run(line)
print("BEGUN", flush=True)
sys.stdin.read()
session.run("XFRR_end_configuration")
session.close()
"""


def test_lsp_regeneration_waits_for_the_end_of_a_load(tgen):
    """A load of configuration on isisd's vty holds back the regeneration of
    r1's existing LSP that a change asks for: r1's LSP stays while the load
    runs and carries the change once it ended."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before, seen = steady_own_lsp(r1)
    assert before, "r1's LSP does not settle: %s" % seen
    assert before[1].endswith("/1"), before
    load = r1.net.popen(
        ["python3", "-c", LOAD_SESSION, os.path.join(CWD, "../lib")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert load.stdout.readline().strip() == "BEGUN", load.stderr.read()
        config(r1, "configure terminal\nrouter isis 1\n no set-overload-bit\n")
        for _ in range(8):
            assert own_lsp(r1) == before, "r1's LSP %s, before %s: made in the load" % (
                own_lsp(r1),
                before,
            )
            time.sleep(0.5)
    finally:
        load.stdin.close()
        load.wait(timeout=30)
    try:

        @retry(retry_timeout=30, retry_sleep=1)
        def regenerated():
            have = own_lsp(r1)
            if not have or have[0] <= before[0] or not have[1].endswith("/0"):
                return "r1's LSP %s after the load, before %s" % (have, before)
            return None

        assert regenerated() is None
    finally:
        config(r1, "configure terminal\nrouter isis 1\n set-overload-bit\n")
    assert wait_adjacency(r1, "r2") is None


def test_domain_name_change_generates_nothing(tgen):
    """The domain name is not advertised: a change of it alone makes r1
    generate its LSP no more."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before, seen = steady_own_lsp(r1)
    assert before, "r1's LSP does not settle: %s" % seen
    system_config.commit(r1, [system_config.domain_name("example.net")])
    try:
        for _ in range(8):
            assert own_lsp(r1) == before, "r1's LSP %s, before %s: generated again" % (
                own_lsp(r1),
                before,
            )
            time.sleep(0.5)
    finally:
        system_config.commit(r1, [system_config.delete("domain-name")])


def test_oper_query_below_the_isis_augment_is_isisd_alone(tgen):
    """The IS-IS state of one interface is isisd's alone: zebra, which
    provides the interfaces, lacks frr-isisd and is not asked."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    xpath = "%s[name='r1-eth0']/state/frr-isisd:isis" % IFACE
    out = get_data(r1, xpath, "xml")
    assert PARTIAL not in out, "%s: an error in the answer:\n%s" % (xpath, out)
    data = json.loads(get_data(r1, xpath) or "{}")
    entries = data.get("frr-interface:lib", {}).get("interface", [])
    sysids = set().union(*(isis_adjacencies(i) for i in entries))
    assert "0000.0000.0002" in sysids, "%s: no adjacency to r2: %s" % (xpath, data)


def test_oper_query_below_the_vrrp_augment_is_vrrpd_alone(tgen):
    """The VRRP state of one interface is vrrpd's alone: zebra and isisd,
    which give state of the same interface, lack frr-vrrpd and are not
    asked."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    xpath = "%s[name='r1-eth0']/%s" % (IFACE, VRRP)
    out = get_data(r1, xpath, "xml")
    assert PARTIAL not in out, "%s: an error in the answer:\n%s" % (xpath, out)
    data = json.loads(get_data(r1, xpath) or "{}")
    entries = data.get("frr-interface:lib", {}).get("interface", [])
    vrids = set().union(*(vrrp_groups(i) for i in entries))
    assert 5 in vrids, "%s: no VRRP group 5: %s" % (xpath, data)


def test_oper_query_of_the_interfaces_takes_isisd_subtree_only(tgen):
    """The interface list read through mgmtd: zebra's interfaces with their
    state, isisd adds its adjacencies, vrrpd its groups. With zebra gone no
    entry carries lib's interface state: isisd and vrrpd answer their own
    subtrees only."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    data = json.loads(get_data(r1, IFACE) or "{}")
    entries = {
        i["name"]: i for i in data.get("frr-interface:lib", {}).get("interface", [])
    }
    assert "r1-eth0" in entries, "no r1-eth0 in %s" % sorted(entries)
    assert "0000.0000.0002" in isis_adjacencies(entries["r1-eth0"]), (
        "r1-eth0 without the adjacency to r2: %s" % entries["r1-eth0"]
    )
    ifindex = json.loads(r1.vtysh_cmd("show interface r1-eth0 json"))["r1-eth0"][
        "index"
    ]
    have = entries["r1-eth0"].get("state", {}).get("if-index")
    assert have == ifindex, "r1-eth0's if-index %s, zebra's %s" % (have, ifindex)
    assert 5 in vrrp_groups(entries["r1-eth0"]), (
        "r1-eth0 without its VRRP group: %s" % entries["r1-eth0"]
    )

    r1.net.killRouterDaemons(["zebra"])
    try:
        data = json.loads(get_data(r1, IFACE) or "{}")
        entries = data.get("frr-interface:lib", {}).get("interface", [])
        lib_state = {
            i["name"]: sorted(LIB_STATE & set(i.get("state", {})))
            for i in entries
            if LIB_STATE & set(i.get("state", {}))
        }
        assert not lib_state, (
            "with zebra gone mgmtd answers lib's interface state from another "
            "provider: %s" % lib_state
        )
        # isisd and vrrpd give only the subtrees they registered
        beyond = {
            i["name"]: sorted(
                (set(i) - {"name", "state", VRRP})
                | (set(i.get("state", {})) - {"frr-isisd:isis"})
            )
            for i in entries
        }
        beyond = {name: keys for name, keys in beyond.items() if keys}
        assert not beyond, "with zebra gone the interfaces hold more: %s" % beyond
    finally:
        error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
        assert error == "", error
        assert wait_backend(r1, "zebra") is None
        assert wait_adjacency(r1, "r2") is None


def test_area_tag_change_moves_the_interface(tgen):
    """An interface whose area tag changes moves to the other area: isisd
    takes the change it cannot refuse once mgmtd committed it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        "configure terminal\nrouter isis 2\n net 49.0002.0000.0000.0001.00\n"
        " is-type level-2-only\nexit\ninterface lo\n ip router isis 2"
    )
    try:

        @retry(retry_timeout=30, retry_sleep=1)
        def moved():
            have = interface_area(r1, "lo")
            if have != "2":
                return "r1's lo is in area %s, want 2" % have
            return None

        assert moved() is None
    finally:
        r1.vtysh_cmd(
            "configure terminal\ninterface lo\n ip router isis 1\nexit\n"
            "no router isis 2"
        )
    assert interface_area(r1, "lo") == "1", r1.vtysh_cmd("show isis interface")
    assert wait_adjacency(r1, "r2") is None


def system_ids(router):
    "The system IDs 'show isis summary json' gives for router's instances."
    out = json.loads(router.vtysh_cmd("show isis summary json") or "{}")
    found = []

    def walk(node):
        if isinstance(node, dict):
            if "system-id" in node:
                found.append(node["system-id"])
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(out)
    return found


def test_area_removed_leaves_the_system_id_to_the_others(tgen):
    """The system ID belongs to the instance, its areas share it: an area
    removed with its NET leaves it to the area that stays, which goes on
    advertising its changes."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config(
        r1,
        "configure terminal\nrouter isis 2\n net 49.0002.0000.0000.0001.00\n"
        " is-type level-2-only\n",
    )
    config(r1, "configure terminal\nno router isis 2\n")
    have = system_ids(r1)
    assert have == ["0000.0000.0001"], "r1's system IDs after area 2 went: %s" % have
    before, seen = steady_own_lsp(r1)
    assert before, "r1's LSP does not settle: %s" % seen
    assert before[1].endswith("/1"), before
    config(r1, "configure terminal\nrouter isis 1\n no set-overload-bit\n")
    try:

        @retry(retry_timeout=30, retry_sleep=1)
        def regenerated():
            have = own_lsp(r1)
            if not have or have[0] <= before[0] or not have[1].endswith("/0"):
                return "r1's LSP %s without the overload bit, before %s" % (
                    have,
                    before,
                )
            return None

        assert regenerated() is None
    finally:
        config(r1, "configure terminal\nrouter isis 1\n set-overload-bit\n")
    assert wait_adjacency(r1, "r2") is None


def lsp_ids(router, tag):
    "The ids of the LSPs in router's database of area tag."
    out = json.loads(router.vtysh_cmd("show isis database json") or "{}")
    found = []

    def walk(node):
        if isinstance(node, dict):
            lsp = node.get("lsp")
            if isinstance(lsp, dict) and "id" in lsp:
                found.append(lsp["id"])
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    for area in out.get("areas", []):
        if area.get("area", {}).get("name") == tag:
            walk(area)
    return found


def test_area_removed_leaves_the_hostnames_to_the_others(tgen):
    """The dynamic hostnames belong to the instance, its areas share them:
    an area removed with the LSP of a neighbor leaves its hostname to the
    area that keeps an LSP of it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config(
        r1,
        "configure terminal\nrouter isis 2\n net 49.0002.0000.0000.0001.00\n"
        " is-type level-2-only\nexit\ninterface r1-eth0\n ip router isis 2\n",
    )
    try:

        @retry(retry_timeout=40, retry_sleep=1)
        def learned():
            have = lsp_ids(r1, "2")
            if not {"r2.00-00", "0000.0000.0002.00-00"} & set(have):
                return "r1's LSPs in area 2: %s, want r2's" % have
            return None

        assert learned() is None
    finally:
        config(r1, "configure terminal\ninterface r1-eth0\n ip router isis 1\n")
    assert wait_adjacency(r1, "r2") is None
    config(r1, "configure terminal\nno router isis 2\n")

    @retry(retry_timeout=10, retry_sleep=1)
    def known():
        have = dynamic_hostname(r1, "0000.0000.0002")
        if have != "r2":
            return "r1 knows 0000.0000.0002 as %r after area 2 went, want 'r2'" % have
        return None

    assert known() is None
    assert wait_adjacency(r1, "r2") is None


def own_reach(router, tag):
    """The IS reachability entries of router's own LSP (fragment 0) in area
    tag, as 'show isis database detail json' gives them: [] when it has
    none."""
    out = json.loads(router.vtysh_cmd("show isis database detail json") or "{}")
    found = []

    def walk(node, inside):
        if isinstance(node, dict):
            lsp = node.get("lsp")
            if (
                isinstance(lsp, dict)
                and lsp.get("ownLSP")
                and lsp.get("id", "").endswith(".00-00")
            ):
                inside = True
            if inside and isinstance(node.get("extReach"), list):
                found.extend(node["extReach"])
            for value in node.values():
                walk(value, inside)
        elif isinstance(node, list):
            for value in node:
                walk(value, inside)

    for area in out.get("areas", []):
        if area.get("area", {}).get("name") == tag:
            walk(area, False)
    return found


# the metric advertise-high-metrics gives a link with wide metrics
HIGH_METRIC = 0xFFFFFF


def test_area_move_takes_what_the_new_area_gives(tgen):
    """An interface moved into another area advertises what that area
    gives it, nothing of the area it left: moved into an area with
    advertise-high-metrics its link has the high metric, moved back it has
    its configured one. Its TE sub-TLVs (an admin group) are advertised in
    the area with TE, not in the area without."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config(
        r1,
        "configure terminal\ninterface r1-eth0\n link-params\n  enable\n"
        "  admin-grp 0x1\n exit-link-params\nexit\nrouter isis 1\n mpls-te on\n"
        " mpls-te router-address 10.255.0.1\nexit\nrouter isis 2\n"
        " net 49.0002.0000.0000.0001.00\n is-type level-2-only\n"
        " advertise-high-metrics\n",
    )

    @retry(retry_timeout=40, retry_sleep=1)
    def reach(step, tag, metric, te):
        """r1's LSP in area tag reaches r2 with metric, with TE sub-TLVs or
        not, at step."""
        have = own_reach(r1, tag)
        if len(have) != 1:
            return "%s: r1's LSP in area %s reaches %s, want r2 alone" % (
                step,
                tag,
                have,
            )
        wrong = []
        if have[0].get("metric") != metric:
            wrong.append("metric %s, want %d" % (have[0].get("metric"), metric))
        if ("admGroup" in have[0]) != te:
            wrong.append("admin group %s, want %s" % (have[0].get("admGroup"), te))
        if wrong:
            return "%s: r1's LSP in area %s: %s (%s)" % (
                step,
                tag,
                ", ".join(wrong),
                have[0],
            )
        return None

    try:
        assert reach("before the move", "1", 10, True) is None
        config(r1, "configure terminal\ninterface r1-eth0\n ip router isis 2\n")
        assert reach("moved to area 2", "2", HIGH_METRIC, False) is None
        config(r1, "configure terminal\ninterface r1-eth0\n ip router isis 1\n")
        assert reach("moved back to area 1", "1", 10, True) is None
    finally:
        r1.vtysh_cmd(
            "configure terminal\ninterface r1-eth0\n ip router isis 1\n"
            " no link-params\nexit\nrouter isis 1\n no mpls-te router-address\n"
            " no mpls-te on\nexit\nno router isis 2"
        )
    assert wait_adjacency(r1, "r2") is None


def test_point_to_point_on_a_loopback_is_taken_with_a_reason(tgen):
    """isis network point-to-point on a loopback is taken: the circuit stays
    a loopback and the detail of the interface says why."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    out = r1.vtysh_cmd("configure terminal\ninterface lo\n isis network point-to-point")
    try:
        lines = interface_running(r1, "lo")
        assert "isis network point-to-point" in lines, "not taken: %s %s" % (
            out,
            lines,
        )
        detail = r1.vtysh_cmd("show isis interface lo")
        assert "Type: loopback" in detail, detail
        assert re.search(
            r"point-to-point configured, not applied: the interface is a loopback",
            detail,
        ), detail
    finally:
        r1.vtysh_cmd(
            "configure terminal\ninterface lo\n no isis network point-to-point"
        )
    assert wait_adjacency(r1, "r2") is None


def test_point_to_point_on_a_waiting_loopback_is_taken_with_a_reason(tgen):
    """isis network point-to-point set on a loopback while it waits for its
    area: when the area comes the circuit is a loopback, with the reason
    shown."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config(r1, "configure terminal\ninterface lo\n ip router isis 3\n")
    try:
        config(r1, "configure terminal\ninterface lo\n isis network point-to-point\n")
        config(
            r1,
            "configure terminal\nrouter isis 3\n net 49.0003.0000.0000.0001.00\n"
            " is-type level-2-only\n",
        )

        @retry(retry_timeout=30, retry_sleep=1)
        def loopback():
            detail = r1.vtysh_cmd("show isis interface lo")
            if "Area 3" not in detail:
                return "r1's lo is not in area 3: %s" % detail
            if "Type: loopback" not in detail:
                return "r1's lo is no loopback in area 3: %s" % detail
            if not re.search(
                r"point-to-point configured, not applied: the interface is a loopback",
                detail,
            ):
                return "r1's lo shows no reason: %s" % detail
            return None

        assert loopback() is None
    finally:
        r1.vtysh_cmd(
            "configure terminal\ninterface lo\n no isis network point-to-point\n"
            " ip router isis 1\nexit\nno router isis 3"
        )
    assert interface_area(r1, "lo") == "1", r1.vtysh_cmd("show isis interface")
    assert wait_adjacency(r1, "r2") is None


def test_mgmtd_checks_the_rules_of_the_configuration_alone(tgen):
    """With isisd down mgmtd refuses what isisd would refuse from the
    configuration alone, so running never holds what isisd cannot take."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    r2.net.killRouterDaemons(["isisd"])
    try:
        for line, why in (
            (" net 49.0001.0000.0000.0002.01", "nsel byte"),
            (
                " flex-algo 130\n  dataplane srv6",
                "SRv6 Flex-algo dataplane is not yet supported",
            ),
        ):
            out = r2.vtysh_cmd("configure terminal\nrouter isis 1\n" + line)
            assert why in out, "mgmtd took %r with isisd down: %r" % (line, out)
        # flex-algo 130 itself is valid and taken, its data plane is not
        running = r2.vtysh_cmd("show running-config")
        assert "0000.0000.0002.01" not in running, running
        assert "dataplane srv6" not in running, running
        r2.vtysh_cmd("configure terminal\nrouter isis 1\nno flex-algo 130")
    finally:
        error = r2.net.startRouterDaemons(["isisd"], replay_config=False)
        assert error == "", error
    assert wait_backend(r2, "isisd") is None
    assert wait_adjacency(tgen.gears["r1"], "r2") is None


def test_affinity_map_named_by_a_flex_algo_stays(tgen):
    """An affinity map a flex-algo names cannot be deleted, with isisd up
    and with isisd down: running never holds a name without its map. The
    name and its map deleted in one commit (a load of both lines) are
    taken, and isisd restarted alone afterwards takes its whole
    configuration."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    config(
        r2,
        "configure terminal\naffinity-map green bit-position 5\nrouter isis 1\n"
        " flex-algo 131\n  dataplane sr-mpls\n  advertise-definition\n"
        "  affinity exclude-any green\n",
    )

    @retry(retry_timeout=30, retry_sleep=1)
    def excluded(want):
        "The elected definition of 131 excludes the admin groups want (a mask)."
        out = r2.vtysh_cmd("show isis flex-algo 131")
        have = re.search(r"Exclude-any admin-group: (\S+)", out)
        have = have.group(1) if have else None
        mask = int(have, 16) if have and have.startswith("0x") else 0
        if have is None or mask != want:
            return "r2's flex-algo 131 excludes %s, want %#x: %s" % (have, want, out)
        return None

    def delete_refused(why):
        out = r2.vtysh_cmd("configure terminal\nno affinity-map green")
        assert "leafref" in out, "mgmtd took the delete of green %s: %r" % (why, out)
        running = r2.vtysh_cmd("show running-config")
        assert "affinity-map green bit-position 5" in running, running

    try:
        assert excluded(1 << 5) is None
        delete_refused("with isisd up")
        r2.net.killRouterDaemons(["isisd"])
        try:
            delete_refused("with isisd down")
        finally:
            error = r2.net.startRouterDaemons(["isisd"], replay_config=False)
            assert error == "", error
        assert wait_backend(r2, "isisd") is None
        assert excluded(1 << 5) is None
        steps = [
            ["a", "mgmtd", line, CMD_SUCCESS]
            for line in (
                "enable",
                "configure terminal file-lock",
                "XFRR_start_configuration",
                "router isis 1",
                "flex-algo 131",
                "no affinity exclude-any green",
                "exit",
                "exit",
                "no affinity-map green",
                "XFRR_end_configuration",
            )
        ] + [["a", "mgmtd", None]]
        replies = vty_recorder.run_steps(r2, steps)
        assert len(replies) == len(steps), "the load stopped early: %s" % replies
        running = r2.vtysh_cmd("show running-config")
        assert "green" not in running, running
        assert excluded(0) is None
        restart_isisd(r2)
        assert wait_backend(r2, "isisd") is None
        assert excluded(0) is None
    finally:
        r2.vtysh_cmd(
            "configure terminal\nrouter isis 1\nno flex-algo 131\nexit\n"
            "no affinity-map green"
        )
    assert wait_adjacency(tgen.gears["r1"], "r2") is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
