#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
fec-nexthop-resolution and a label forwarding entry over a direct next hop.

r1 -- r2 -- r3 -- r4, eBGP labeled-unicast hop by hop. r1 originates
10.0.1.1/32, r3 learns it from r2 with r2's label over the directly
connected next hop 192.168.23.2 and gives it a label of its own for r4: r3's
FEC 10.0.1.1/32 has a label forwarding entry that needs no resolution.

- fec-nexthop-resolution set to true on r3: the entry stays, in zebra and
  in the kernel.
- no mpls fec nexthop-resolution (resolution off again): the entry stays.
  frr-vrf is configured by the legacy CLI, whose no form sets the leaf to
  false; its removal (the destroy) is checked with no vrf in
  bgp_evpn_zebra_model/test_zebra_no_vrf_settings.py. Both reevaluate the
  FECs in one function.
- a second prefix of r1 reevaluated with resolution on and off, then
  withdrawn: r3's zebra holds no route node more than before it came.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config, edit_ok
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX = "10.0.1.1/32"


def build_topo(tgen):
    "r1 -- r2 -- r3 -- r4"
    for name in ("r1", "r2", "r3", "r4"):
        tgen.add_router(name)
    for left, right in (("r1", "r2"), ("r2", "r3"), ("r3", "r4")):
        switch = tgen.add_switch("s%s%s" % (left, right))
        switch.add_link(tgen.gears[left])
        switch.add_link(tgen.gears[right])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.run("modprobe mpls_router")
        router.run("echo 100000 > /proc/sys/net/mpls/platform_labels")
        router.load_frr_config(
            os.path.join(CWD, "direct/%s/frr.conf" % name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def fec_label(router, prefix=PREFIX):
    "The local label of r3's FEC prefix (show mpls fec), None without one."
    for line in router.vtysh_cmd("show mpls fec %s" % prefix).splitlines():
        if "Label:" in line:
            value = line.split(":", 1)[1].strip()
            return int(value) if value.isdigit() else None
    return None


def route_labels(router):
    "The out labels of r3's route to 10.0.1.1/32, None where it has none."
    try:
        out = json.loads(router.vtysh_cmd("show ip route %s json" % PREFIX))
    except ValueError:
        return None
    for route in out.get(PREFIX, []):
        for nexthop in route.get("nexthops", []):
            if nexthop.get("labels"):
                return nexthop["labels"]
    return None


def kernel_hop(fields):
    "(out label stack, gateway) of one next hop of ip -M route show."
    out = None
    for i in range(len(fields) - 2):
        if fields[i] == "as" and fields[i + 1] == "to":
            out = fields[i + 2]
    via = None
    for i in range(len(fields) - 1):
        if fields[i] in ("inet", "inet6"):
            via = fields[i + 1]
    return (out, via)


def kernel_entry(router, label):
    """The next hops of the kernel's MPLS entry of label as sorted
    (out label stack, gateway) pairs, None without an entry. A failed
    ip -M route show raises."""
    lines = router.cmd_raises("ip -M route show").splitlines()
    entry = None
    for line in lines:
        fields = line.split()
        if not fields:
            continue
        if not line[0].isspace():
            if entry is not None:
                break
            if fields[0] == str(label):
                entry = [fields]
            continue
        if entry is not None:
            entry.append(fields)
    if entry is None:
        return None
    multipath = [f for f in entry if f[0] == "nexthop"]
    return sorted(kernel_hop(f) for f in (multipath or entry[:1]))


def check_entry(router):
    """r3's FEC has a local label and its label forwarding entry is
    installed over 192.168.23.2 with r2's label, in zebra and the kernel,
    with that one next hop and no other."""
    label = fec_label(router)
    labels = route_labels(router)
    if label is None or labels is None:
        return "no FEC label (%s) or no labeled route (%s)" % (label, labels)
    try:
        out = json.loads(router.vtysh_cmd("show mpls table %d json" % label))
    except ValueError:
        return "zebra gave no answer for label %d" % label
    want = {
        "inLabel": label,
        "installed": True,
        "nexthops": [
            {
                "type": "BGP",
                "outLabel": labels[0],
                "installed": True,
                "nexthop": "192.168.23.2",
            }
        ],
    }
    result = topotest.json_cmp(out, want)
    if result is not None:
        return result
    if len(out.get("nexthops", [])) != 1:
        return "zebra has more next hops than one: %s" % out
    kernel = kernel_entry(router, label)
    if kernel != [(str(labels[0]), "192.168.23.2")]:
        return "the kernel's entry of label %d: %s" % (label, kernel)
    return None


def test_entry_installed(tgen):
    "r3 has the label forwarding entry of 10.0.1.1/32 over the direct next hop."
    expect(lambda: check_entry(tgen.gears["r3"]), "entry installed")


def log_length(router):
    return len(router.run("cat %s/zebra.log" % router.gearlogdir))


def processed(router, label, at):
    """zebra processed the label forwarding entry of label after the log
    length at (debug zebra mpls): a reevaluation that uninstalls it has
    taken it out of zebra's table by then."""
    log = router.run("cat %s/zebra.log" % router.gearlogdir)[at:]
    text = "Process LSP in-label %d " % label
    return None if text in log else "no processing of label %d yet" % label


def test_resolution_on_keeps_the_entry(tgen):
    """fec-nexthop-resolution true on r3: the reevaluation processes the
    entry over the direct next hop, which still qualifies and stays."""
    r3 = tgen.gears["r3"]
    label = fec_label(r3)
    at = log_length(r3)
    config(r3, "configure terminal\nmpls fec nexthop-resolution\n")
    expect(lambda: processed(r3, label, at), "entry processed")
    assert check_entry(r3) is None, check_entry(r3)


def test_resolution_off_keeps_the_entry(tgen):
    """no mpls fec nexthop-resolution (resolution off): the reevaluation
    processes the entry, which stays, in zebra and in the kernel."""
    r3 = tgen.gears["r3"]
    label = fec_label(r3)
    at = log_length(r3)
    config(r3, "configure terminal\nno mpls fec nexthop-resolution\n")
    expect(lambda: processed(r3, label, at), "entry processed")
    assert check_entry(r3) is None, check_entry(r3)


def route_nodes(router):
    """The route nodes zebra has allocated (show memory zebra json, the
    type "Route node"), None where zebra gave no answer or no such type."""
    out = router.vtysh_json("show memory zebra json")
    if out is None:
        return None
    for groups in out.values():
        if not isinstance(groups, dict):
            continue
        for entries in groups.values():
            items = entries.values() if isinstance(entries, dict) else entries
            for m in items:
                if isinstance(m, dict) and m.get("name") == "Route node":
                    return m.get("currentAllocations", 0)
    return None


def no_route(router, prefix):
    "A check: router has no route to prefix and no FEC of it."
    out = router.vtysh_json("show ip route %s json" % prefix)
    if out is None:
        return "zebra gave no answer"
    if out != {}:
        return "a route to %s: %s" % (prefix, out)
    if fec_label(router, prefix) is not None:
        return "a FEC label of %s" % prefix
    return None


def test_reevaluation_frees_the_route_node(tgen):
    """r1 originates 10.0.1.11/32 too, r3 reevaluates its FECs with
    resolution on and off, then r1 withdraws 10.0.1.11/32: r3's zebra holds
    as many route nodes as before the prefix came. A reevaluation that keeps
    a reference to the route's node leaves it behind."""
    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]
    extra = "10.0.1.11/32"
    before = route_nodes(r3)
    assert before is not None, "no route node count of zebra"
    network = (
        "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
        "/address-family/ipv4-unicast/network[prefix='%s']" % extra
    )
    try:
        r1.cmd_raises("ip addr add %s dev lo" % extra)
        edit_ok(
            r1,
            "merge",
            "/frr-services:services",
            {
                "frr-services:services": {
                    "l3vpn": [
                        {
                            "name": "default",
                            "frr-bgp:bgp": {
                                "address-family": {
                                    "ipv4-unicast": {"network": [{"prefix": extra}]}
                                }
                            },
                        }
                    ]
                }
            },
        )
        expect(
            lambda: None if fec_label(r3, extra) else "no FEC label of %s" % extra,
            "FEC of %s" % extra,
        )
        for setting in ("", "no "):
            label = fec_label(r3, extra)
            at = log_length(r3)
            config(r3, "configure terminal\n%smpls fec nexthop-resolution\n" % setting)
            expect(lambda: processed(r3, label, at), "entry processed")
    finally:
        edit_ok(r1, "remove", network)
        r1.run("ip addr del %s dev lo" % extra)
    expect(lambda: no_route(r3, extra), "%s gone at r3" % extra)

    def nodes_back():
        now = route_nodes(r3)
        return None if now == before else "route nodes %s, before %s" % (now, before)

    expect(nodes_back, "route nodes as before")
    assert check_entry(r3) is None, check_entry(r3)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
