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
from lib.mgmt_edit import config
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
        router.load_frr_config(os.path.join(CWD, "direct/%s/frr.conf" % name))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def fec_label(router):
    "The local label of r3's FEC 10.0.1.1/32 (show mpls fec), None without one."
    for line in router.vtysh_cmd("show mpls fec %s" % PREFIX).splitlines():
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


def kernel_has(router, label):
    "Whether the kernel's MPLS table has an entry for label."
    for line in router.run("ip -M route show").splitlines():
        fields = line.split()
        if fields and fields[0] == str(label):
            return True
    return False


def check_entry(router):
    """r3's FEC has a local label and its label forwarding entry is
    installed over 192.168.23.2 with r2's label, in zebra and the kernel."""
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
    if not kernel_has(router, label):
        return "the kernel has no entry for label %d" % label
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


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
