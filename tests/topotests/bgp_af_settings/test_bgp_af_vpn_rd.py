# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The networks of one RD of a vpn family live in a table of their own below
the RD. That table goes with the RD's last network: setting, changing
and removing networks of an RD leaves no table behind
(bgp_af_network_set(), bgp_af_network_unset()).

r1 (AS 65001) has the network 10.80.1.0/24 rd 1:1 label 100 in IPv4 vpn
and sends it to r2 (AS 65002). The count of bgpd's tables is read from
r1's memory statistics ("BGP table").

- The network 10.81.1.0/24 in RD 7:7, its label changed twice, then removed:
  r1 holds fewer tables than with the network (the RD's table went).
- The same once more: no table more than after the first removal.

The RD's table of the RIB (the route r1 sends) is not counted on: bgpd
keeps it after the last route of the RD, whose removal it does not
follow.
"""

import os
import sys

import pytest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_settings_lib import bgp_merge, bgp_xpath, vtysh_json, wait_for
from lib.mgmt_edit import edit_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX = "10.81.1.0/24"
RD = "7:7"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch, each with its configuration of vpn_rd/."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "vpn_rd", name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def bgp_tables(router):
    """How many tables router's bgpd holds (its memory statistics). vtysh
    answers {"bgpd": {"bgpd": [...], "libfrr": [...]}}: the daemon, then
    its memory groups (tests/topotests/show_memory_json)."""
    memory = vtysh_json(router, "show memory bgpd json")
    groups = memory.get("bgpd", {})
    for memtype in groups.get("bgpd", []) if isinstance(groups, dict) else []:
        if memtype.get("name") == "BGP table":
            return memtype.get("currentAllocations")
    return None


def r1_network(tgen, label):
    "r1's network PREFIX in RD with label (None: removed)."
    admin, number = (int(part) for part in RD.split(":"))
    if label is None:
        edit_ok(
            tgen.gears["r1"],
            "remove",
            bgp_xpath() + "/address-family/ipv4-vpn/network/rd-as2[administrator='%d']"
            "[assigned-number='%d'][prefix='%s']" % (admin, number, PREFIX),
        )
        return
    network = {
        "administrator": admin,
        "assigned-number": number,
        "prefix": PREFIX,
        "label": label,
    }
    bgp_merge(
        tgen.gears["r1"],
        {"address-family": {"ipv4-vpn": {"network": {"rd-as2": [network]}}}},
    )


def r2_label_is(tgen, rd, prefix, label):
    "A check: r2 has r1's route of prefix in rd with label (None: no route)."

    def check():
        route = vtysh_json(
            tgen.gears["r2"], "show bgp ipv4 vpn rd %s %s json" % (rd, prefix)
        ).get(rd, {})
        got = [path.get("remoteLabels") for path in route.get("paths", [])]
        want = [[label]] if label is not None else []
        if got != want:
            return "r2 has %s %s with %s, not %s" % (rd, prefix, got, want)
        return None

    return check


def network_cycle(tgen):
    """The network PREFIX in RD made, its label changed twice and removed. The
    count of tables with the network and after its removal."""
    for label in (10, 20, 30):
        r1_network(tgen, label)
        wait_for(r2_label_is(tgen, RD, PREFIX, label), "label %d at r2" % label)
    with_network = bgp_tables(tgen.gears["r1"])
    r1_network(tgen, None)
    wait_for(r2_label_is(tgen, RD, PREFIX, None), "the network gone from r2")
    return with_network, bgp_tables(tgen.gears["r1"])


def test_converged(tgen):
    "r2 has r1's first network with label 100."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(r2_label_is(tgen, "1:1", "10.80.1.0/24", 100), "the first network")
    assert bgp_tables(tgen.gears["r1"]) is not None, "no table count of r1's bgpd"


def test_the_rd_table_goes_with_its_last_network(tgen):
    """The RD's last network removed: fewer tables than with it. Once more:
    no table more than after the first removal."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    with_network, after = network_cycle(tgen)
    assert after < with_network, "%d tables with the network, %d after it" % (
        with_network,
        after,
    )

    again_with, again_after = network_cycle(tgen)
    assert (
        again_after == after
    ), "%d tables after the first removal, %d after the second" % (
        after,
        again_after,
    )
    assert again_with == with_network, "%d tables with the network, then %d" % (
        with_network,
        again_with,
    )
