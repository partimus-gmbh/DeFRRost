# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A vpn network given again with another label takes that label, in place.

r1 (AS 65001) has the network 10.80.1.0/24 rd 1:1 label 100 in IPv4 vpn
and sends it to r2 (AS 65002).

- The network given again with label 200: r2 has the route with label 200, and r2 got one UPDATE for it (the path is
  replaced, not withdrawn and announced again).

Not here: the two RD encodings of 65000:7 (rd-as2 and rd-as4).
"""

import os
import sys

import pytest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_settings_lib import bgp_merge, vtysh_json, wait_for

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch, each with its configuration of vpn_label/."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "vpn_label", name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def r2_label_is(tgen, label):
    "A check: r2 has the route of r1 with label."

    def check():
        route = vtysh_json(
            tgen.gears["r2"], "show bgp ipv4 vpn rd 1:1 10.80.1.0/24 json"
        ).get("1:1", {})
        paths = route.get("paths", [])
        if len(paths) != 1:
            return "%d paths at r2" % len(paths)
        got = paths[0].get("remoteLabels")
        if got != [label]:
            return "label %s at r2, not %d" % (got, label)
        return None

    return check


def r2_updates(tgen):
    "How many UPDATEs r2 got from r1."
    neighbor = vtysh_json(tgen.gears["r2"], "show bgp neighbors 10.0.3.1 json")
    return neighbor.get("10.0.3.1", {}).get("messageStats", {}).get("updatesRecv")


def change_label(tgen, label):
    "The network given again with label."
    network = {
        "administrator": 1,
        "assigned-number": 1,
        "prefix": "10.80.1.0/24",
        "label": label,
    }
    bgp_merge(
        tgen.gears["r1"],
        {"address-family": {"ipv4-vpn": {"network": {"rd-as2": [network]}}}},
    )


def test_converged(tgen):
    "r2 has the route with label 100."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(r2_label_is(tgen, 100), "the first label")


def test_label_changed_in_place(tgen):
    "Label 200: r2 has it, from one UPDATE."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    before = r2_updates(tgen)
    assert before is not None, "no message counts at r2"
    change_label(tgen, 200)
    wait_for(r2_label_is(tgen, 200), "the label changed")
    assert r2_updates(tgen) == before + 1, "not one UPDATE for the change"


@pytest.mark.skip(
    reason="its subject is the classic keyword tag, another name of label: "
    "the model has the label leaf only"
)
def test_label_changed_by_tag(tgen):
    "Tag 300: the label is 300."
