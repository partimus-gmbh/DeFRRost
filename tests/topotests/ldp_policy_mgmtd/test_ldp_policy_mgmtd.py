#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ldpd gets its access-lists from mgmtd.

r2 keeps its access-lists in zebra.conf and its LDP configuration in
ldpd.conf, and advertises labels only for the prefixes of the
access-list ADV: of its loopback addresses 2.2.2.2/32 and 2.2.2.22/32,
the first. r1 (integrated configuration) observes the labels it gets
from r2.

    r1 --- s1 --- r2
"""

import os

import pytest
from lib.mgmt_edit import native_edit_ok
from lib.topogen import Topogen, TopoRouter
from munet.testing.util import retry

pytestmark = [pytest.mark.ldpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

FIRST, SECOND = "2.2.2.2/32", "2.2.2.22/32"
ADV_XPATH = "/frr-filter:lib/access-list[type='ipv4'][name='ADV']"


def adv(*entries):
    "The access-list ADV with entries, (sequence, prefix) each, as model data."
    return {
        "frr-filter:lib": {
            "access-list": [
                {
                    "type": "ipv4",
                    "name": "ADV",
                    "entry": [
                        {"sequence": seq, "action": "permit", "ipv4-prefix": prefix}
                        for seq, prefix in entries
                    ],
                }
            ]
        }
    }


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    r2 = tgen.gears["r2"]
    r2.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "r2/zebra.conf"))
    r2.load_config(TopoRouter.RD_MGMTD, None)
    r2.load_config(TopoRouter.RD_STATIC, None)
    r2.load_config(TopoRouter.RD_LDP, os.path.join(CWD, "r2/ldpd.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def labels_from_r2(router):
    """The prefixes router holds a remote label for from r2. Fails on a
    show without the bindings list."""
    out = router.vtysh_cmd("show mpls ldp binding json", isjson=True)
    assert isinstance(out, dict) and isinstance(
        out.get("bindings"), list
    ), "%s: no bindings in %s" % (router.name, out)
    return {
        entry.get("prefix")
        for entry in out["bindings"]
        if entry.get("neighborId") == "2.2.2.2"
        and entry.get("remoteLabel") not in (None, "-")
    }


@retry(retry_timeout=60, retry_sleep=1)
def wait_labels(router, present, absent):
    "router holds a label from r2 for each of present and none of absent."
    got = labels_from_r2(router)
    missing = [p for p in present if p not in got]
    unwanted = [p for p in absent if p in got]
    if missing or unwanted:
        return "%s holds labels for %s: missing %s, unwanted %s" % (
            router.name,
            sorted(got),
            missing,
            unwanted,
        )
    return None


def test_converged(tgen):
    "r1 holds r2's label for the first loopback address only."
    assert wait_labels(tgen.gears["r1"], [FIRST], [SECOND]) is None


def test_list_edit_changes_labels(tgen):
    "An entry added to ADV through mgmtd: r1 gets the second label too, and back."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r2, "merge", "/", adv((10, SECOND)))
    assert wait_labels(r1, [FIRST, SECOND], []) is None
    native_edit_ok(r2, "remove", ADV_XPATH + "/entry[sequence='10']")
    assert wait_labels(r1, [FIRST], [SECOND]) is None


def test_bound_list_removed_denies(tgen):
    """ADV removed while bound: r2 advertises no label for its loopback
    addresses. Back: r1 gets the first label again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r2, "remove", ADV_XPATH)
    assert wait_labels(r1, [], [FIRST, SECOND]) is None
    native_edit_ok(r2, "merge", "/", adv((5, FIRST)))
    assert wait_labels(r1, [FIRST], [SECOND]) is None


def test_ldpd_restarted_alone(tgen):
    """ldpd restarted alone on r2 (own file): it gets ADV from mgmtd again,
    and r1 the same labels."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2.net.killRouterDaemons(["ldpd"])
    error = r2.net.startRouterDaemons(["ldpd"], replay_config=False)
    assert error == "", "r2: starting ldpd: %s" % error
    assert wait_labels(r1, [FIRST], [SECOND]) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
