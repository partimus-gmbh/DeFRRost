#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
eigrpd gets its access-lists and prefix-lists from mgmtd.

r1 runs EIGRP on the networks of its stub links s2, s3 and s4 and sends
r2 only those the outbound distribute-list of r1-eth0, the prefix-list PL,
permits. r2 observes. eigrpd applies a list by name when it sends: a
neighbour that comes up gets what the list permits at that moment. A
change of a list resends to the neighbours after a delay of eigrpd's own
of 10 seconds, but r2 keeps a route that r1 stops sending, so a route
that a change denies is checked through a restart of r2's eigrpd.

    s2, s3, s4 --- r1 --- s1 --- r2
"""

import os

import pytest
from lib.mgmt_edit import config_loads_ok, native_edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.eigrpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

A, B, C = "10.1.1.0/24", "10.1.2.0/24", "10.1.3.0/24"
PL_XPATH = "/frr-filter:lib/prefix-list[type='ipv4'][name='PL']"


def pl(*entries):
    "The prefix-list PL with entries, (sequence, prefix) each, as model data."
    return {
        "frr-filter:lib": {
            "prefix-list": [
                {
                    "type": "ipv4",
                    "name": "PL",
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
    topo = {"s1": ("r1", "r2"), "s2": ("r1",), "s3": ("r1",), "s4": ("r1",)}
    tgen = Topogen(topo, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def eigrp_routes(router):
    """The EIGRP routes of router's RIB. Fails on a show that is not a
    RIB."""
    out = router.vtysh_cmd("show ip route eigrp json", isjson=True)
    assert isinstance(out, dict), "%s: no RIB in %s" % (router.name, out)
    return set(out)


@retry(retry_timeout=90, retry_sleep=1)
def wait_routes(router, present, absent):
    got = eigrp_routes(router)
    missing = [p for p in present if p not in got]
    there = [p for p in absent if p in got]
    if missing or there:
        return "%s has %s: missing %s, unwanted %s" % (
            router.name,
            sorted(got),
            missing,
            there,
        )
    return None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_eigrpd_list(router, name, seqs):
    """eigrpd holds the prefix-list name with exactly the sequence numbers
    seqs, or does not hold it if seqs is None."""
    out = router.vtysh_cmd("show ip prefix-list json", isjson=True, daemon="eigrpd")
    if not isinstance(out, dict):
        return "eigrpd did not answer: %s" % out
    lists = out.get("eigrpd", out)
    if seqs is None:
        return None if name not in lists else "eigrpd shows %s" % out
    if name not in lists:
        return "eigrpd shows %s" % out
    got = {e.get("sequenceNumber") for e in lists[name].get("entries", [])}
    return None if got == set(seqs) else "eigrpd shows %s" % out


@retry(retry_timeout=60, retry_sleep=1)
def wait_r1_withholds(router, prefixes):
    "r1's eigrpd logs that it withholds each of prefixes from r2."
    text = router.run("cat {}/eigrpd.log".format(router.gearlogdir))
    missing = [
        p
        for p in prefixes
        if "Filtered prefix %s won't be sent out" % p.split("/")[0] not in text
    ]
    return None if not missing else "r1 still sends %s" % missing


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_no_eigrp_routes(router):
    got = eigrp_routes(router)
    return None if not got else "%s still has %s" % (router.name, sorted(got))


def restart_eigrpd(router):
    "eigrpd restarted alone: on r2 it learns only what r1 sends now."
    router.net.killRouterDaemons(["eigrpd"])
    assert wait_no_eigrp_routes(router) is None
    error = router.net.startRouterDaemons(["eigrpd"])
    assert error == "", "starting eigrpd: %s" % error
    config_loads_ok(router)


def test_converged(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert wait_routes(r2, [A, C], [B]) is None
    assert wait_eigrpd_list(r1, "PL", [5, 10]) is None


def test_list_edit_changes_routes(tgen):
    """An entry added to PL through mgmtd: r2 gets its route. Removed
    again: r1 sends it no longer."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "merge", "/", pl((15, B)))
    assert wait_routes(r2, [A, B, C], []) is None
    native_edit_ok(r1, "remove", PL_XPATH + "/entry[sequence='15']")
    assert wait_eigrpd_list(r1, "PL", [5, 10]) is None
    restart_eigrpd(r2)
    assert wait_routes(r2, [A, C], [B]) is None


def test_bound_list_removed_denies(tgen):
    """PL removed while bound: r1 sends none of the stub networks. Back:
    r2 gets the same routes again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "remove", PL_XPATH)
    assert wait_eigrpd_list(r1, "PL", None) is None
    assert wait_r1_withholds(r1, [A, C]) is None
    native_edit_ok(r1, "merge", "/", pl((5, A), (10, C)))
    assert wait_eigrpd_list(r1, "PL", [5, 10]) is None
    restart_eigrpd(r2)
    assert wait_routes(r2, [A, C], [B]) is None


def test_eigrpd_restarted_alone(tgen):
    "eigrpd restarted alone on r1 gets the same lists, r2 the same routes."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    restart_eigrpd(r1)
    assert wait_eigrpd_list(r1, "PL", [5, 10]) is None
    restart_eigrpd(r2)
    assert wait_routes(r2, [A, C], [B]) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
